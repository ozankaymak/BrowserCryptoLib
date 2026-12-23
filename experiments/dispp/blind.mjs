// Deterministic blind RSA for this in-memory experiment only. Dedicated,
// ephemeral keys never used for other operations. No external signing service.
import {createHash,generateKeyPairSync,randomBytes,constants,privateEncrypt,
        publicDecrypt,timingSafeEqual} from 'node:crypto';
import {bytesToNumberBE,numberToBytesBE} from '@noble/curves/abstract/utils';
import {invert} from '@noble/curves/abstract/modular';
import {cat,frame} from './group.mjs';

const width=256;
const block=x=>Buffer.from(numberToBytesBE(x,width));
const rsa=(key,data,fn)=>fn({key,padding:constants.RSA_NO_PADDING},data);
export function keyPair() {
  const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:width*8});
  const n=bytesToNumberBE(Buffer.from(publicKey.export({format:'jwk'}).n,'base64url'));
  return {secret:privateKey,public:{key:publicKey,n}};
}
// SHAKE256 full-domain representative. The paper's H is instantiated here.
function representative(n,message) {
  for (let counter=0;counter<256;counter++) {
    const output=createHash('shake256',{outputLength:width})
      .update(cat('DiSPP-blind-rsa',frame(message),[counter])).digest();
    const m=bytesToNumberBE(output);
    if (m>0n && m<n) return output;
  }
  throw Error('Hash-to-integer failed');
}
export function localSignature(pair,message) {
  return rsa(pair.secret,representative(pair.public.n,message),privateEncrypt);
}
export function blind(pub,message) {
  const encoded=representative(pub.n,message);
  for (;;) {
    const bytes=randomBytes(width);
    const r=bytesToNumberBE(bytes);
    if (!r || r>=pub.n) continue;
    let inverse;
    try { inverse=invert(r,pub.n); } catch { continue; }
    const mask=bytesToNumberBE(rsa(pub.key,bytes,publicDecrypt));
    return {request:block(bytesToNumberBE(encoded)*mask%pub.n),encoded,inverse};
  }
}
export const reply=(secret,request)=>rsa(secret,request,privateEncrypt);
export function finish(pub,state,response) {
  const signature=block(bytesToNumberBE(response)*state.inverse%pub.n);
  if (!timingSafeEqual(rsa(pub.key,signature,publicDecrypt),state.encoded))
    throw Error('Blind signature verification failed');
  return signature;
}
