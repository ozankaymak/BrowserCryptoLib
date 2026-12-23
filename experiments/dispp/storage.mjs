// Use BrowserCryptoLib's Shamir functions over the same scalar field as
// the outer OPRF. Feed explicit interpolation weights for rotated subsets.
import {hkdfSync,randomBytes,webcrypto} from 'node:crypto';
import bcl from '../../BrowserCrpyoLib.js';
import {order,scalar} from './group.mjs';
import {weight} from './retrieval.mjs';
const asInt=x=>new bcl.BigIntegerAdapter(x.toString(10),10);
const field={order:asInt(order),randomExponent:()=>asInt(scalar(true))};
export function split(secret,k,n) {
  if (!Number.isSafeInteger(k)||!Number.isSafeInteger(n)||k<1||k>n)
    throw Error('Invalid threshold');
  return bcl.shamirGenShares(asInt(secret),n,k,field)
    .map(([i,y])=>({i,value:y.toString(16).padStart(64,'0')}));
}
export function combine(shares,k,n) {
  const ids=shares.map(s=>s.i);
  if (shares.length!==k||new Set(ids).size!==k||
      ids.some(x=>!Number.isSafeInteger(x)||x<1||x>n))
    throw Error('Expected k distinct provider indices');
  const points=shares.map(({i,value})=>[
    i,new bcl.BigIntegerAdapter(value,16),asInt(weight(i,ids))
  ]);
  return BigInt(bcl.shamirCombineShares(points,field).toString(10));
}
// Both inputs are 64-byte cryptographic outputs. This interface is only
// for the in-process experiment, never for a user's raw password.
export const storageKdf='HKDF-SHA512';
const keyLabels={
  Acar:Buffer.from('DiSPP/Acar/login-key/AES-256-CTR'),
  tSPA:Buffer.from('DiSPP/tSPA/share/AES-256-CTR')
};
function deriveStorageKey(scheme,material,salt) {
  if (!Object.hasOwn(keyLabels,scheme) || !Buffer.isBuffer(material) || material.length!==64)
    throw Error('Expected a scheme and a 64-byte protocol output');
  return bcl.importKey(hkdfSync('sha512',material,salt,keyLabels[scheme],32));
}
export async function seal(scheme,text,material) {
  const salt=randomBytes(16), counter=randomBytes(16);
  const key=await deriveStorageKey(scheme,material,salt);
  const cipher=await webcrypto.subtle.encrypt({name:'AES-CTR',length:64,counter},
    key,new TextEncoder().encode(text));
  return [cipher,counter,salt];
}
export async function open(scheme,[cipher,counter,salt],material) {
  const key=await deriveStorageKey(scheme,material,salt);
  const bytes=await webcrypto.subtle.decrypt({name:'AES-CTR',length:64,counter},key,cipher);
  return new TextDecoder().decode(bytes);
}
