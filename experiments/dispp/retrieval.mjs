// Gu et al., ePrint 2024/1455, Fig. 9. Additive notation, k = t+1.
// Single-device control follows Section 6.2 of the DiSPP manuscript.
import {randomBytes, hkdfSync} from 'node:crypto';
import {numberToBytesLE} from '@noble/curves/abstract/utils';
import {Point, encode, decode, scale, mod, inverse, scalar, bytesToNumberLE,
        frame, hash} from './group.mjs';

const h1 = password => Point.hashToCurve(hash('DiSPP-H1',frame(password)));
const h2 = (ssid,a) => Point.hashToCurve(hash('DiSPP-H2',frame(ssid),a));
const h3 = (password,p) => hash('DiSPP-H3',frame(password),encode(p));
export const derive = (rw,site) =>
  Buffer.from(hkdfSync('sha512',rw,'DiSPP-Gu',frame(site),64));

function polynomial(coeffs,i) {
  return coeffs.reduceRight((sum,c)=>mod(sum*BigInt(i)+c),0n);
}
export function initialize(password,k,n) {
  if (!Number.isSafeInteger(k) || !Number.isSafeInteger(n) || k < 1 || k > n)
    throw Error('Invalid threshold');
  const a = [scalar(),...Array.from({length:k-1},()=>scalar(true))];
  const z = [0n,...Array.from({length:k-1},()=>scalar(true))];
  const shares = Array.from({length:n},(_,index)=>{
    const i = index+1;
    return {i,ki:numberToBytesLE(polynomial(a,i),32),zi:numberToBytesLE(polynomial(z,i),32)};
  });
  return {shares,rw:h3(password,h1(password).multiply(a[0]))};
}
export function storeShare({i,ki,zi}) {
  return {i,ki:bytesToNumberLE(ki),zi:bytesToNumberLE(zi)};
}
export function request(password) {
  const r = scalar();
  const a = encode(h1(password).multiply(r));
  return {r,a};
}
export const sessionId = () => randomBytes(32);
export function respond({i,ki,zi},a,ssid) {
  const b = scale(decode(a),ki).add(scale(h2(ssid,a),zi));
  return {i,b:encode(b)};
}
export function weight(i,indices) {
  let num=1n, den=1n;
  for (const j of indices) {
    if (j === i) continue;
    num=mod(num*BigInt(j));
    den=mod(den*BigInt(j-i));
  }
  return mod(num*inverse(den));
}
export function recover(password,r,replies,k,n) {
  const ids = replies.map(x=>x.i);
  if (ids.length !== k || new Set(ids).size !== k ||
      ids.some(i=>!Number.isSafeInteger(i) || i<1 || i>n))
    throw Error('Expected k distinct provider indices');
  let combined=Point.ZERO;
  for (const {i,b} of replies) {
    const p=decode(b);
    combined=combined.add(k===1 ? p : scale(p,weight(i,ids)));
  }
  return h3(password,combined.multiply(inverse(r)));
}

export const localOutput = (key,password) => h3(password,h1(password).multiply(key));
export const deviceKey = scalar;
export const deviceReply = (key,a) => encode(decode(a).multiply(key));
export const deviceFinish = (password,r,b) => h3(password,decode(b).multiply(inverse(r)));
