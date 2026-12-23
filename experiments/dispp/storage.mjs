// Use BrowserCryptoLib's Shamir functions over the same scalar field as
// the outer OPRF. Feed explicit interpolation weights for rotated subsets.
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
export const seal=(text,key)=>bcl.encrypt(text,key.toString('hex'),'SHA-256',100000,16);
export const open=([cipher,counter,salt],key)=>
  bcl.decrypt(cipher,key.toString('hex'),'SHA-256',100000,salt,counter);
