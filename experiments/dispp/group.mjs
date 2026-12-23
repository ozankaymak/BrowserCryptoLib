// Research harness only. All external inputs here are local test data.
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { RistrettoPoint as Point, ed25519 } from '@noble/curves/ed25519';
import { invert } from '@noble/curves/abstract/modular';
import { bytesToNumberLE } from '@noble/curves/abstract/utils';

export const cat = (...items) => Buffer.concat(items.map(x => Buffer.from(x)));
export const hash = (...items) => createHash('sha512').update(cat(...items)).digest();
export const mac = (key, ...items) => createHmac('sha512',key).update(cat(...items)).digest();
export const size = n => Buffer.from([n >> 8, n & 255]);
export const frame = data => cat(size(data.length),data);
export const order = ed25519.CURVE.n;
export const mod = x => ((x % order) + order) % order;
export const inverse = x => invert(x,order);
export function scalar(allowZero = false) {
  for (;;) {
    const bytes = randomBytes(32);
    bytes[31] &= 31;
    const value = bytesToNumberLE(bytes);
    if ((allowZero || value > 0n) && value < order) return value;
  }
}
export const encode = p => Buffer.from(p.toRawBytes());
export function decode(bytes) {
  const p = Point.fromHex(bytes);
  if (p.equals(Point.ZERO)) throw Error('Unexpected identity');
  return p;
}
export const scale = (point,s) => s === 0n ? Point.ZERO : point.multiply(s);
export { Point, bytesToNumberLE };
