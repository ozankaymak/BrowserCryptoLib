// RFC 9807, fixed ristretto255-SHA512 / Identity profile, default identities.
// Only the successful, in-memory enrollment and login paths are benchmarked.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { expand_message_xmd } from '@noble/curves/abstract/hash-to-curve';
import { sha512 } from '@noble/hashes/sha512';
import { cat, hash, mac, frame, size, mod, scalar, inverse, Point, encode,
         decode, bytesToNumberLE } from './group.mjs';

const fresh = () => randomBytes(32);
const empty = Buffer.alloc(0);
const one = n => Buffer.from([n]);
const xor = (a,b) => a.map((x,i) => x ^ b[i]);
const check = (x,y) => { if (!timingSafeEqual(x,y)) throw Error('Authentication failed'); };
function expand(prk, info, length = 64) {
  const first = mac(prk,info,one(1));
  if (length <= 64) return first.subarray(0,length);
  if (length === 128) return cat(first,mac(prk,first,info,one(2)));
  throw Error('Unsupported HKDF length');
}

// Base mode OPRF (RFC 9497). DH keys use a different derivation label.
const suite = cat('OPRFV1-',one(0),'-ristretto255-SHA512');
const xmd = (msg,dst) => expand_message_xmd(msg,cat(dst,suite),64,sha512);
function keyPair(seed, info = 'OPAQUE-DeriveDiffieHellmanKeyPair') {
  for (let i=0; i<256; i++) {
    const uniform = xmd(cat(seed,frame(info),one(i)),'DeriveKeyPair');
    const sk = mod(bytesToNumberLE(uniform));
    if (sk) return {sk, pk:encode(Point.BASE.multiply(sk))};
  }
  throw Error('Key derivation failed');
}
function blind(password, r = scalar()) {
  const p = Point.hashToCurve(xmd(password,'HashToGroup-'));
  return {password, r, request:encode(p.multiply(r))};
}
function evaluate(server, request) {
  const seed = expand(server.seed,cat(server.id,'OprfKey'),32);
  return encode(decode(request).multiply(keyPair(seed,'OPAQUE-DeriveKeyPair').sk));
}
function randomized(state,evaluation) {
  const value = encode(decode(evaluation).multiply(inverse(state.r)));
  const out = hash(frame(state.password),frame(value),'Finalize');
  return mac(empty,out,out); // HKDF-Extract("", out || Identity(out))
}
function envelope(rp, serverPK, nonce) {
  const auth = expand(rp,cat(nonce,'AuthKey'));
  const exportKey = expand(rp,cat(nonce,'ExportKey'));
  const client = keyPair(expand(rp,cat(nonce,'PrivateKey'),32));
  const tag = mac(auth,nonce,serverPK,frame(serverPK),frame(client.pk));
  return {client,exportKey,tag};
}
export function setup(id, context) {
  return {...keyPair(fresh()),seed:randomBytes(64),id,context};
}
export const registerStart = blind;
export const registerReply = (server,request) => cat(evaluate(server,request),server.pk);
export function registerFinish(state,response,nonce = fresh()) {
  const rp = randomized(state,response.subarray(0,32));
  const {client,exportKey,tag} = envelope(rp,response.subarray(32),nonce);
  return {record:cat(client.pk,expand(rp,'MaskingKey'),nonce,tag),exportKey};
}
function derive(secret,label,context = empty) {
  const name = cat('OPAQUE-',label);
  return expand(secret,cat(size(64),one(name.length),name,one(context.length),context));
}
const dh = (sk,pk) => encode(decode(pk).multiply(sk));
function keys(ikm,context,clientPK,ke1,serverPK,response) {
  const preamble = cat('OPAQUEv1-',frame(context),frame(clientPK),ke1,frame(serverPK),response);
  const digest = hash(preamble);
  const prk = mac(empty,ikm);
  const handshake = derive(prk,'HandshakeSecret',digest);
  const session = derive(prk,'SessionKey',digest);
  const serverMac = mac(derive(handshake,'ServerMAC'),digest);
  const ke3 = mac(derive(handshake,'ClientMAC'),hash(preamble,serverMac));
  return {session,serverMac,ke3};
}
export function start(password,r = scalar(),nonce = fresh(),seed = fresh()) {
  const state = blind(password,r);
  const ephemeral = keyPair(seed);
  return {...state,ephemeral,ke1:cat(state.request,nonce,ephemeral.pk)};
}
export function reply(server,record,ke1,mask = fresh(),nonce = fresh(),seed = fresh()) {
  const clientPK = record.subarray(0,32);
  const pad = expand(record.subarray(32,96),cat(mask,'CredentialResponsePad'),128);
  const masked = xor(pad,cat(server.pk,record.subarray(96)));
  const ephemeral = keyPair(seed);
  const response = cat(evaluate(server,ke1.subarray(0,32)),mask,masked,nonce,ephemeral.pk);
  const clientEph = ke1.subarray(64);
  const ikm = cat(dh(ephemeral.sk,clientEph),dh(server.sk,clientEph),dh(ephemeral.sk,clientPK));
  const {session,serverMac,ke3} = keys(ikm,server.context,clientPK,ke1,server.pk,response);
  return {session,expected:ke3,ke2:cat(response,serverMac)};
}
export function finish(state,context,ke2) {
  const rp = randomized(state,ke2.subarray(0,32));
  const pad = expand(expand(rp,'MaskingKey'),cat(ke2.subarray(32,64),'CredentialResponsePad'),128);
  const clear = xor(pad,ke2.subarray(64,192));
  const serverPK = clear.subarray(0,32);
  const {client,exportKey,tag} = envelope(rp,serverPK,clear.subarray(32,64));
  check(tag,clear.subarray(64));
  const serverEph = ke2.subarray(224,256);
  const ikm = cat(dh(state.ephemeral.sk,serverEph),dh(state.ephemeral.sk,serverPK),dh(client.sk,serverEph));
  const result = keys(ikm,context,client.pk,state.ke1,serverPK,ke2.subarray(0,256));
  check(result.serverMac,ke2.subarray(256));
  return {session:result.session,ke3:result.ke3,exportKey};
}
export function accept(state,ke3) {
  check(state.expected,ke3);
  return state.session;
}
