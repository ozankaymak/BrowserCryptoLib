import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {bytesToNumberLE as le} from './group.mjs';
import * as opaque from './opaque.mjs';

test('RFC 9807 C.1.1 registration, KE1–3, export and session keys', () => {
  const data = JSON.parse(readFileSync(new URL('./rfc9807-c11.json',import.meta.url)));
  const v = Object.fromEntries(Object.entries(data).map(([k,x])=>[k,Buffer.from(x,'hex')]));
  const server = {pk:v.server_public_key,sk:le(v.server_private_key),id:v.credential_identifier,
                  seed:v.oprf_seed,context:v.Context};
  const reg = opaque.registerStart(v.password,le(v.blind_registration));
  assert.deepEqual(reg.request,v.registration_request);
  const response = opaque.registerReply(server,reg.request);
  assert.deepEqual(response,v.registration_response);
  const {record,exportKey} = opaque.registerFinish(reg,response,v.envelope_nonce);
  assert.deepEqual(record,v.registration_upload);
  assert.deepEqual(exportKey,v.export_key);
  const c = opaque.start(v.password,le(v.blind_login),v.client_nonce,v.client_keyshare_seed);
  assert.deepEqual(c.ke1,v.KE1);
  const s = opaque.reply(server,record,c.ke1,v.masking_nonce,v.server_nonce,v.server_keyshare_seed);
  assert.deepEqual(s.ke2,v.KE2);
  const result = opaque.finish(c,v.Context,s.ke2);
  assert.deepEqual(result.ke3,v.KE3);
  assert.deepEqual(result.exportKey,v.export_key);
  assert.deepEqual(result.session,v.session_key);
  assert.deepEqual(opaque.accept(s,result.ke3),v.session_key);
});

import * as ret from './retrieval.mjs';
import {configurations,runTrial} from './comparison.mjs';
import {randomBytes} from 'node:crypto';
function* subsets(values,k) {
  if (!k) { yield []; return; }
  for (let i=0;i<=values.length-k;i++)
    for (const rest of subsets(values.slice(i+1),k-1)) yield [values[i],...rest];
}
for (const [k,n] of [[1,1],[2,5],[5,10]]) {
  test('Gu recovery with every '+k+'-of-'+n+' subset',()=>{
    const password=randomBytes(16);
    const {shares,rw}=ret.initialize(password,k,n);
    const {r,a}=ret.request(password);
    const ssid=ret.sessionId();
    const replies=shares.map(x=>ret.respond(ret.storeShare(x),a,ssid));
    let count=0;
    for (const set of subsets(replies,k)) {
      assert.deepEqual(ret.recover(password,r,set.reverse(),k,n),rw);
      count++;
    }
    assert.equal(count,{1:1,2:10,5:252}[k]);
  });
}
test('Gu threshold checks and distinct site inputs',()=>{
  assert.throws(()=>ret.initialize(Buffer.alloc(16),3,2),/threshold/);
  const pw=randomBytes(16);
  const {shares,rw}=ret.initialize(pw,2,5);
  const {r,a}=ret.request(pw);
  const response=ret.respond(ret.storeShare(shares[0]),a,ret.sessionId());
  for(const group of [[response],[response,response],[response,{...response,i:6}]])
    assert.throws(()=>ret.recover(pw,r,group,2,5),/distinct/);
  assert.notDeepEqual(ret.derive(rw,Buffer.from('one.example')),ret.derive(rw,Buffer.from('two.example')));
});
for (const config of configurations) {
  test(config.scheme+' '+config.k+' of '+config.n+' end to end',async()=>{
    const times=await runTrial(config,config.n-1);
    assert.equal(times.client_authentication,times.client_retrieval+times.client_login);
    assert.ok(Object.values(times).every(x=>x>0));
  });
}

import * as blind from './blind.mjs';
import {split,combine} from './storage.mjs';
import {scalar} from './group.mjs';
test('Blind signing matches the locally computed signature across fresh masks',()=>{
  const pair=blind.keyPair(),message=randomBytes(24);
  const expected=blind.localSignature(pair,message);
  for (let i=0;i<3;i++) {
    const state=blind.blind(pair.public,message);
    const response=blind.reply(pair.secret,state.request);
    assert.deepEqual(blind.finish(pair.public,state,response),expected);
  }
});
test('Independent OPRF and local evaluation agree',()=>{
  const key=ret.deviceKey(),pw=randomBytes(16);
  const {r,a}=ret.request(pw);
  assert.deepEqual(ret.deviceFinish(pw,r,ret.deviceReply(key,a)),ret.localOutput(key,pw));
});
for (const [k,n] of [[1,1],[2,5],[5,10]]) {
  test('tSPA recovery with every '+k+'-of-'+n+' subset',()=>{
    const value=scalar(),parts=split(value,k,n);
    let count=0;
    for (const subset of subsets(parts,k)) {
      assert.equal(combine(subset.reverse(),k,n),value);
      count++;
    }
    assert.equal(count,{1:1,2:10,5:252}[k]);
    assert.throws(()=>combine(parts.slice(0,k-1),k,n),/distinct/);
  });
}

import {seal,open} from './storage.mjs';
import {createDecipheriv,webcrypto} from 'node:crypto';

test('Acar and tSPA storage keys match independent Web Crypto HKDF and AES-CTR',async()=>{
  const input=randomBytes(64);
  const seed=await webcrypto.subtle.importKey('raw',input,'HKDF',false,['deriveBits']);
  for (const [scheme,purpose] of [['Acar','login-key'],['tSPA','share']]) {
    const text=randomBytes(scheme==='Acar'?1200:32).toString('hex');
    const encoded=await seal(scheme,text,input);
    const [cipher,counter,salt]=encoded;
    const info=Buffer.from('DiSPP/'+scheme+'/'+purpose+'/AES-256-CTR');
    const raw=await webcrypto.subtle.deriveBits({name:'HKDF',hash:'SHA-512',salt,info},seed,256);
    const dec=createDecipheriv('aes-256-ctr',Buffer.from(raw),counter);
    assert.equal(Buffer.concat([dec.update(Buffer.from(cipher)),dec.final()]).toString(),text);
    assert.equal(await open(scheme,encoded,input),text);
    const again=await seal(scheme,text,input);
    assert.notDeepEqual(again[1],counter);
    assert.notDeepEqual(again[2],salt);
  }
  await assert.rejects(seal('tSPA','example',randomBytes(16)),/protocol output/);
});
