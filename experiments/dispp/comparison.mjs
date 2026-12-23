// Research-only, in-process protocol flows. The legs are timed separately
// so that the client's clock never includes a provider or server call.
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {randomBytes,webcrypto,timingSafeEqual} from 'node:crypto';
import bcl from '../../BrowserCrpyoLib.js';
import {cat,frame,hash,scalar} from './group.mjs';
import * as blind from './blind.mjs';
import {split,combine,seal,open} from './storage.mjs';
import * as ret from './retrieval.mjs';
import {runPakeTrial} from './trial.mjs';

const user=Buffer.from('synthetic-user');
const site=Buffer.from('login.example');
const identifier=()=>hash(frame(user),frame(site)).toString('hex');
const input=pw=>cat(frame(user),frame(pw));
const derivePwd=(pw,salt)=>Buffer.from(hash(frame(site),frame(pw),salt).toString('base64url').slice(0,24));
const siteHash=rnd=>hash(Buffer.from(rnd.toString(16).padStart(64,'0'),'hex'),site);
export const configurations=[
  {scheme:'Acar',k:1,n:1},{scheme:'Jarecki',k:1,n:1},{scheme:'Bicakci',k:1,n:1},
  ...[[1,1],[2,5],[5,10]].flatMap(([k,n])=>['tSPA','Gu'].map(scheme=>({scheme,k,n})))
];

function clocks() {
  const t={client_registration:0,client_retrieval:0,client_login:0,provider_setup:0,
           provider_evaluation:0,target_registration:0,target_login:0};
  function time(field,fn) {
    const start=performance.now();
    const val=fn();
    if (val instanceof Promise) return val.then(result=>{
      t[field]+=performance.now()-start;
      return result;
    });
    t[field]+=performance.now()-start;
    return val;
  }
  return {t,time};
}

function retrieveSignature(pair,msg,time,registration=false) {
  const client=registration?'client_registration':'client_retrieval';
  const provider=registration?'provider_setup':'provider_evaluation';
  const state=time(client,()=>blind.blind(pair.public,msg));
  const signed=time(provider,()=>blind.reply(pair.secret,state.request));
  return time(client,()=>blind.finish(pair.public,state,signed));
}

async function acar(password,time) {
  // Server-optimal cloud SPA. The user generates both pairs and wraps
  // the authentication private key before sending it to the provider.
  const init=await time('client_registration',async()=>{
    const login=await bcl.generateSignatureKeys(2048);
    const pair=blind.keyPair();
    const sig=blind.localSignature(pair,password);
    const privateKey=await webcrypto.subtle.exportKey('pkcs8',login.privateKey);
    const encrypted=await seal('Acar',Buffer.from(privateKey).toString('base64'),hash(sig));
    return {svk:login.publicKey,provider:{pair,encrypted,id:identifier()}};
  });
  const target=time('target_registration',()=>({user,svk:init.svk}));
  const provider=time('provider_setup',()=>init.provider);
  const challenge=time('target_login',()=>randomBytes(32).toString('hex'));
  const id=time('client_retrieval',identifier);
  assert.equal(id,provider.id);
  const sig=retrieveSignature(provider.pair,password,time);
  const privateKey=await time('client_retrieval',async()=>{
    const str=await open('Acar',provider.encrypted,hash(sig));
    return webcrypto.subtle.importKey('pkcs8',Buffer.from(str,'base64'),
      {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  });
  // Section 6.1 times Acar's original challenge-only signature.
  const response=await time('client_login',()=>bcl.sign(challenge,privateKey));
  assert.equal(await time('target_login',()=>bcl.verify(challenge,response,target.svk)),true);
}

function bicakci(password,time) {
  // The salt server owns the signing key. Both sessions start with no cache.
  const pair=time('provider_setup',blind.keyPair);
  const first=retrieveSignature(pair,time('client_registration',()=>input(password)),time,true);
  const pwd=time('client_registration',()=>derivePwd(password,first));
  const record=time('target_registration',()=>Buffer.from(pwd));
  const salt=retrieveSignature(pair,time('client_retrieval',()=>input(password)),time);
  const login=time('client_login',()=>derivePwd(password,salt));
  assert.deepEqual(salt,first);
  assert.ok(time('target_login',()=>timingSafeEqual(login,record)));
}

async function tspa(password,k,n,offset,time) {
  const init=await time('client_registration',async()=>{
    const rnd=scalar(true);
    const providers=[];
    for(const {i,value} of split(rnd,k,n)) {
      const key=ret.deviceKey();
      const encoded=await seal('tSPA',value,ret.localOutput(key,password));
      providers.push({i,key,encoded});
    }
    return {providers,pwd:siteHash(rnd)};
  });
  const record=time('target_registration',()=>Buffer.from(init.pwd));
  const stored=time('provider_setup',()=>init.providers.map(p=>({...p})));
  const active=Array.from({length:k},(_,j)=>stored[(offset+j)%n]);
  const shares=[];
  for(const provider of active) {
    const {r,a}=time('client_retrieval',()=>ret.request(password));
    const {i,b,encoded}=time('provider_evaluation',()=>({
      i:provider.i,b:ret.deviceReply(provider.key,a),encoded:provider.encoded
    }));
    shares.push(await time('client_retrieval',async()=>{
      const key=ret.deviceFinish(password,r,b);
      return {i,value:await open('tSPA',encoded,key)};
    }));
  }
  const rnd=time('client_retrieval',()=>combine(shares,k,n));
  const login=time('client_login',()=>siteHash(rnd));
  assert.ok(time('target_login',()=>timingSafeEqual(login,record)));
}

export async function runTrial(config,offset=0) {
  const {scheme,k,n}=config;
  const {time,t}=clocks();
  const password=randomBytes(16);
  if (scheme==='Gu'||scheme==='Jarecki') runPakeTrial(config,offset,password,user,site,time);
  else if (scheme==='tSPA') await tspa(password,k,n,offset,time);
  else if (scheme==='Bicakci' && k===1 && n===1) bicakci(password,time);
  else if (scheme==='Acar' && k===1 && n===1) await acar(password,time);
  else throw Error('Unknown configuration');
  t.client_authentication=t.client_retrieval+t.client_login;
  return t;
}
