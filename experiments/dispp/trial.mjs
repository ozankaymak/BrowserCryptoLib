import assert from 'node:assert/strict';
import * as op from './opaque.mjs';
import * as ret from './retrieval.mjs';
import {cat,frame} from './group.mjs';

export function runPakeTrial({scheme,k,n},offset,password,id,site,time) {
  const context=cat('DiSPP-OPAQUE',frame(site));
  const target=op.setup(id,context);
  let original, recovered, record, exportKey;
  if (scheme==='Gu') {
    const init=time('client_registration',()=>{
      const {shares,rw}=ret.initialize(password,k,n);
      return {shares,pi:ret.derive(rw,site)};
    });
    original=init.pi;
    const providers=time('provider_setup',()=>init.shares.map(ret.storeShare));
    // Fig. 9 transfers pi through the initialization channel. The target
    // locally executes BOTH sides of OPAQUE enrollment to create its record.
    ({record,exportKey}=time('target_registration',()=>{
      const reg=op.registerStart(init.pi);
      return op.registerFinish(reg,op.registerReply(target,reg.request));
    }));
    const active=Array.from({length:k},(_,j)=>providers[(offset+j)%n]);
    const ssid=ret.sessionId();
    const {r,a}=time('client_retrieval',()=>ret.request(password));
    const replies=time('provider_evaluation',()=>active.map(p=>ret.respond(p,a,ssid)));
    recovered=time('client_retrieval',()=>ret.derive(ret.recover(password,r,replies,k,n),site));
  } else if (scheme==='Jarecki' && k===1 && n===1) {
    const key=time('provider_setup',ret.deviceKey);
    function retrieve(phase,providerTime) {
      const {r,a}=time(phase,()=>ret.request(password));
      const b=time(providerTime,()=>ret.deviceReply(key,a));
      return time(phase,()=>ret.deviceFinish(password,r,b));
    }
    original=retrieve('client_registration','provider_setup');
    const reg=time('client_registration',()=>op.registerStart(original));
    const response=time('target_registration',()=>op.registerReply(target,reg.request));
    ({record,exportKey}=time('client_registration',()=>op.registerFinish(reg,response)));
    recovered=retrieve('client_retrieval','provider_evaluation');
  } else throw Error('Unknown configuration');
  assert.deepEqual(recovered,original);
  const c=time('client_login',()=>op.start(recovered));
  const s=time('target_login',()=>op.reply(target,record,c.ke1));
  const result=time('client_login',()=>op.finish(c,context,s.ke2));
  const accepted=time('target_login',()=>op.accept(s,result.ke3));
  assert.deepEqual(result.session,accepted);
  assert.deepEqual(result.exportKey,exportKey);
}
