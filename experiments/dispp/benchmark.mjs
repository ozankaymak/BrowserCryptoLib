import {createHash} from 'node:crypto';
import {mkdirSync, readFileSync, writeFileSync, readdirSync} from 'node:fs';
import os from 'node:os';
import {configurations,runTrial} from './comparison.mjs';

import {storageKdf} from './storage.mjs';

const rounds=100, warmup=12;
const started=new Date().toISOString();
const path='results/'+started.replaceAll(':','-');
const digest=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
const files=readdirSync('.').filter(f=>/\.(json|mjs)$/.test(f)).sort();
files.push('../../BrowserCrpyoLib.js','../../node_modules/big-integer/BigInteger.js');
const env={started,storageKdf, cpu:os.cpus()[0].model, logicalCpus:os.cpus().length,
  memoryBytes:os.totalmem(), system:os.version(), platform:os.platform(), arch:os.arch(),
  versions:process.versions, warmup, rounds, sourceSHA256:Object.fromEntries(files.map(f=>[f,digest(f)]))};
const samples=[];
for (let round=-warmup;round<rounds;round++) {
  for (let slot=0;slot<configurations.length;slot++) {
    const config=configurations[(round+warmup+slot)%configurations.length];
    const times=await runTrial(config,round+warmup);
    if (round>=0) samples.push({...config,round:round+1,slot:slot+1,...times});
  }
}
env.finished=new Date().toISOString();
mkdirSync('results',{recursive:true});
mkdirSync(path);
const save=(name,data)=>writeFileSync(path+'/'+name,data);
save('environment.json',JSON.stringify(env,null,2)+'\n');
const columns=Object.keys(samples[0]);
const metrics=columns.slice(5);
save('trials.csv',[columns.map(k=>metrics.includes(k)?k+'_ms':k).join(','),
  ...samples.map(row=>columns.map(k=>row[k]).join(','))].join('\n')+'\n');
const summary=['scheme,k,n,metric,trials,mean_ms,median_ms,p95_ms'];
const report=['# Client computation times','',
  'Medians in milliseconds across '+rounds+' trials per configuration, following '+warmup+' warm-ups. '+
  env.cpu+', Node '+process.version+'. Acar and tSPA use '+storageKdf+' for storage keys. Authentication includes retrieval and the login step.','',
  '| Scheme | Providers | Registration | Retrieval | Login step | Authentication | Authentication p95 |',
  '|---|---:|---:|---:|---:|---:|---:|'];
for (const {scheme,k,n} of configurations) {
  const group=samples.filter(r=>r.scheme===scheme && r.k===k && r.n===n);
  const stats={};
  for (const metric of metrics) {
    const values=group.map(r=>r[metric]).sort((a,b)=>a-b);
    const m=values.length;
    const mean=values.reduce((s,x)=>s+x,0)/m;
    const median=(values[Math.floor((m-1)/2)]+values[Math.floor(m/2)])/2;
    const p95=values[Math.ceil(.95*m)-1];
    summary.push([scheme,k,n,metric,m,mean,median,p95].join(','));
    stats[metric]={median,p95};
  }
  const med=key=>stats['client_'+key].median.toFixed(3);
  report.push('| '+[scheme,k+' of '+n,med('registration'),med('retrieval'),med('login'),
    med('authentication'),stats.client_authentication.p95.toFixed(3)].join(' | ')+' |');
}
report.push('','Each total is computed within a trial before taking the median. Component medians may therefore differ from the total when added.',
  '', 'Gu 1 of 1 is a boundary case. Gu delegates password-file creation to the target during registration. See the README for timing boundaries and limitations.');
save('summary.csv',summary.join('\n')+'\n');
save('results.md',report.join('\n'));
console.log(path+'\n'+report.join('\n'));
