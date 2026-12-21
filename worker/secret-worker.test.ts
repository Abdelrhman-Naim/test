import {test} from 'node:test';import assert from 'node:assert/strict';import {normalizeLegacyResult} from '../src/lib/findings-adapter';import {scanBundle} from './checks/secrets/bundle';import type {ScanResult,Scan} from '../src/lib/types';
test('local secret scanner reaches real normalizer and legacy report without full values',async()=>{
 const bundleFindings=scanBundle([{path:'public/deleted-secret.js',content:'export const k = "\u0073k_live_FAKEONLYNOTREALCREDENTIAL1234";'}]);
 const result:ScanResult={engine:'test-only',secretTools:[{tool:'bundle',state:'ok',findings:bundleFindings.map(f=>({rule:f.rule,category:f.category,severity:f.severity,location:f.location,evidence:f.redactedEvidence,fix:f.fix}))}],findings:[],services:[],coverage:[],pages:[],errors:[],scope:'https://github.com/fixture/repo'};
 const normalized=normalizeLegacyResult(result);
 assert.equal(normalized.normalizedFindings?.length,1);
 assert.equal(normalized.findings.length,1);
 assert.equal(normalized.findings[0].file,'public/deleted-secret.js');
 assert.ok(!JSON.stringify(normalized).includes('\u0073k_live_FAKEONLYNOTREALCREDENTIAL1234'));
 assert.equal(normalizeLegacyResult(normalized).findings.length,1);
});
import {Store} from '../src/lib/db';import {runRepositoryJob} from '../src/lib/repository/job';import {mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';import {LocalReader} from '../benchmark/local-reader';
test('real Worker persistence/log/API result boundaries contain no complete parser secret',async()=>{
 const root=await mkdtemp(join(tmpdir(),'secret-boundary-')),before={...process.env};
 Object.assign(process.env,{BENCHMARK_MODE:'1',NODE_ENV:'test'});
 const store=await Store.create(':memory:');
 try{
  await mkdir(join(root,'public'),{recursive:true});
  await writeFile(join(root,'index.ts'),'export const ordinary = true;');
  await writeFile(join(root,'public','deleted-secret.js'),'export const key = "\u0073k_live_FAKEONLYNOTREALCREDENTIAL1234";');
  const user=await store.createUser('secret-boundary@example.invalid','test-password'),p=await store.createProject(user.id,'secret-boundary','https://example.com');
  await store.linkRepository(user.id,p.id,{owner:'fixture',name:'repo',branch:'main',private:false},'');
  const queued=await store.queueScan(user.id,p.id,{kind:'repository'});
  const job=(await store.startScan(queued.id))!;
  await runRepositoryJob(store,job,{reader:new LocalReader(root)});
  const api=(await store.ownedScan(user.id,job.id))!;
  assert.ok(api.result?.findings.some(f=>f.file==='public/deleted-secret.js'));
  const db=(await store.db.execute({sql:'SELECT summary_json,stage,error FROM scans WHERE id=?',args:[job.id]})).rows[0];
  for(const value of [db,api,api.result?.events])assert.ok(!JSON.stringify(value).includes('\u0073k_live_FAKEONLYNOTREALCREDENTIAL1234'));
  assert.ok(JSON.stringify(api).includes('sk_l********1234'));
 }finally{await store.close();process.env=before;await rm(root,{recursive:true,force:true});}
});
import {markdownReport} from '../src/lib/prompts';
test('failed local secret sources are explicitly incomplete in downloaded reports',()=>{const result:ScanResult={engine:'fixture',findings:[],services:[],coverage:[],pages:[],errors:[],scope:'https://example.com',secretTools:[{tool:'bundle',state:'incomplete',findings:[]}]};const scan={id:'fixture',status:'completed',result,created_at:0,stage:'done'} as Scan;assert.ok(markdownReport(scan).includes('bundle | incomplete'));});
test('independent dev overlap keeps one same-location exposure and retains source fingerprints',()=>{const prior={id:'old',rule:'repo.secret',category:'secrets' as const,severity:'high' as const,confidence:'high' as const,title:'Existing exposure',description:'fixture',url:'https://github.com/fixture/repo',file:'public/dev.js',line:1,evidence:'One secret pattern',recommendation:'Rotate',checks:[]};const result:ScanResult={engine:'fixture',findings:[prior],services:[],coverage:[],pages:[],errors:[],scope:prior.url,secretTools:[{tool:'bundle',state:'ok',findings:[{rule:'secret.bundle',category:'secret',severity:'high',location:'public/dev.js:1',evidence:'Credential fingerprint: sk_l********1234',fix:'Rotate'}]}]};const normalized=normalizeLegacyResult(result);assert.equal(normalized.findings.length,1);assert.equal(normalized.normalizedFindings?.length,1);assert.ok(normalized.normalizedFindings?.[0].tool.includes('bundle'));assert.ok(JSON.stringify(normalized.secretTools).includes('sk_l********1234'));});
test('URL aggregate overlaps retain one canonical finding and merge tool sources',()=>{const result:ScanResult={engine:'fixture',findings:[{id:'old',rule:'security.secret',category:'secrets',severity:'high',confidence:'high',title:'Existing exposure',description:'fixture',url:'https://example.com/dev.js',evidence:'One pattern',recommendation:'Rotate',checks:[]}],services:[],coverage:[],pages:[],errors:[],scope:'https://example.com',secretTools:[{tool:'bundle',state:'ok',findings:[{rule:'secret.bundle',category:'secret',severity:'high',location:'https://example.com/dev.js:7',evidence:'Credential fingerprint: sk_l********1234',fix:'Rotate'}]}]};const out=normalizeLegacyResult(result);assert.equal(out.normalizedFindings?.length,1);assert.ok(out.normalizedFindings?.[0].tool.includes('bundle'));assert.equal(out.secretTools?.[0].findings[0].location,'https://example.com/dev.js:7');});
test('secret overlap never reclassifies a non-secret finding on the same line',()=>{
 const out=normalizeLegacyResult({
  engine:'fixture',
  secretTools:[{tool:'bundle',state:'ok',findings:[{rule:'secret.bundle',category:'secret',severity:'high',location:'dev.ts:1',evidence:'Credential fingerprint: sk_l********1234',fix:'Rotate'}]}],
  findings:[{id:'old',rule:'repo.eval',category:'code_auth_db',severity:'medium',confidence:'high',title:'eval',description:'fixture',url:'https://example.com',file:'dev.ts',line:1,evidence:'eval(x)',recommendation:'avoid eval',checks:[]}],
  services:[],coverage:[],pages:[],errors:[],scope:'https://example.com'
 });
 assert.ok(out.normalizedFindings?.some(f=>f.rule==='repo.eval'&&f.category==='code_auth_db'));
 assert.ok(out.normalizedFindings?.some(f=>f.rule==='secret.bundle'&&f.category==='secret'));
});
