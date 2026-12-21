import {test} from 'node:test';import assert from 'node:assert/strict';import {discoverApiReferences} from '../src/lib/api-discovery';
const source='https://github.com/acme/site/blob/abc/src/client.ts';
test('finds independent Supabase and fetch/axios API origins automatically with source positions',()=>{const out=discoverApiReferences('src/client.ts',`import {createClient} from '@supabase/supabase-js';\nconst supabase = createClient('https://sample.supabase.co','sb_publishable_fixture');\nfetch('https://api.example.com/v1/items?key=secretValue'); axios.get('/api/profile');`,source,'https://site.example.com/');assert.deepEqual(out.services.map(s=>s.origin).sort(),['https://api.example.com','https://sample.supabase.co','https://site.example.com']);assert.ok(out.checks.some(c=>c.rule==='security.api-discovery'&&c.line===2));assert.ok(!JSON.stringify(out).includes('secretValue'));assert.ok(out.services.some(s=>s.paths.includes('/api/profile')));});
test('ignores commented calls, documentation strings and ordinary external assets',()=>{const out=discoverApiReferences('a.ts',`// fetch('https://api.fake.example/')\nconst docs="https://docs.example.com/api"; const photo="https://cdn.example.com/photo.png";`,source,'https://site.example.com');assert.equal(out.services.length,0);});
test('finds Supabase URL config without persisting public/privileged credentials',()=>{const out=discoverApiReferences('.env',`VITE_SUPABASE_URL=https://separate.supabase.co\nSUPABASE_SERVICE_ROLE_KEY=sb_secret_${'x'.repeat(30)}\n`,source,'https://site.example.com');assert.equal(out.services[0]?.origin,'https://separate.supabase.co');assert.ok(!JSON.stringify(out).includes('sb_secret_'));});
test('never returns credentialed or private URLs; flags API HTTP transport as a reference indicator',()=>{const out=discoverApiReferences('a.ts',`fetch('https://user:password@api.example.com/data'); fetch('http://127.0.0.1/api'); fetch('http://api.example.com/data');`,source,'https://site.example.com');assert.equal(out.services.length,1);assert.equal(out.services[0].origin,'http://api.example.com');assert.ok(out.findings.some(f=>f.rule==='security.api-reference-https'));assert.ok(!JSON.stringify(out).includes('password'));});
test('JSON API keys and axios baseURL are recognized without generic dependency URLs',()=>{const out=discoverApiReferences('config.json',JSON.stringify({apiUrl:'https://api.example.com/v1',dependencies:{package:'https://download.example.com/a.tgz'}}),source,'https://site.example.com');assert.equal(out.services.length,1);const js=discoverApiReferences('a.ts',`const client=axios.create({baseURL:'https://api.example.com/v2'});`,source,'https://site.example.com');assert.equal(js.services[0].paths[0],'/v2');});
test('repository job discovers API without API configuration or external requests', async () => {
  const { Store } = await import('../src/lib/db');
  const { runRepositoryJob } = await import('../src/lib/repository/job');
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('auto@example.com', 'hash');
    const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
    await s.linkRepository(u.id, p.id, { owner: 'acme', name: 'site', branch: 'main', private: false }, '');
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository' });
    const job = (await s.startScan(queued.id))!;
    const code = "const API_URL='https://separate.supabase.co'; fetch('/api/profile')";
    let external = 0;
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => ({
          commit: 'a'.repeat(40),
          tree: 'b'.repeat(40),
          truncated: false,
          excluded: 0,
          files: [{ path: 'src/api.ts', size: code.length, sha: 'c'.repeat(40), mode: '100644' }],
        }),
        blob: async () => code,
      },
      apiHttpTransport: async (url, opts) => ({
        url,
        status: opts?.method === 'HEAD' ? 401 : 204,
        headers: {},
        body: '',
        bytes: 0,
        elapsedMs: 1,
      }),
      apiTransport: async () => {
        external++;
        throw new Error('must not request discovered API');
      },
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(external, 0);
    assert.equal(r.apiDiscovery?.origins, 2);
    assert.ok(r.services.some((x) => x.origin === 'https://separate.supabase.co'));
    assert.ok(r.checks?.some((c) => c.rule === 'security.api-discovery'));
  } finally {
    await s.close();
  }
});
test('website HTML, collected JS and observed API requests contribute discovery evidence',async()=>{const {analyze}=await import('../src/lib/audit');for(const [url,body,mime]of [['https://site.example.com/','<script>fetch("https://api.example.com/v1")</script>','text/html'],['https://site.example.com/app.js','fetch("https://api.example.com/v1")','text/plain']]){const out=analyze({url,body,headers:{'content-type':mime},status:200,bytes:body.length,elapsedMs:1});assert.ok(out.checks.some(c=>c.rule==='security.api-discovery'));assert.ok(out.services.some(s=>s.origin==='https://api.example.com'));}});
test('minified Supabase literals still reveal a separate API without semantic variable names',()=>{const out=discoverApiReferences('bundle.js','const a="https://bundle.supabase.co";',source,'https://site.example.com');assert.equal(out.services[0]?.origin,'https://bundle.supabase.co');});
test('URL source API service type promotes a generic external reference',async()=>{const {analyze}=await import('../src/lib/audit');const body='fetch("https://api.example.com/v1")';const out=analyze({url:'https://site.example.com/app.js',status:200,body,bytes:body.length,elapsedMs:1,headers:{'content-type':'text/javascript'}});assert.match(out.services[0].type,/API/);});
test('limited discovery files do not prevent their own or later services being merged', async () => {
  const { Store } = await import('../src/lib/db');
  const { runRepositoryJob } = await import('../src/lib/repository/job');
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('caps@example.com', 'hash');
    const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
    await s.linkRepository(u.id, p.id, { owner: 'acme', name: 'site', branch: 'main', private: false }, '');
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository' });
    const job = (await s.startScan(queued.id))!;
    const many = Array.from({ length: 21 }, (_, i) => `fetch('https://api${i}.example.com/data')`).join(';');
    const later = "fetch('https://later.example.com/api')";
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => ({
          commit: 'a'.repeat(40),
          tree: 'b'.repeat(40),
          truncated: false,
          excluded: 0,
          files: ['a.ts', 'b.ts'].map((path) => ({
            path,
            size: many.length,
            sha: 'c'.repeat(40),
            mode: '100644',
          })),
        }),
        blob: async (f) => (f.path === 'a.ts' ? many : later),
      },
      apiHttpTransport: async (url) => ({ url, status: 204, headers: {}, body: '', bytes: 0, elapsedMs: 1 }),
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(r.apiDiscovery?.limited, true);
    assert.ok(r.services.length >= 20);
    assert.ok(r.services.some((x) => x.origin === 'https://later.example.com'));
  } finally {
    await s.close();
  }
});
test('URL job retains one transport check for each discovered origin', async () => {
  const { Store } = await import('../src/lib/db');
  const { runJob } = await import('../src/lib/jobs');
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('url@example.com', 'hash');
    const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
    await s.verifyProject(u.id, p.id);
    const queued = await s.queueScan(u.id, p.id, { mode: 'quick', maxPages: 1 });
    const job = (await s.startScan(queued.id))!;
    const body = '<html><script>fetch("http://api.example.com/v1"); fetch("https://other.example.com/v1");</script></html>';
    await runJob(
      s,
      job,
      async (url) => ({ url, status: 200, body, bytes: body.length, elapsedMs: 1, headers: { 'content-type': 'text/html' } }),
      0,
      {
        crtshTransport: async () => '[]',
        apiHttpTransport: async (url) => ({ url, status: 204, headers: {}, body: '', bytes: 0, elapsedMs: 1 }),
      }
    );
    const rows =
      (await s.ownedScan(u.id, job.id))!.result?.checks?.filter((c) => c.rule === 'security.api-reference-https') ?? [];
    assert.equal(rows.length, 2);
    assert.ok(rows.some((c) => c.status === 'fail'));
  } finally {
    await s.close();
  }
});
test('page evaluation retains each API origin reference and transport check',async()=>{const {analyze}=await import('../src/lib/audit');const out=analyze({url:'https://site.example.com/',status:200,body:'<html><script>fetch("http://api.example.com/a");fetch("https://other.example.com/b")</script></html>',bytes:96,elapsedMs:1,headers:{'content-type':'text/html'}});assert.equal(out.checks.filter(c=>c.rule==='security.api-reference-https').length,2);assert.ok(out.findings.some(f=>f.rule==='security.api-reference-https'));});
test('JSON discovery records the actual source line and all accepted paths',()=>{const out=discoverApiReferences('config.json','{\n "apiUrl":"https://api.example.com/v1",\n "endpoint":"https://api.example.com/v2"\n}',source,'https://site.example.com');assert.equal(out.checks.find(c=>c.rule==='security.api-discovery')?.line,2);assert.ok(out.checks.find(c=>c.rule==='security.api-discovery')?.evidence.includes('/v2'));});
test('secret query values do not prevent safe origin discovery or leak into reports',()=>{const out=discoverApiReferences('a.ts',"fetch('https://api.example.com/data?api_key=private-credential-value')",source,'https://site.example.com');assert.equal(out.services[0]?.origin,'https://api.example.com');assert.ok(!JSON.stringify(out).includes('private-credential-value'));});
test('merging service status promotes reference to request and never demotes request to reference',async()=>{
 const {mergeApiServices}=await import('../src/lib/api-discovery');
 const refFirst=[{origin:'https://api.example.com',type:'API',source:'https://site.example.com/app.js',status:'observed_reference' as const,paths:['/v1']}];
 mergeApiServices(refFirst,[{origin:'https://api.example.com',type:'API مرصود',source:'https://site.example.com',status:'observed_request' as const,paths:['/v1/data']}]);
 assert.equal(refFirst[0].status,'observed_request');
 assert.deepEqual(refFirst[0].paths,['/v1','/v1/data']);

 const reqFirst=[{origin:'https://api.example.com',type:'API مرصود',source:'https://site.example.com',status:'observed_request' as const,paths:['/v1/data']}];
 mergeApiServices(reqFirst,[{origin:'https://api.example.com',type:'API',source:'https://site.example.com/app.js',status:'observed_reference' as const,paths:['/v1']}]);
 assert.equal(reqFirst[0].status,'observed_request');
 assert.deepEqual(reqFirst[0].paths,['/v1/data','/v1']);
});
