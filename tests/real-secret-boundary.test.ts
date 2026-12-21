import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { NextRequest } from 'next/server';
import { getStore } from '../src/lib/db';
import { runRepositoryJob } from '../src/lib/repository/job';
import { GET as getState } from '../src/app/api/state/route.ts';
import { GET as getScan } from '../src/app/api/scans/[id]/route.ts';

// Deliberately fake provider-format values. Exercise real worker and real Store/libSQL
// boundaries with no simulated API response.
test('real scan path persists normalized findings and exposes no full secret to logs, DB or Store outputs', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'aegis-boundary-'));
  const dbPath = join(dir, 'aegis.sqlite');
  const secrets = [
    '\u0073k_live_1234567890abcdef',
    'sk-proj-' + 'a'.repeat(40),
    'ghp_' + 'b'.repeat(30),
    'AKIAABCDEFGHIJKLMNOP',
    'FAKE-OPAQUE-CREDENTIAL-DO-NOT-USE-1234',
  ];
  const body = secrets.map((s, i) => 'export const credential' + i + '=' + JSON.stringify(s) + ';').join('\n');
  const sourceFile = 'src/' + secrets[0] + '.ts';
  const sha = createHash('sha1').update('blob ' + Buffer.byteLength(body) + '\0' + body).digest('hex');
  const consoleLines: string[] = [];
  for (const method of ['log', 'warn', 'error', 'info', 'debug'] as const) {
    t.mock.method(console, method, (...args: unknown[]) => {
      consoleLines.push(args.map(String).join(' '));
    });
  }
  const streamLines: string[] = [];
  for (const stream of [process.stdout, process.stderr]) {
    const write = stream.write.bind(stream);
    t.mock.method(stream, 'write', (chunk: unknown, ...args: unknown[]) => {
      streamLines.push(Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk));
      return Reflect.apply(write, stream, [chunk, ...args]);
    });
  }

  process.env.TURSO_DATABASE_URL = dbPath;
  const store = await getStore();
  try {
    const user = await store.createUser('secret-boundary@example.com', 'fixture-password-hash');
    const project = await store.createProject(user.id, 'Boundary', 'https://example.com');
    await store.linkRepository(
      user.id,
      project.id,
      { owner: 'fixture', name: 'boundary', branch: 'main', private: false },
      ''
    );
    const queued = await store.queueScan(user.id, project.id, { kind: 'repository' });
    const job = (await store.startScan(queued.id))!;

    const snapshots: string[] = [];
    const publish = store.progress.bind(store);
    store.progress = async (id, stage, result) => {
      snapshots.push(JSON.stringify({ stage, result }));
      await publish(id, stage, result);
    };

    await runRepositoryJob(store, job, {
      reader: {
        snapshot: async () => ({
          commit: 'a'.repeat(40),
          tree: 'b'.repeat(40),
          truncated: false,
          excluded: 0,
          files: [{ path: sourceFile, sha, size: Buffer.byteLength(body), mode: '100644' }],
        }),
        blob: async () => body,
      },
      apiHttpTransport: async () => {
        throw new Error('Unexpected external API request in fixture');
      },
    });

    const scan = (await store.ownedScan(user.id, job.id))!;
    assert.equal(scan.status, 'completed');
    assert.ok(scan.result?.normalizedFindings?.some((f) => f.rule === 'repo.secret'));
    assert.equal(scan.result?.findingNormalization?.version, 1);
    assert.ok(snapshots.length > 0);
    assert.ok(scan.result!.events!.length > 0);

    const sessionToken = await store.createSession(user.id);
    const cookieHeader = `aegis_session=${sessionToken}`;
    const stateRes = await getState(
      new NextRequest('http://localhost:3000/api/state', {
        headers: { Cookie: cookieHeader },
      })
    );
    assert.equal(stateRes.status, 200);
    const stateBody = await stateRes.text();
    assert.ok(JSON.parse(stateBody).scans.some((s: { id: string }) => s.id === job.id));

    const scanRes = await getScan(
      new NextRequest(`http://localhost:3000/api/scans/${job.id}`, {
        headers: { Cookie: cookieHeader },
      }),
      { params: Promise.resolve({ id: job.id }) }
    );
    assert.equal(scanRes.status, 200);
    const scanBody = await scanRes.text();
    assert.equal(JSON.parse(scanBody).scan.id, job.id);
    const apiBody = stateBody + '\n' + scanBody;

    const dbDump = JSON.stringify({
      scans: (await store.db.execute('SELECT * FROM scans')).rows,
      findings: (await store.db.execute('SELECT * FROM scan_findings')).rows,
      events: (await store.db.execute('SELECT * FROM scan_events')).rows,
    });
    const logs = JSON.stringify({
      consoleLines,
      streamLines,
      events: scan.result!.events,
      snapshots,
    });

    for (const secret of secrets) {
      assert.ok(!apiBody.includes(secret));
      assert.ok(!dbDump.includes(secret));
      assert.ok(!logs.includes(secret));
      for (const file of readdirSync(dir)) {
        assert.ok(!readFileSync(join(dir, file)).includes(Buffer.from(secret)));
      }
    }
  } finally {
    await store.close();
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {
      // Windows libSQL native handle may release after event loop tick
    }
  }
});
