import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/lib/db.ts';
import { resolveEncryptionKey } from '../src/lib/repository/vault.ts';

test('resolveEncryptionKey fails closed in production when missing or malformed and uses ephemeral key in :memory:', () => {
  const env = process.env as Record<string, string | undefined>;
  const prevEnv = env.NODE_ENV;
  const prevKey = env.REPOSITORY_ENCRYPTION_KEY;
  try {
    env.NODE_ENV = 'production';
    delete env.REPOSITORY_ENCRYPTION_KEY;

    // In-memory tests use ephemeral key even in production
    const memKey = resolveEncryptionKey(true);
    assert.equal(memKey.length, 32);

    // Non-memory in production fails closed if key missing
    assert.throws(() => resolveEncryptionKey(false), /REPOSITORY_ENCRYPTION_KEY/);

    // Non-memory in production fails closed if key malformed
    env.REPOSITORY_ENCRYPTION_KEY = 'deadbeef';
    assert.throws(() => resolveEncryptionKey(false), /64/);

    // Valid 64-hex key succeeds
    const validHex = 'a'.repeat(64);
    env.REPOSITORY_ENCRYPTION_KEY = validHex;
    const prodKey = resolveEncryptionKey(false);
    assert.equal(prodKey.toString('hex'), validHex);

    // Non-production allows dev fallback when unset
    env.NODE_ENV = 'development';
    delete env.REPOSITORY_ENCRYPTION_KEY;
    const devKey = resolveEncryptionKey(false);
    assert.equal(devKey.length, 32);
  } finally {
    if (prevEnv === undefined) delete env.NODE_ENV;
    else env.NODE_ENV = prevEnv;
    if (prevKey === undefined) delete env.REPOSITORY_ENCRYPTION_KEY;
    else env.REPOSITORY_ENCRYPTION_KEY = prevKey;
  }
});

test('repository binding isolates owners, encrypts credentials, and queues deep scans without legacy queued_v6 status', async () => {
  const store = await Store.create(':memory:');
  try {
    const a = await store.createUser('a@example.com', 'hash');
    const b = await store.createUser('b@example.com', 'hash');
    const p = await store.createProject(a.id, 'Repo', 'https://example.com/');
    const token = 'github_pat_example_private_value123456789';

    await assert.rejects(() =>
      store.linkRepository(b.id, p.id, { owner: 'acme', name: 'course', branch: 'main', private: true }, token)
    );
    const link = await store.linkRepository(
      a.id,
      p.id,
      { owner: 'acme', name: 'course', branch: 'main', private: true },
      token
    );
    assert.ok(!JSON.stringify(link).includes(token));
    assert.equal(await store.repository(b.id, p.id), null);

    const rawLinks = await store.db.execute('SELECT * FROM repository_links');
    assert.ok(!JSON.stringify(rawLinks.rows).includes(token));

    await assert.rejects(() => store.queueScan(a.id, p.id));
    const job = await store.queueScan(a.id, p.id, { kind: 'repository' });
    assert.equal(job.kind, 'repository');
    assert.equal(job.repository?.id, link.id);
    assert.equal(await store.repositoryCredential(a.id, p.id, link.id), token);
    await assert.rejects(() => store.repositoryCredential(b.id, p.id, link.id));

    const legacyCheck = await store.db.execute("SELECT count(*) AS n FROM scans WHERE status = 'queued_v6'");
    assert.equal(Number(legacyCheck.rows[0].n), 0);

    await store.startScan(job.id);
    await assert.rejects(() =>
      store.linkRepository(a.id, p.id, { owner: 'acme', name: 'other', branch: 'main', private: false }, '')
    );
    await store.unlinkRepository(a.id, p.id);
    assert.equal((await store.ownedScan(a.id, job.id))?.status, 'cancelled');
    assert.equal(await store.repository(a.id, p.id), null);
  } finally {
    await store.close();
  }
});

test('encrypted credentials survive Store reopen with configured REPOSITORY_ENCRYPTION_KEY on :memory: and API configs encrypt cleanly', async () => {
  const prevKey = process.env.REPOSITORY_ENCRYPTION_KEY;
  process.env.REPOSITORY_ENCRYPTION_KEY = '0123456789abcdef'.repeat(4);
  const store = await Store.create(':memory:');
  try {
    const u = await store.createUser('persist@example.com', 'hash');
    const p = await store.createProject(u.id, 'Persist', 'https://example.com/');
    const token = 'github_pat_persistent_private_value123456789';
    const link = await store.linkRepository(
      u.id,
      p.id,
      { owner: 'acme', name: 'course', branch: 'main', private: true },
      token
    );
    assert.equal(await store.repositoryCredential(u.id, p.id, link.id), token);

    const cfg = await store.saveApiConfig(u.id, p.id, {
      origin: 'https://api.example.com',
      proofPath: '/.well-known/aegis-api.txt',
      kind: 'api',
      tokenA: 'token_user_alpha_123456',
      tokenB: 'token_user_beta_654321',
      publicKey: '',
      pathA: '/items/a',
      pathB: '/items/b',
      markerA: 'aegis-test-alpha-1',
      markerB: 'aegis-test-beta-2',
      staging: true,
    });
    const rawCfg = await store.db.execute('SELECT credential FROM api_test_configs');
    assert.ok(!String(rawCfg.rows[0].credential).includes('token_user_alpha_123456'));
    const secret = await store.apiConfigSecret(u.id, p.id, cfg.id);
    assert.equal(secret.tokenA, 'token_user_alpha_123456');

    await store.verifyApiConfig(u.id, p.id, cfg.id);
    const verified = await store.apiConfig(u.id, p.id);
    assert.ok((verified?.verifiedUntil ?? 0) > Date.now());
  } finally {
    if (prevKey === undefined) delete process.env.REPOSITORY_ENCRYPTION_KEY;
    else process.env.REPOSITORY_ENCRYPTION_KEY = prevKey;
    await store.close();
  }
});

test('binding guards and disconnect cancellation do not depend on the 100-report UI limit', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('limit@example.com', 'hash');
    const p = await s.createProject(u.id, 'Limit', 'https://example.com/');
    await s.linkRepository(u.id, p.id, { owner: 'acme', name: 'course', branch: 'main', private: false }, '');
    const scan = await s.queueScan(u.id, p.id, { kind: 'repository' });
    await s.db.execute({ sql: 'UPDATE scans SET created_at = 0 WHERE id = ?', args: [scan.id] });

    for (let i = 0; i < 100; i++) {
      await s.addDemo(u.id, p, {
        findings: [],
        services: [],
        coverage: [],
        pages: [],
        errors: [],
        scope: 'fixture',
        engine: 'fixture',
      });
    }
    await assert.rejects(() =>
      s.linkRepository(u.id, p.id, { owner: 'acme', name: 'other', branch: 'main', private: false }, '')
    );
    await s.unlinkRepository(u.id, p.id);
    assert.equal((await s.ownedScan(u.id, scan.id))?.status, 'cancelled');
  } finally {
    await s.close();
  }
});
