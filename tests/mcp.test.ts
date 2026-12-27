import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/lib/db.ts';
import {
  createApiToken,
  revokeApiToken,
  verifyApiToken,
} from '../src/lib/db-extensions.ts';
import { handleMcpRequest, MCP_PROTOCOL_VERSION } from '../src/lib/mcp.ts';

test('api_tokens create, verify by hash, enforce expiry and revocation', async () => {
  const store = await Store.create(':memory:');
  try {
    const user = await store.createUser('agent@example.com', 'hash');
    const { token, info } = await createApiToken(store, user.id, {
      name: 'Claude Code',
      scopes: ['read'],
      expiresInDays: 7,
    });
    assert.ok(token.startsWith('kst_'));
    assert.ok(!info.prefix.includes(token.slice(15)));

    const ok = await verifyApiToken(store, token);
    assert.equal(ok?.ownerId, user.id);
    assert.deepEqual(ok?.scopes, ['read']);

    assert.equal(await verifyApiToken(store, 'kst_invalid_token_value_123456'), null);
    assert.equal(await verifyApiToken(store, token, (info.expires_at ?? 0) + 1000), null);

    await revokeApiToken(store, user.id, info.id);
    assert.equal(await verifyApiToken(store, token), null);
  } finally {
    await store.close();
  }
});

test('MCP handler supports initialize, tools/list (10 tools), scope enforcement, and redaction', async () => {
  const store = await Store.create(':memory:');
  try {
    const user = await store.createUser('mcp@example.com', 'hash');
    const project = await store.createProject(user.id, 'MySite', 'https://mysite.example/');
    const readAuth = { tokenId: 't1', ownerId: user.id, scopes: ['read' as const] };

    // Initialize
    const initRes = await handleMcpRequest(
      { jsonrpc: '2.0', id: 1, method: 'initialize' },
      store,
      readAuth,
    );
    assert.equal(
      (initRes?.result as { protocolVersion: string }).protocolVersion,
      MCP_PROTOCOL_VERSION,
    );

    // Tools list
    const listRes = await handleMcpRequest(
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      store,
      readAuth,
    );
    const tools = (listRes?.result as { tools: { name: string }[] }).tools;
    assert.equal(tools.length, 10);

    // Notification returns null
    const notifRes = await handleMcpRequest(
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      store,
      readAuth,
    );
    assert.equal(notifRes, null);

    // Read tool succeeds
    const projectsRes = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'kestrel_list_projects', arguments: {} },
      },
      store,
      readAuth,
    );
    const parsedProjects = JSON.parse(
      (projectsRes?.result as { content: { text: string }[] }).content[0].text,
    ) as { projects: { id: string }[] };
    assert.equal(parsedProjects.projects[0].id, project.id);

    // Scope enforcement blocks manage tool on read-only token
    const denied = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'kestrel_add_project',
          arguments: { name: 'New', url: 'https://new.example/' },
        },
      },
      store,
      readAuth,
    );
    assert.equal(denied?.error?.code, -32003);

    // Trigger scan works with scan scope and invokes onScanQueued callback
    await store.verifyProject(user.id, project.id);
    let queuedId = '';
    const scanRes = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'kestrel_trigger_scan',
          arguments: { projectId: project.id, kind: 'url' },
        },
      },
      store,
      {
        tokenId: 't2',
        ownerId: user.id,
        scopes: ['read', 'scan'],
        onScanQueued: (id) => {
          queuedId = id;
        },
      },
    );
    assert.ok(queuedId.length > 0);
    const scanPayload = JSON.parse(
      (scanRes?.result as { content: { text: string }[] }).content[0].text,
    ) as { scanId: string };
    assert.equal(scanPayload.scanId, queuedId);

    // Findings tool includes untrusted-data notice
    const findingsRes = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'kestrel_get_scan_findings', arguments: { scanId: queuedId } },
      },
      store,
      readAuth,
    );
    const findingsText = (findingsRes?.result as { content: { text: string }[] }).content[0].text;
    assert.ok(findingsText.includes('UNTRUSTED_DATA_NOTICE'));
  } finally {
    await store.close();
  }
});
