import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { verifyApiToken } from '@/lib/db-extensions';
import { handleMcpRequest, MCP_MAX_BODY_BYTES, type JsonRpcRequest } from '@/lib/mcp';
import { runScanInBackground } from '@/lib/scan-runner';
import { scheduleAfter } from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

async function readLimitedMcpBody(req: NextRequest): Promise<JsonRpcRequest | null> {
  const reader = req.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    bytes += value.byteLength;
    if (bytes > MCP_MAX_BODY_BYTES) {
      await reader.cancel();
      throw new Error('PAYLOAD_TOO_LARGE');
    }
    chunks.push(value);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return null;
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const reqObj = parsed as Partial<JsonRpcRequest>;
  if (reqObj.jsonrpc !== '2.0' || typeof reqObj.method !== 'string') return null;
  return reqObj as JsonRpcRequest;
}

export async function POST(req: NextRequest) {
  const authHeader = req.headers.get('authorization') ?? '';
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match) {
    return NextResponse.json({ error: 'Missing Bearer API token' }, { status: 401 });
  }

  const store = await getStore();
  const verified = await verifyApiToken(store, match[1]);
  if (!verified) {
    return NextResponse.json({ error: 'Invalid, expired, or revoked API token' }, { status: 401 });
  }

  if (!(await store.allow(`mcp-req:${verified.id}`, 60, 60_000))) {
    return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
  }

  let body: JsonRpcRequest | null;
  try {
    body = await readLimitedMcpBody(req);
  } catch (err) {
    if (err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE') {
      return NextResponse.json(
        { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload exceeds 128 KiB limit' } },
        { status: 413 },
      );
    }
    return NextResponse.json(
      { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } },
      { status: 400 },
    );
  }

  if (!body) {
    return NextResponse.json(
      { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' } },
      { status: 400 },
    );
  }

  const response = await handleMcpRequest(body, store, {
    tokenId: verified.id,
    ownerId: verified.ownerId,
    scopes: verified.scopes,
    onScanQueued: (scanId) => {
      scheduleAfter(() => runScanInBackground(scanId));
    },
  });

  if (response === null) {
    return new NextResponse(null, { status: 202 });
  }
  return NextResponse.json(response);
}

export async function GET() {
  return NextResponse.json(
    {
      name: 'kestrel-mcp',
      transport: 'streamable-http',
      hint: 'Send JSON-RPC 2.0 POST requests with Authorization: Bearer kst_...',
    },
    { status: 405, headers: { allow: 'POST' } },
  );
}
