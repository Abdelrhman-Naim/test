import { createHash } from 'node:crypto';
import { after, NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { redactText } from '../../../packages/findings/redact';
import type { Store, User } from '@/lib/db';
import { HttpError } from '@/lib/errors';
import { redact } from '@/lib/redaction';
import type { Project, Scan } from '@/lib/types';

export { HttpError };
export const SESSION_COOKIE_NAME = 'aegis_session';

export function fail(status: number, message: string): never {
  throw new HttpError(status, message);
}

function firstHeaderValue(req: NextRequest, name: string): string | undefined {
  const value = req.headers.get(name)?.split(',')[0]?.trim();
  return value || undefined;
}

function normalizeOriginEntry(raw: string): string {
  const withScheme =
    raw.startsWith('http://') || raw.startsWith('https://') ? raw : `https://${raw}`;
  return new URL(withScheme).origin;
}

function forwardedOrigin(req: NextRequest): string | null {
  const host = firstHeaderValue(req, 'x-forwarded-host');
  if (!host || /[\s/@?#\\]/.test(host)) return null;
  const rawProto = firstHeaderValue(req, 'x-forwarded-proto')?.toLowerCase();
  const reqProto = new URL(req.url).protocol.replace(/:$/, '');
  const proto =
    rawProto === undefined
      ? reqProto === 'https'
        ? 'https'
        : 'http'
      : rawProto === 'http' || rawProto === 'https'
        ? rawProto
        : null;
  if (!proto) return null;
  try {
    const parsed = new URL(`${proto}://${host}`);
    if (
      parsed.username ||
      parsed.password ||
      parsed.pathname !== '/' ||
      parsed.search ||
      parsed.hash
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function resolveAllowedOrigins(req: NextRequest): string[] {
  const appOrigin = process.env.APP_ORIGIN?.trim();
  if (appOrigin) return [new URL(appOrigin).origin];

  const vercelHosts = [
    process.env.VERCEL_URL?.trim(),
    process.env.VERCEL_PROJECT_PRODUCTION_URL?.trim(),
    process.env.VERCEL_BRANCH_URL?.trim(),
  ].filter((v): v is string => Boolean(v));
  if (vercelHosts.length > 0) {
    return [...new Set(vercelHosts.map(normalizeOriginEntry))];
  }

  return [forwardedOrigin(req) ?? new URL(req.url).origin];
}

export function resolveAppOrigin(req: NextRequest): string {
  const allowed = resolveAllowedOrigins(req);
  const reqOrigin = req.headers.get('origin');
  if (reqOrigin && allowed.includes(reqOrigin)) {
    return reqOrigin;
  }
  return allowed[0];
}

export function validateOrigin(req: NextRequest): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method.toUpperCase())) return;
  const origin = req.headers.get('origin');
  const allowed = resolveAllowedOrigins(req);
  if (!origin || !allowed.includes(origin)) {
    fail(403, 'مصدر الطلب غير مسموح');
  }
}

export function sessionCookie(req: NextRequest, token: string, maxAge = 604800) {
  const origin = resolveAppOrigin(req);
  const forwardedProto = firstHeaderValue(req, 'x-forwarded-proto')?.toLowerCase();
  return {
    name: SESSION_COOKIE_NAME,
    value: token,
    httpOnly: true,
    secure: origin.startsWith('https:') || forwardedProto === 'https',
    sameSite: 'lax' as const,
    path: '/',
    maxAge,
  };
}

export async function readJsonBody(req: NextRequest): Promise<Record<string, unknown>> {
  if (!req.headers.get('content-type')?.includes('application/json')) {
    fail(415, 'استخدم JSON');
  }
  const reader = req.body?.getReader();
  if (!reader) return {};
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const part = await reader.read();
    if (part.done) break;
    size += part.value.byteLength;
    if (size > 16384) {
      await reader.cancel();
      fail(413, 'حجم الطلب كبير');
    }
    chunks.push(part.value);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  if (!text.trim()) return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      fail(400, 'طلب JSON غير صالح');
    }
    return parsed as Record<string, unknown>;
  } catch (e) {
    if (e instanceof HttpError) throw e;
    fail(400, 'طلب JSON غير صالح');
  }
}

export async function readOptionalJsonBody(req: NextRequest): Promise<Record<string, unknown>> {
  if (req.body === null && !req.headers.get('content-type')) {
    return {};
  }
  return readJsonBody(req);
}

export async function requireUser(
  req: NextRequest,
  store: Store
): Promise<{ user: Pick<User, 'id' | 'email'>; owner: string; token: string }> {
  const token = req.cookies.get(SESSION_COOKIE_NAME)?.value ?? '';
  const user = token ? await store.sessionUser(token) : null;
  if (!user) fail(401, 'يرجى تسجيل الدخول');
  return { user, owner: user.id, token };
}

export async function requireOwnedProject(
  store: Store,
  owner: string,
  id: string
): Promise<Project> {
  const project = await store.ownedProject(owner, id);
  if (!project) fail(404, 'المشروع غير موجود');
  return project;
}

export async function requireOwnedScan(
  store: Store,
  owner: string,
  id: string
): Promise<Scan> {
  const scan = await store.ownedScan(owner, id);
  if (!scan) fail(404, 'التقرير غير موجود');
  return scan;
}

const credentialsSchema = z.object({
  email: z.email().max(200),
  password: z.string().min(12).max(200),
});

export async function parseAndLimitAuthCredentials(
  req: NextRequest,
  store: Store
): Promise<{ email: string; password: string }> {
  if (!(await store.allow('auth-global', 80, 15 * 60000))) {
    fail(429, 'طلبات كثيرة؛ حاول لاحقًا');
  }
  const parsed = credentialsSchema.safeParse(await readJsonBody(req));
  if (!parsed.success) {
    fail(400, 'أدخل بريدًا صحيحًا وكلمة مرور بين 12 و200 حرف');
  }
  const { email, password } = parsed.data;
  const key = createHash('sha256').update(email.toLowerCase()).digest('hex');
  if (!(await store.allow('auth:' + key, 12, 15 * 60000))) {
    fail(429, 'طلبات كثيرة لهذا الحساب؛ حاول لاحقًا');
  }
  return { email, password };
}

export function serverlessWorkerStatus() {
  return {
    workerOnline: true,
    worker: {
      online: true,
      compatible: true,
      version: '0.12.0',
      mode: 'serverless-http',
      detail: 'Fluid Compute serverless scanner active',
    },
  };
}

export function activeAiStatus() {
  const configured = {
    gemini: Boolean(process.env.GEMINI_API_KEY?.trim()),
    groq: Boolean(process.env.GROQ_API_KEY?.trim()),
    ollama: Boolean(process.env.OLLAMA_BASE_URL?.trim()),
    urlhaus: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
  };
  if (configured.gemini) {
    return {
      provider: 'Gemini',
      model: process.env.GEMINI_MODEL?.trim() || 'gemini-2.5-flash',
      vision: false,
      patch: false,
      configured,
    };
  }
  if (configured.groq) {
    return {
      provider: 'Groq',
      model: process.env.GROQ_MODEL?.trim() || 'llama-3.3-70b-versatile',
      vision: false,
      patch: false,
      configured,
    };
  }
  if (configured.ollama) {
    return {
      provider: 'Ollama',
      model: process.env.OLLAMA_MODEL?.trim() || 'qwen2.5:1.5b',
      vision: false,
      patch: false,
      configured,
    };
  }
  return {
    provider: 'template-fallback',
    model: 'deterministic',
    vision: false,
    patch: false,
    configured,
  };
}

type AfterScheduler = (task: () => void | Promise<unknown>) => void;

let testAfterScheduler: AfterScheduler | null = null;

export function setAfterSchedulerForTest(scheduler: AfterScheduler | null): void {
  testAfterScheduler = scheduler;
}

export function scheduleAfter(task: () => void | Promise<unknown>): void {
  if (testAfterScheduler) {
    testAfterScheduler(task);
    return;
  }
  try {
    after(task);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('outside a request scope')) {
      if (!process.env.NODE_TEST_CONTEXT && process.env.NODE_ENV !== 'test') {
        queueMicrotask(() => {
          void Promise.resolve().then(task).catch(() => {});
        });
      }
      return;
    }
    throw err;
  }
}

export function scrubText(value: string): string {
  return redact(redactText(value));
}

export function errorResponse(e: unknown): NextResponse {
  if (e instanceof HttpError) {
    return NextResponse.json(
      { error: scrubText(e.message).slice(0, 300) },
      { status: e.status }
    );
  }
  if (e instanceof z.ZodError) {
    return NextResponse.json({ error: 'مدخلات غير صالحة' }, { status: 400 });
  }
  const detail = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
  console.error('[api-500]', scrubText(detail).slice(0, 300));
  return NextResponse.json({ error: 'تعذر تنفيذ الطلب' }, { status: 500 });
}

export async function withApiError(fn: () => Promise<NextResponse>): Promise<NextResponse> {
  try {
    return await fn();
  } catch (e) {
    return errorResponse(e);
  }
}
