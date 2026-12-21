import { createHash } from 'node:crypto';
import { after, NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { redactText } from '../../../packages/findings/redact';
import type { Store, User } from '@/lib/db';
import { redact } from '@/lib/redaction';
import type { Project, Scan } from '@/lib/types';

export const SESSION_COOKIE_NAME = 'aegis_session';

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string
  ) {
    super(message);
  }
}

export function fail(status: number, message: string): never {
  throw new HttpError(status, message);
}

export function resolveAppOrigin(req: NextRequest): string {
  const appOrigin = process.env.APP_ORIGIN?.trim();
  if (appOrigin) return new URL(appOrigin).origin;
  const vercelUrl = process.env.VERCEL_URL?.trim();
  if (vercelUrl) {
    const withScheme =
      vercelUrl.startsWith('http://') || vercelUrl.startsWith('https://')
        ? vercelUrl
        : `https://${vercelUrl}`;
    return new URL(withScheme).origin;
  }
  return new URL(req.url).origin;
}

export function validateOrigin(req: NextRequest): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method.toUpperCase())) return;
  const expected = resolveAppOrigin(req);
  if (req.headers.get('origin') !== expected) {
    fail(403, 'مصدر الطلب غير مسموح');
  }
}

export function sessionCookie(req: NextRequest, token: string, maxAge = 604800) {
  const origin = resolveAppOrigin(req);
  return {
    name: SESSION_COOKIE_NAME,
    value: token,
    httpOnly: true,
    secure: origin.startsWith('https:'),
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
  if (process.env.GEMINI_API_KEY?.trim()) {
    return {
      provider: 'Gemini',
      model: process.env.GEMINI_MODEL?.trim() || 'gemini-2.5-flash',
      vision: false,
      patch: false,
    };
  }
  if (process.env.GROQ_API_KEY?.trim()) {
    return {
      provider: 'Groq',
      model: process.env.GROQ_MODEL?.trim() || 'llama-3.3-70b-versatile',
      vision: false,
      patch: false,
    };
  }
  return {
    provider: 'Ollama',
    model: process.env.OLLAMA_MODEL?.trim() || 'qwen2.5:1.5b',
    vision: false,
    patch: false,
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

export function errorResponse(e: unknown): NextResponse {
  const status = e instanceof HttpError ? e.status : 400;
  const raw =
    e instanceof z.ZodError
      ? 'مدخلات غير صالحة'
      : e instanceof Error
        ? e.message
        : 'تعذر تنفيذ الطلب';
  return NextResponse.json({ error: redact(redactText(raw)).slice(0, 300) }, { status });
}

export async function withApiError(fn: () => Promise<NextResponse>): Promise<NextResponse> {
  try {
    return await fn();
  } catch (e) {
    return errorResponse(e);
  }
}
