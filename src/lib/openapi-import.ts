import { z } from 'zod';

export const OPENAPI_MAX_BYTES = 1024 * 1024; // 1 MiB cap

export type ImportedEndpoint = {
  method: 'GET' | 'HEAD';
  path: string;
  summary?: string;
  requiresAuth: boolean;
};

export type OpenApiImportResult = {
  title: string;
  version: string;
  endpoints: ImportedEndpoint[];
  skippedUnsafeCount: number;
};

const operationSchema = z
  .object({
    summary: z.string().max(300).optional(),
    operationId: z.string().max(200).optional(),
    security: z.array(z.record(z.string(), z.array(z.string()))).optional(),
  })
  .passthrough();

const docSchema = z
  .object({
    openapi: z.string().optional(),
    swagger: z.string().optional(),
    info: z
      .object({
        title: z.string().max(200).optional(),
        version: z.string().max(100).optional(),
      })
      .optional(),
    security: z.array(z.record(z.string(), z.array(z.string()))).optional(),
    paths: z.record(z.string(), z.record(z.string(), z.unknown())),
  })
  .passthrough();

function isSafePath(path: string): boolean {
  if (!path.startsWith('/') || path.length > 500) return false;
  if (/[\r\n\s]/.test(path)) return false;
  return true;
}

/**
 * Parses an OpenAPI 3.x or Swagger 2.0 JSON document locally (zero network fetches,
 * preventing SSRF). Only safe read-only GET/HEAD operations are suggested for API checks.
 */
export function parseOpenApiJson(rawText: string): OpenApiImportResult {
  const bytes = Buffer.byteLength(rawText, 'utf8');
  if (bytes > OPENAPI_MAX_BYTES) {
    throw new Error('OpenAPI document exceeds 1 MiB limit');
  }
  if (!rawText.trim()) {
    throw new Error('OpenAPI document is empty');
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    throw new Error('Invalid JSON syntax — provide an OpenAPI/Swagger JSON file');
  }

  const parsed = docSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new Error('Invalid OpenAPI/Swagger schema: missing valid paths object');
  }

  const doc = parsed.data;
  if (!doc.openapi && !doc.swagger) {
    throw new Error('Missing "openapi" or "swagger" version field');
  }

  const globalAuth = Array.isArray(doc.security) && doc.security.length > 0;
  const endpoints: ImportedEndpoint[] = [];
  let skippedUnsafeCount = 0;

  for (const [rawPath, methodsObj] of Object.entries(doc.paths)) {
    if (!isSafePath(rawPath) || !methodsObj || typeof methodsObj !== 'object') {
      skippedUnsafeCount += 1;
      continue;
    }

    for (const [rawMethod, opRaw] of Object.entries(methodsObj)) {
      const upper = rawMethod.toUpperCase();
      if (upper === 'PARAMETERS' || upper === 'SUMMARY' || upper === 'DESCRIPTION' || upper === '$REF') {
        continue;
      }
      if (upper !== 'GET' && upper !== 'HEAD') {
        skippedUnsafeCount += 1;
        continue;
      }

      const op = operationSchema.safeParse(opRaw);
      const opData = op.success ? op.data : undefined;
      const requiresAuth = opData?.security !== undefined ? opData.security.length > 0 : globalAuth;

      endpoints.push({
        method: upper,
        path: rawPath,
        ...(opData?.summary ? { summary: opData.summary.trim().slice(0, 160) } : {}),
        requiresAuth,
      });

      if (endpoints.length >= 100) {
        return {
          title: doc.info?.title?.trim() || 'Imported API',
          version: doc.info?.version?.trim() || (doc.openapi ?? doc.swagger ?? 'unknown'),
          endpoints,
          skippedUnsafeCount,
        };
      }
    }
  }

  return {
    title: doc.info?.title?.trim() || 'Imported API',
    version: doc.info?.version?.trim() || (doc.openapi ?? doc.swagger ?? 'unknown'),
    endpoints,
    skippedUnsafeCount,
  };
}
