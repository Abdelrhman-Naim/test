import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { resolveSharedReportByToken } from '@/lib/db-extensions';
import { scoreReport } from '@/lib/scoring';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;
  if (!/^shr_[a-zA-Z0-9_-]{16,80}$/.test(token)) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  const store = await getStore();
  const resolved = await resolveSharedReportByToken(store, token);
  if (!resolved) {
    return NextResponse.json({ error: 'Share link expired or revoked' }, { status: 404 });
  }
  const { scan, projectName, includeEvidence, expiresAt } = resolved;
  const scores = scoreReport(scan.result, { excludeSuppressed: true });
  const findings = (scan.result?.findings ?? [])
    .filter((f) => f.status !== 'suppressed')
    .map((f) => ({
      rule: f.rule,
      category: f.category,
      severity: f.severity,
      title: f.title,
      description: f.description,
      recommendation: f.recommendation,
      cweId: f.cweId,
      owaspCategory: f.owaspCategory,
      ...(includeEvidence ? { evidence: f.evidence, file: f.file, line: f.line, url: f.url } : {}),
    }));

  return NextResponse.json({
    projectName,
    kind: scan.kind ?? 'url',
    status: scan.status,
    createdAt: scan.created_at,
    expiresAt,
    includeEvidence,
    scores,
    findings,
  });
}
