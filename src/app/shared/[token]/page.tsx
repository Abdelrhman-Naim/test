import { notFound } from 'next/navigation';
import { KestrelMark } from '@/components/shared/KestrelMark';
import { getStore } from '@/lib/db';
import { resolveSharedReportByToken } from '@/lib/db-extensions';
import { scoreReport } from '@/lib/scoring';

export const dynamic = 'force-dynamic';

export default async function SharedReportPage({
  params,
}: {
  params: Promise<{ token: string }>;
}) {
  const { token } = await params;
  if (!/^shr_[a-zA-Z0-9_-]{16,80}$/.test(token)) {
    notFound();
  }
  const store = await getStore();
  const resolved = await resolveSharedReportByToken(store, token);
  if (!resolved) {
    notFound();
  }

  const { scan, projectName, includeEvidence, expiresAt } = resolved;
  const scores = scoreReport(scan.result, { excludeSuppressed: true });
  const findings = (scan.result?.findings ?? []).filter((f) => f.status !== 'suppressed');
  const scoreVal = scores.overall.score === null ? 'N/A' : `${scores.overall.score}%`;

  return (
    <main className="content" style={{ maxWidth: 1020, paddingBlock: 40 }}>
      <header
        className="card k-reticle k-reticle-accent"
        style={{
          padding: 24,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 16,
          marginBottom: 24,
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <KestrelMark size={30} />
          <div>
            <span className="eyebrow">KESTREL · READ-ONLY SHARED REPORT</span>
            <h1 style={{ fontSize: 24, marginTop: 4 }}>{projectName}</h1>
            <small className="muted">
              {(scan.kind ?? 'url').toUpperCase()} · Expires{' '}
              {new Date(expiresAt).toISOString().slice(0, 10)}
            </small>
          </div>
        </div>
        <div style={{ textAlign: 'end' }}>
          <small className="muted" style={{ display: 'block' }}>
            Security Score
          </small>
          <b style={{ fontSize: 34, fontFamily: 'var(--font-code)' }}>{scoreVal}</b>
        </div>
      </header>

      <section className="card" style={{ padding: 24 }}>
        <h2 style={{ fontSize: 16, marginBottom: 16 }}>
          Open Findings ({findings.length})
        </h2>
        {findings.length === 0 ? (
          <p className="muted">No open findings recorded in this report.</p>
        ) : (
          <div style={{ display: 'grid', gap: 12 }}>
            {findings.map((f) => (
              <article
                key={f.id}
                style={{
                  border: '1px solid var(--line)',
                  borderRadius: 'var(--radius-sm)',
                  padding: 16,
                  background: 'var(--bg)',
                }}
              >
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <span className={`badge ${f.severity}`}>{f.severity}</span>
                  {f.cweId && <span className="badge info">{f.cweId}</span>}
                  {f.owaspCategory && <span className="badge info">{f.owaspCategory}</span>}
                </div>
                <h3 style={{ fontSize: 15, marginTop: 10 }}>{f.title}</h3>
                <p className="muted" style={{ fontSize: 12, marginTop: 6, lineHeight: 1.7 }}>
                  {f.description}
                </p>
                {includeEvidence && f.evidence && (
                  <pre
                    style={{
                      marginTop: 10,
                      padding: 10,
                      background: 'var(--surface-2)',
                      border: '1px solid var(--line)',
                      borderRadius: 'var(--radius-xs)',
                      fontSize: 11,
                      fontFamily: 'var(--font-code)',
                    }}
                  >
                    {f.evidence}
                  </pre>
                )}
                <p style={{ fontSize: 12, marginTop: 10 }}>
                  <b>Recommendation:</b> {f.recommendation}
                </p>
              </article>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
