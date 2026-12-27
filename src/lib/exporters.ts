import { getRuleSecurityMeta } from './security-metadata';
import type { Finding, Scan, Severity } from './types';

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function buildJsonExport(scan: Scan): string {
  return JSON.stringify(
    {
      id: scan.id,
      projectId: scan.project_id,
      kind: scan.kind ?? 'url',
      status: scan.status,
      createdAt: scan.created_at,
      updatedAt: scan.updated_at,
      isDemo: scan.is_demo === 1,
      result: scan.result,
    },
    null,
    2,
  );
}

export function buildSarifExport(scan: Scan): string {
  const findings = (scan.result?.findings ?? []).filter((f) => f.status !== 'suppressed');
  const rulesMap = new Map<string, Finding>();
  for (const f of findings) {
    if (!rulesMap.has(f.rule)) rulesMap.set(f.rule, f);
  }

  const rules = [...rulesMap.entries()].map(([ruleId, sample]) => {
    const meta = getRuleSecurityMeta(ruleId);
    return {
      id: ruleId,
      name: sample.title,
      shortDescription: { text: sample.title },
      fullDescription: { text: sample.description },
      help: { text: sample.recommendation },
      properties: {
        cwe: sample.cweId ?? meta.cweId,
        owasp: sample.owaspCategory ?? meta.owaspCategory,
        category: sample.category,
      },
    };
  });

  const results = findings.map((f) => {
    const meta = getRuleSecurityMeta(f.rule);
    return {
      ruleId: f.rule,
      level: sarifLevel(f.severity),
      message: {
        text: `${f.title} — ${f.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: f.file ?? f.url,
            },
            ...(f.line ? { region: { startLine: f.line } } : {}),
          },
        },
      ],
      partialFingerprints: f.fingerprint ? { primaryLocationLineHash: f.fingerprint } : undefined,
      properties: {
        severity: f.severity,
        confidence: f.confidence,
        cweId: f.cweId ?? meta.cweId,
        owaspCategory: f.owaspCategory ?? meta.owaspCategory,
        ...(typeof f.epssScore === 'number' ? { epssScore: f.epssScore } : {}),
      },
    };
  });

  return JSON.stringify(
    {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Kestrel',
              version: '0.12.0',
              informationUri: 'https://github.com/Abdelrhman-Naim/test',
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

export function triggerFileDownload(content: string, filename: string, mimeType = 'text/plain;charset=utf-8'): void {
  const url = URL.createObjectURL(new Blob([content], { type: mimeType }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
