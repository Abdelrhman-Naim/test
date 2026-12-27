import { scoreReport } from './scoring';
import type { Finding, Scan, SecurityCategory } from './types';

export type ScanDiff = {
  currentScanId: string;
  previousScanId: string;
  scoreDelta: number | null;
  currentScore: number | null;
  previousScore: number | null;
  axisDeltas: Partial<Record<SecurityCategory, number | null>>;
  newFindings: Finding[];
  fixedFindings: Finding[];
  persistingFindings: Finding[];
};

function findingKey(f: Finding): string {
  if (f.fingerprint && f.fingerprint.trim()) {
    return `fp:${f.fingerprint.trim()}`;
  }
  const location = f.file ? `${f.file}:${f.line ?? ''}` : f.url;
  return `rule:${f.rule}|loc:${location}|title:${f.title}`;
}

/**
 * Matches findings strictly by fingerprint (with deterministic rule/location/title fallback),
 * ignoring suppressed findings when computing deltas and regression sets.
 */
export function diffScans(current: Scan, previous: Scan): ScanDiff {
  const curScore = scoreReport(current.result, { excludeSuppressed: true });
  const prevScore = scoreReport(previous.result, { excludeSuppressed: true });

  const curOpen = (current.result?.findings ?? []).filter((f) => f.status !== 'suppressed');
  const prevOpen = (previous.result?.findings ?? []).filter((f) => f.status !== 'suppressed');

  const prevBuckets = new Map<string, Finding[]>();
  for (const f of prevOpen) {
    const k = findingKey(f);
    const list = prevBuckets.get(k);
    if (list) list.push(f);
    else prevBuckets.set(k, [f]);
  }

  const newFindings: Finding[] = [];
  const persistingFindings: Finding[] = [];
  const matchedPrev = new Set<Finding>();

  for (const f of curOpen) {
    const k = findingKey(f);
    const bucket = prevBuckets.get(k);
    const match = bucket?.shift();
    if (match) {
      matchedPrev.add(match);
      persistingFindings.push(f);
    } else {
      newFindings.push(f);
    }
  }

  const fixedFindings = prevOpen.filter((f) => !matchedPrev.has(f));

  const axisDeltas: Partial<Record<SecurityCategory, number | null>> = {};
  for (const cat of curScore.categories) {
    const prevCat = prevScore.categories.find((c) => c.id === cat.id);
    if (cat.score !== null && prevCat && prevCat.score !== null) {
      axisDeltas[cat.id] = cat.score - prevCat.score;
    } else {
      axisDeltas[cat.id] = null;
    }
  }

  const scoreDelta =
    curScore.overall.score !== null && prevScore.overall.score !== null
      ? curScore.overall.score - prevScore.overall.score
      : null;

  return {
    currentScanId: current.id,
    previousScanId: previous.id,
    scoreDelta,
    currentScore: curScore.overall.score,
    previousScore: prevScore.overall.score,
    axisDeltas,
    newFindings,
    fixedFindings,
    persistingFindings,
  };
}
