import type { Scan } from './types';

export function previousComparable(scans: Scan[], selected: Scan | undefined) {
  if (!selected) return undefined;
  const selectedKind = selected.kind ?? 'url';
  const usesRepo = selectedKind === 'repository' || selectedKind === 'combined';
  return scans
    .filter(
      (s) =>
        s.id !== selected.id &&
        s.project_id === selected.project_id &&
        s.is_demo === selected.is_demo &&
        (s.kind ?? 'url') === selectedKind &&
        (!usesRepo ||
          (s.repository?.owner === selected.repository?.owner &&
            s.repository?.name === selected.repository?.name &&
            s.repository?.branch === selected.repository?.branch)) &&
        s.created_at < selected.created_at &&
        s.result &&
        ['completed', 'partial'].includes(s.status),
    )
    .sort((a, b) => b.created_at - a.created_at)[0];
}
