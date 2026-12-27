'use client';

import { scoreReport } from '@/lib/scoring';
import type { Scan } from '@/lib/types';

export type TrendPoint = {
  scanId: string;
  at: number;
  score: number;
};

export function buildTrendPoints(scans: Scan[], projectId: string): TrendPoint[] {
  return scans
    .filter(
      (s) =>
        s.project_id === projectId &&
        s.is_demo === 0 &&
        s.result &&
        ['completed', 'partial'].includes(s.status),
    )
    .sort((a, b) => a.created_at - b.created_at)
    .map((s) => {
      const score = scoreReport(s.result, { excludeSuppressed: true }).overall.score;
      return score === null ? null : { scanId: s.id, at: s.created_at, score };
    })
    .filter((p): p is TrendPoint => p !== null);
}

export default function TrendSparkline({
  points,
  label,
  width = 128,
  height = 28,
}: {
  points: TrendPoint[];
  label: string;
  width?: number;
  height?: number;
}) {
  if (points.length === 0) return null;

  const latest = points[points.length - 1].score;
  const delta = points.length > 1 ? latest - points[0].score : null;
  const pad = 3;
  const innerW = width - pad * 2;
  const innerH = height - pad * 2;

  const coords = points.map((p, idx) => {
    const x = points.length === 1 ? width / 2 : pad + (idx / (points.length - 1)) * innerW;
    const y = pad + (1 - Math.min(Math.max(p.score, 0), 100) / 100) * innerH;
    return { x, y, score: p.score };
  });

  const polyline = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
  const strokeColor =
    delta !== null && delta < 0 ? 'var(--danger)' : delta !== null && delta > 0 ? 'var(--ok)' : 'var(--accent)';

  return (
    <div className="k-sparkline" aria-label={`${label}: ${latest}%`}>
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} fill="none">
        {coords.length > 1 ? (
          <polyline
            points={polyline}
            stroke={strokeColor}
            strokeWidth="1.75"
            strokeLinecap="square"
            strokeLinejoin="miter"
          />
        ) : (
          <line
            x1={pad}
            y1={coords[0].y}
            x2={width - pad}
            y2={coords[0].y}
            stroke="var(--line-strong)"
            strokeDasharray="2 3"
          />
        )}
        {coords.map((c, idx) => (
          <circle
            key={points[idx].scanId}
            cx={c.x}
            cy={c.y}
            r={idx === coords.length - 1 ? 2.6 : 1.6}
            fill={idx === coords.length - 1 ? strokeColor : 'var(--muted)'}
          />
        ))}
      </svg>
      <span className="k-sparkline-meta">
        <b>{latest}%</b>
        {delta !== null && (
          <small className={delta > 0 ? 'delta-up' : delta < 0 ? 'delta-down' : 'delta-flat'}>
            {delta > 0 ? `+${delta}` : delta}
          </small>
        )}
      </span>
    </div>
  );
}
