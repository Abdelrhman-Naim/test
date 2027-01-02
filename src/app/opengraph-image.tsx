import { ImageResponse } from 'next/og';

export const alt = 'Hirzon — Application Security Bench';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

const AXES = [
  { label: 'Web & Transport', color: '#3FB950' },
  { label: 'Attack Surface', color: '#58A6FF' },
  { label: 'Secrets & Leaks', color: '#E5A00D' },
  { label: 'Code / Auth / DB', color: '#E06D3B' },
  { label: 'OSV + EPSS Intel', color: '#E5484D' },
];

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          backgroundColor: '#0C0E10',
          color: '#EDEFF2',
          padding: '58px 66px',
          position: 'relative',
          backgroundImage:
            'linear-gradient(to right, rgba(255,255,255,0.03) 1px, transparent 1px), linear-gradient(to bottom, rgba(255,255,255,0.03) 1px, transparent 1px)',
          backgroundSize: '48px 48px',
        }}
      >
        {/* Amber Reticle Corner Ticks */}
        <div
          style={{
            position: 'absolute',
            top: 28,
            left: 28,
            width: 34,
            height: 34,
            borderTop: '2px solid #E5A00D',
            borderLeft: '2px solid #E5A00D',
            display: 'flex',
          }}
        />
        <div
          style={{
            position: 'absolute',
            top: 28,
            right: 28,
            width: 34,
            height: 34,
            borderTop: '2px solid #323C48',
            borderRight: '2px solid #323C48',
            display: 'flex',
          }}
        />
        <div
          style={{
            position: 'absolute',
            bottom: 28,
            left: 28,
            width: 34,
            height: 34,
            borderBottom: '2px solid #323C48',
            borderLeft: '2px solid #323C48',
            display: 'flex',
          }}
        />
        <div
          style={{
            position: 'absolute',
            bottom: 28,
            right: 28,
            width: 34,
            height: 34,
            borderBottom: '2px solid #E5A00D',
            borderRight: '2px solid #E5A00D',
            display: 'flex',
          }}
        />

        {/* Top Brand Row */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 18 }}>
            <div
              style={{
                width: 56,
                height: 56,
                borderRadius: 6,
                border: '1px solid #2A323D',
                backgroundColor: '#121519',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <svg width="34" height="34" viewBox="0 0 32 32" fill="none">
                <path
                  d="M4 10V5.5A1.5 1.5 0 0 1 5.5 4H10M22 4h4.5A1.5 1.5 0 0 1 28 5.5V10M28 22v4.5a1.5 1.5 0 0 1-1.5 1.5H22M10 28H5.5A1.5 1.5 0 0 1 4 26.5V22"
                  stroke="#EDEFF2"
                  strokeWidth="1.9"
                  strokeLinecap="square"
                />
                <path
                  d="M9.5 18.5 16 10l6.5 8.5-3.25-1.15L16 13.5l-3.25 3.85L9.5 18.5Z"
                  stroke="#EDEFF2"
                  strokeWidth="1.65"
                />
                <circle cx="16" cy="21.25" r="2.25" fill="#E5A00D" />
              </svg>
            </div>
            <div style={{ display: 'flex', alignItems: 'baseline', fontSize: 34, fontWeight: 700, letterSpacing: -1 }}>
              <span style={{ color: '#EDEFF2' }}>hirzon</span>
              <span style={{ color: '#E5A00D' }}>.sec</span>
            </div>
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              padding: '10px 16px',
              borderRadius: 4,
              border: '1px solid #2C3540',
              backgroundColor: '#121519',
              fontSize: 16,
              color: '#E5A00D',
              letterSpacing: 1.5,
              fontWeight: 600,
            }}
          >
            FULL 5-AXIS BENCH
          </div>
        </div>

        {/* Hero Copy */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20, maxWidth: 980 }}>
          <div
            style={{
              fontSize: 64,
              lineHeight: 1.08,
              fontWeight: 700,
              letterSpacing: -2,
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            <span>Inspect your surface.</span>
            <span style={{ color: '#E5A00D' }}>Ship hardened code.</span>
          </div>
          <div style={{ fontSize: 25, color: '#9BA5B1', lineHeight: 1.45, maxWidth: 900 }}>
            Live URL hardening, GitHub AST &amp; SQL/RLS audits, secret leak detection,
            OSV + EPSS threat intel, and targeted AI remediation prompts — bilingual (EN / AR).
          </div>
        </div>

        {/* Bottom 5-Axis Strip */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 14 }}>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            {AXES.map((axis) => (
              <div
                key={axis.label}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 9,
                  padding: '11px 16px',
                  borderRadius: 4,
                  backgroundColor: '#121519',
                  border: '1px solid #232A33',
                  fontSize: 16,
                  color: '#D5DCE4',
                }}
              >
                <div
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: 99,
                    backgroundColor: axis.color,
                    display: 'flex',
                  }}
                />
                <span>{axis.label}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    ),
    { ...size },
  );
}
