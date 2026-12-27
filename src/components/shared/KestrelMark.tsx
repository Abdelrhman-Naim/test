'use client';

export type KestrelMarkProps = {
  size?: number;
  className?: string;
};

/**
 * Geometric Kestrel mark: open-corner inspection reticle framing a calibrated chevron
 * and Signal Amber focal dot. Crisp at 16px favicon through 64px hero scale.
 */
export function KestrelMark({ size = 24, className }: KestrelMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M4 10V5.5A1.5 1.5 0 0 1 5.5 4H10M22 4h4.5A1.5 1.5 0 0 1 28 5.5V10M28 22v4.5a1.5 1.5 0 0 1-1.5 1.5H22M10 28H5.5A1.5 1.5 0 0 1 4 26.5V22"
        stroke="currentColor"
        strokeWidth="1.9"
        strokeLinecap="square"
      />
      <path
        d="M9.5 18.5 16 10l6.5 8.5-3.25-1.15L16 13.5l-3.25 3.85L9.5 18.5Z"
        stroke="currentColor"
        strokeWidth="1.65"
        strokeLinejoin="miter"
      />
      <circle cx="16" cy="21.25" r="2.25" fill="var(--accent, #E5A00D)" />
    </svg>
  );
}
