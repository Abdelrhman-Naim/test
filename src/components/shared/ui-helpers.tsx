'use client';

// 1. Imports
import {
  ArrowLeft,
  ArrowRight,
  ArrowUpLeft,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import type { Dir, Lang } from '@/lib/i18n';

// 2. Config / Constants
const DATE_FORMAT_OPTIONS: Intl.DateTimeFormatOptions = {
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
};

const TIME_FORMAT_OPTIONS: Intl.DateTimeFormatOptions = {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
};

// 3. Types
export type ArrowKind = 'up' | 'chevron' | 'arrow';

// 4. Helpers / Hooks
export function formatDate(timestamp: number, lang: Lang): string {
  return new Intl.DateTimeFormat(lang, DATE_FORMAT_OPTIONS).format(timestamp);
}

export function formatTime(timestamp: number, lang: Lang): string {
  return new Intl.DateTimeFormat(lang, TIME_FORMAT_OPTIONS).format(timestamp);
}

// 5. Sub-components
export function DirectionArrow({
  dir,
  kind = 'up',
  size = 16,
  className,
}: {
  dir: Dir;
  kind?: ArrowKind;
  size?: number;
  className?: string;
}) {
  if (kind === 'chevron') {
    const Icon = dir === 'rtl' ? ChevronLeft : ChevronRight;
    return <Icon size={size} className={className} />;
  }
  if (kind === 'arrow') {
    const Icon = dir === 'rtl' ? ArrowLeft : ArrowRight;
    return <Icon size={size} className={className} />;
  }
  const Icon = dir === 'rtl' ? ArrowUpLeft : ArrowUpRight;
  return <Icon size={size} className={className} />;
}

// 6. Main Component
export default DirectionArrow;
