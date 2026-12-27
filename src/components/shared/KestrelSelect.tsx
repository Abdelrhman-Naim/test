'use client';

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';

export type SelectOption = {
  value: string;
  label: string;
  hint?: string;
  disabled?: boolean;
};

export type KestrelSelectProps = {
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
  id?: string;
  minWidth?: number;
};

type MenuPosition = {
  top?: number;
  bottom?: number;
  left?: number;
  right?: number;
  minWidth: number;
  maxHeight: number;
};

export default function KestrelSelect({
  value,
  onChange,
  options,
  placeholder = 'Select…',
  disabled = false,
  ariaLabel,
  className,
  id,
  minWidth,
}: KestrelSelectProps) {
  const autoId = useId();
  const listboxId = `${id ?? autoId}-listbox`;
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const [open, setOpen] = useState(false);
  const [mounted, setMounted] = useState(false);
  const [pos, setPos] = useState<MenuPosition | null>(null);
  const [activeIdx, setActiveIdx] = useState(0);

  useEffect(() => {
    setMounted(true);
  }, []);

  const selectedIndex = useMemo(
    () => options.findIndex((o) => o.value === value),
    [options, value],
  );
  const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined;

  const updatePosition = () => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const isRtl =
      document.documentElement.dir === 'rtl' ||
      getComputedStyle(el).direction === 'rtl';
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const spaceBelow = vh - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const openUp = spaceBelow < 220 && spaceAbove > spaceBelow;
    const computedMin = Math.max(rect.width, minWidth ?? 160);

    const next: MenuPosition = {
      minWidth: Math.min(computedMin, vw - 24),
      maxHeight: Math.min(300, Math.max(120, openUp ? spaceAbove : spaceBelow)),
    };
    if (openUp) {
      next.bottom = vh - rect.top + 6;
    } else {
      next.top = rect.bottom + 6;
    }
    if (isRtl) {
      next.right = Math.max(12, Math.min(vw - rect.right, vw - next.minWidth - 12));
    } else {
      next.left = Math.max(12, Math.min(rect.left, vw - next.minWidth - 12));
    }
    setPos(next);
  };

  const openMenu = () => {
    if (disabled || options.length === 0) return;
    setActiveIdx(selectedIndex >= 0 ? selectedIndex : 0);
    updatePosition();
    setOpen(true);
  };

  const closeMenu = (restoreFocus = false) => {
    setOpen(false);
    if (restoreFocus) triggerRef.current?.focus();
  };

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) {
        return;
      }
      closeMenu(false);
    };
    const onScrollOrResize = () => updatePosition();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeMenu(true);
      }
    };
    window.addEventListener('pointerdown', onPointerDown, true);
    window.addEventListener('resize', onScrollOrResize);
    window.addEventListener('scroll', onScrollOrResize, true);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown, true);
      window.removeEventListener('resize', onScrollOrResize);
      window.removeEventListener('scroll', onScrollOrResize, true);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  useEffect(() => {
    if (!open || !menuRef.current) return;
    const activeEl = menuRef.current.querySelector<HTMLButtonElement>(
      `[data-index="${activeIdx}"]`,
    );
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [open, activeIdx]);

  const moveActive = (delta: number) => {
    if (options.length === 0) return;
    let idx = activeIdx;
    for (let i = 0; i < options.length; i += 1) {
      idx = (idx + delta + options.length) % options.length;
      if (!options[idx].disabled) {
        setActiveIdx(idx);
        return;
      }
    }
  };

  const choose = (opt: SelectOption | undefined) => {
    if (!opt || opt.disabled) return;
    onChange(opt.value);
    closeMenu(true);
  };

  return (
    <div className={`k-select${className ? ` ${className}` : ''}`}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        className={`k-select-trigger${open ? ' open' : ''}`}
        disabled={disabled}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        onClick={() => (open ? closeMenu(false) : openMenu())}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            if (!open) openMenu();
            else moveActive(1);
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            if (!open) openMenu();
            else moveActive(-1);
          } else if (e.key === 'Home' && open) {
            e.preventDefault();
            setActiveIdx(0);
          } else if (e.key === 'End' && open) {
            e.preventDefault();
            setActiveIdx(Math.max(0, options.length - 1));
          } else if (e.key === 'Enter' || e.key === ' ') {
            if (open) {
              e.preventDefault();
              choose(options[activeIdx]);
            }
          }
        }}
      >
        <span className={selected ? 'k-select-value' : 'k-select-value is-placeholder'}>
          {selected?.label ?? placeholder}
        </span>
        <ChevronDown
          size={14}
          className={`k-select-chevron${open ? ' rotated' : ''}`}
          aria-hidden="true"
        />
      </button>

      {mounted &&
        open &&
        pos &&
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            role="listbox"
            aria-label={ariaLabel}
            className="k-select-menu k-reticle k-reticle-accent"
            style={{
              position: 'fixed',
              top: pos.top,
              bottom: pos.bottom,
              left: pos.left,
              right: pos.right,
              minWidth: pos.minWidth,
              maxHeight: pos.maxHeight,
            }}
          >
            {options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isActive = idx === activeIdx;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="option"
                  data-index={idx}
                  aria-selected={isSelected}
                  disabled={opt.disabled}
                  className={`k-select-option${isSelected ? ' selected' : ''}${isActive ? ' active' : ''}`}
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => choose(opt)}
                >
                  <span className="k-select-opt-copy">
                    <span className="k-select-opt-label">{opt.label}</span>
                    {opt.hint && <small className="k-select-opt-hint">{opt.hint}</small>}
                  </span>
                  {isSelected && <Check size={14} className="k-select-check" aria-hidden="true" />}
                </button>
              );
            })}
          </div>,
          document.body,
        )}
    </div>
  );
}
