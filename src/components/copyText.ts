import { useEffect, type RefObject } from 'react';

/**
 * Shared clipboard + toast helpers (team B dashboard).
 * Other teams may import { copyText, copyWithToast, showToast } from
 * './copyText' (components) — copy never fails silently: the async
 * Clipboard API is tried first, then a textarea + execCommand fallback
 * for non-secure contexts / older browsers / denied permission.
 */

export type ToastKind = 'success' | 'error' | 'info';

export interface ToastOptions {
  kind?: ToastKind;
  /** ms before auto-dismiss (default 3200; 0 = sticky until dismissed). */
  duration?: number;
  actionLabel?: string;
  onAction?: () => void;
}

const TOAST_HOST_ID = 'checkhost-toast-host';

function toastHost(): HTMLElement {
  let host = document.getElementById(TOAST_HOST_ID);
  if (!host) {
    host = document.createElement('div');
    host.id = TOAST_HOST_ID;
    host.className = 'toast-host no-print';
    host.setAttribute('aria-live', 'polite');
    document.body.appendChild(host);
  }
  return host;
}

/** Small non-blocking toast (bottom-centre, above the mobile nav). */
export function showToast(message: string, options: ToastOptions = {}): void {
  if (typeof document === 'undefined' || !message) return;
  const host = toastHost();
  // Cap the stack so rapid copies never bury the screen.
  while (host.children.length >= 3) host.firstElementChild?.remove();

  const el = document.createElement('div');
  el.className = `toast toast-${options.kind || 'success'}`;
  el.setAttribute('role', options.kind === 'error' ? 'alert' : 'status');

  const text = document.createElement('span');
  text.className = 'toast-text';
  text.textContent = message;
  el.appendChild(text);

  let timer: number | undefined;
  const dismiss = () => {
    window.clearTimeout(timer);
    el.classList.add('toast-leaving');
    window.setTimeout(() => el.remove(), 180);
  };

  if (options.actionLabel && options.onAction) {
    const action = document.createElement('button');
    action.type = 'button';
    action.className = 'toast-action';
    action.textContent = options.actionLabel;
    action.addEventListener('click', () => {
      options.onAction?.();
      dismiss();
    });
    el.appendChild(action);
  }

  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'toast-close';
  const bn = document.documentElement.lang === 'bn' ||
    (() => { try { return localStorage.getItem('checkhost_lang') === 'bn'; } catch { return false; } })();
  close.setAttribute('aria-label', bn ? 'বন্ধ করুন' : 'Dismiss');
  // Lucide "x" icon (inline SVG; this module has no JSX).
  close.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>';
  close.addEventListener('click', dismiss);
  el.appendChild(close);

  host.appendChild(el);
  const duration = options.duration ?? 3200;
  if (duration > 0) timer = window.setTimeout(dismiss, duration);
}

/** Copy text; resolves true only when the copy actually landed. */
export async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    throw new Error('clipboard-api-unavailable');
  } catch {
    // Fallback: temporary textarea + execCommand('copy').
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      const prevFocus = document.activeElement as HTMLElement | null;
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand('copy');
      ta.remove();
      if (prevFocus && document.contains(prevFocus)) prevFocus.focus();
      return ok;
    } catch {
      return false;
    }
  }
}

/** Copy + toast feedback in one call. Returns whether the copy landed. */
export async function copyWithToast(
  text: string,
  successMessage: string,
  failureMessage: string,
): Promise<boolean> {
  const ok = await copyText(text);
  showToast(ok ? successMessage : failureMessage, { kind: ok ? 'success' : 'error' });
  return ok;
}

/** Modal a11y shared by palette/settings (same pattern as RawJsonModal):
 *  focus moves in on open and returns to the opener on close, body scroll
 *  is locked, Tab is trapped inside, Escape closes from anywhere. */
export function useDialogA11y(
  open: boolean,
  containerRef: RefObject<HTMLElement | null>,
  initialFocusRef: RefObject<HTMLElement | null>,
  onClose: () => void,
): void {
  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement as HTMLElement | null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const focusTimer = window.setTimeout(() => {
      (initialFocusRef.current ||
        containerRef.current?.querySelector<HTMLElement>(
          'button:not([disabled]), a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
        ))?.focus();
    }, 30);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); return; }
      if (e.key !== 'Tab' || !containerRef.current) return;
      const focusables = (Array.from(
        containerRef.current.querySelectorAll(
          'button:not([disabled]), a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
        ),
      ) as unknown as HTMLElement[]).filter(
        (el) => el.offsetParent !== null || el === document.activeElement,
      );
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault(); first.focus();
      } else if (!containerRef.current.contains(document.activeElement)) {
        e.preventDefault(); first.focus();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(focusTimer);
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', onKey);
      if (opener && document.contains(opener)) opener.focus();
    };
    // onClose identity changes per render in callers; open/container drive it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
}

/** Scroll behavior honouring the Settings reduced-motion choice:
 *  html.reduce-motion (Reduce, or System+OS reduce) -> instant;
 *  html.motion-full (Full) overrides the OS preference. Lives here (not
 *  i18n) so the English-only DNS Lab can use it without i18n imports. */
export function preferredScrollBehavior(): ScrollBehavior {
  if (typeof document === 'undefined') return 'smooth';
  const rootEl = document.documentElement;
  if (rootEl.classList.contains('reduce-motion')) return 'auto';
  if (rootEl.classList.contains('motion-full')) return 'smooth';
  return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
}
