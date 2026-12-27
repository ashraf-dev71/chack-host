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
  close.setAttribute('aria-label', 'Dismiss');
  close.textContent = '×';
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
