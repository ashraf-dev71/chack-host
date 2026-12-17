import { useId } from 'react';

/** Shield Check logo (user-approved option 2, exact prototype geometry). */
export function Logo({ className = 'h-9 w-9' }: { className?: string }) {
  const gid = useId().replace(/[^a-zA-Z0-9]/g, '');
  return (
    <svg viewBox="0 0 64 64" className={`${className} shrink-0`} role="img" aria-label="CheckHost logo">
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#06b6d4" />
          <stop offset="1" stopColor="#7c3aed" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="16" fill="#111827" />
      <path d="M32 7l20 7v15c0 14-8.5 23-20 28C20.5 52 12 43 12 29V14z" fill={`url(#${gid})`} />
      <path d="M22 32l7 7 14-15" fill="none" stroke="#fff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
