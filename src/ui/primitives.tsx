import type { CSSProperties, ReactNode } from 'react'
import type { Check, TrustTier } from '../engine/agentWeb'
import { TIER_COLOR, TIER_LABEL } from '../lib/format'

export function Icon({ name, size = 14 }: { name: 'check' | 'x' | 'warn' | 'skip' | 'copy' | 'download' | 'shield' | 'bolt' | 'link' | 'arrow' | 'github'; size?: number }) {
  const common = { width: size, height: size, viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true } as const
  switch (name) {
    case 'check':
      return <svg {...common}><path d="M3 8.5l3.2 3.2L13 4.8" /></svg>
    case 'x':
      return <svg {...common}><path d="M4 4l8 8M12 4l-8 8" /></svg>
    case 'warn':
      return <svg {...common}><path d="M8 2.2l6.2 11H1.8z" /><path d="M8 6.6v3.2M8 11.7v.1" /></svg>
    case 'skip':
      return <svg {...common}><path d="M4 8h8" /></svg>
    case 'copy':
      return <svg {...common}><rect x="5.2" y="5.2" width="8" height="8" rx="1.6" /><path d="M10.8 5.2V3.8a1.6 1.6 0 0 0-1.6-1.6H3.8a1.6 1.6 0 0 0-1.6 1.6v5.4a1.6 1.6 0 0 0 1.6 1.6h1.4" /></svg>
    case 'download':
      return <svg {...common}><path d="M8 2.5v8M4.7 7.6L8 10.9l3.3-3.3M2.8 13.4h10.4" /></svg>
    case 'shield':
      return <svg {...common}><path d="M8 1.8l5 1.9v3.7c0 3.1-2.1 5.4-5 6.8-2.9-1.4-5-3.7-5-6.8V3.7z" /><path d="M5.8 8.1l1.6 1.6 2.9-3" /></svg>
    case 'bolt':
      return <svg {...common}><path d="M9 1.8L3.6 9h3.7l-.6 5.2L12.4 7H8.7z" /></svg>
    case 'link':
      return <svg {...common}><path d="M6.6 9.4a2.6 2.6 0 0 0 3.7 0l2.2-2.2a2.6 2.6 0 0 0-3.7-3.7l-.8.8" /><path d="M9.4 6.6a2.6 2.6 0 0 0-3.7 0L3.5 8.8a2.6 2.6 0 0 0 3.7 3.7l.8-.8" /></svg>
    case 'arrow':
      return <svg {...common}><path d="M3 8h10M9.2 4.2L13 8l-3.8 3.8" /></svg>
    case 'github':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
          <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
        </svg>
      )
  }
}

export function TierBadge({ tier, score }: { tier: TrustTier; score?: number }) {
  const color = TIER_COLOR[tier]
  return (
    <span className="badge" style={{ '--c': color } as CSSProperties}>
      <i className="dot" />
      {TIER_LABEL[tier]}
      {score !== undefined && tier !== 'rejected' ? <b>{score.toFixed(2)}</b> : null}
    </span>
  )
}

export function Chip({ children, tone, title }: { children: ReactNode; tone?: 'ok' | 'bad' | 'warn' | 'info' | 'muted'; title?: string }) {
  return (
    <span className={`chip ${tone ?? ''}`} title={title}>
      {children}
    </span>
  )
}

export function Panel({
  title,
  kicker,
  actions,
  children,
  className = '',
  bodyClassName = '',
}: {
  title: ReactNode
  kicker?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
  bodyClassName?: string
}) {
  return (
    <section className={`panel ${className}`}>
      <header className="panel-h">
        <div>
          {kicker ? <div className="kicker">{kicker}</div> : null}
          <h2>{title}</h2>
        </div>
        {actions ? <div className="panel-actions">{actions}</div> : null}
      </header>
      <div className={`panel-b ${bodyClassName}`}>{children}</div>
    </section>
  )
}

export function Switch({ checked, onChange, label, hint, danger }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string; danger?: boolean }) {
  return (
    <label className={`switch ${checked ? 'on' : ''} ${danger ? 'danger' : ''}`}>
      <input type="checkbox" role="switch" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="track" aria-hidden="true">
        <span className="thumb" />
      </span>
      <span className="switch-text">
        <strong>{label}</strong>
        {hint ? <small>{hint}</small> : null}
      </span>
    </label>
  )
}

export function Slider({
  label,
  value,
  min,
  max,
  step,
  onChange,
  display,
}: {
  label: string
  value: number
  min: number
  max: number
  step: number
  onChange: (v: number) => void
  display: string
}) {
  const pct = ((value - min) / (max - min)) * 100
  return (
    <label className="slider">
      <span className="slider-top">
        <span>{label}</span>
        <output>{display}</output>
      </span>
      <input
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        style={{ '--pct': `${pct}%` } as CSSProperties}
        onChange={(e) => onChange(Number(e.target.value))}
      />
    </label>
  )
}

export function Meter({ value, color, label }: { value: number; color: string; label?: string }) {
  return (
    <span className="meter" role="img" aria-label={label ?? `${Math.round(value * 100)}%`}>
      <span style={{ width: `${Math.max(2, Math.min(100, value * 100))}%`, background: color }} />
    </span>
  )
}

export function CheckRow({ check }: { check: Check }) {
  const icon = check.status === 'pass' ? 'check' : check.status === 'fail' ? 'x' : check.status === 'warn' ? 'warn' : 'skip'
  return (
    <li className={`check ${check.status}`}>
      <span className="check-ic">
        <Icon name={icon} size={12} />
      </span>
      <div>
        <div className="check-label">{check.label}</div>
        <div className="check-detail">{check.detail}</div>
      </div>
    </li>
  )
}

export function TrustRing({ score, tier, size = 64 }: { score: number; tier: TrustTier; size?: number }) {
  const r = size / 2 - 6
  const c = 2 * Math.PI * r
  const color = TIER_COLOR[tier]
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`Trust ${score.toFixed(2)} ${tier}`}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(148,163,184,.16)" strokeWidth="5" />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={color}
        strokeWidth="5"
        strokeLinecap="round"
        strokeDasharray={`${c * Math.max(0.02, score)} ${c}`}
        transform={`rotate(-90 ${size / 2} ${size / 2})`}
        style={{ filter: `drop-shadow(0 0 6px ${color}88)` }}
      />
      <text x="50%" y="50%" textAnchor="middle" dominantBaseline="central" fill="#e6ebf5" fontSize={size * 0.27} fontWeight="700" fontFamily="var(--mono)">
        {tier === 'rejected' ? '✕' : score.toFixed(2)}
      </text>
    </svg>
  )
}

export function Logo({ size = 34 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden="true">
      <defs>
        <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#22d3ee" />
          <stop offset="1" stopColor="#a78bfa" />
        </linearGradient>
      </defs>
      <path d="M20 2.5l15.2 8.8v17.4L20 37.5 4.8 28.7V11.3z" fill="rgba(124,156,255,.08)" stroke="url(#lg)" strokeWidth="1.8" />
      <g stroke="url(#lg)" strokeWidth="1.5" strokeLinecap="round">
        <path d="M20 20L20 9.5M20 20l9 5.2M20 20l-9 5.2" />
      </g>
      <g fill="#070a12" stroke="url(#lg)" strokeWidth="1.6">
        <circle cx="20" cy="20" r="3.6" />
        <circle cx="20" cy="9.5" r="2.3" />
        <circle cx="29" cy="25.2" r="2.3" />
        <circle cx="11" cy="25.2" r="2.3" />
      </g>
    </svg>
  )
}
