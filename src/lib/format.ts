import type { TrustTier } from '../engine/agentWeb'

export const TIER_COLOR: Record<TrustTier, string> = {
  trusted: '#34d399',
  provisional: '#fbbf24',
  untrusted: '#fb923c',
  rejected: '#f87171',
}

export const TIER_LABEL: Record<TrustTier, string> = {
  trusted: 'Trusted',
  provisional: 'Provisional',
  untrusted: 'Untrusted',
  rejected: 'Rejected',
}

export const ORG_COLORS = ['#60a5fa', '#a78bfa', '#22d3ee', '#f472b6', '#34d399', '#fbbf24', '#fb7185', '#818cf8', '#2dd4bf', '#c084fc']

export const usd = (n: number): string => (n === 0 ? '$0' : n < 0.01 ? `$${n.toFixed(4)}` : `$${n.toFixed(n < 1 ? 3 : 2)}`.replace(/0+$/, '').replace(/\.$/, ''))

export const ms = (n: number): string => (n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}s` : `${Math.round(n)}ms`)

export const shortDid = (did: string | null): string => (did ? did.replace(/^did:web:/, '') : '—')

export const shortCap = (id: string): string => id.split('.').slice(-2).join('.')

export const initials = (name: string): string => {
  const words = name.replace(/[^A-Za-z0-9 ]/g, ' ').split(/\s+/).filter(Boolean)
  if (words.length === 0) return '??'
  if (words.length === 1) return (words[0] as string).slice(0, 2).toUpperCase()
  return `${(words[0] as string)[0]}${(words[1] as string)[0]}`.toUpperCase()
}

export const truncate = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
