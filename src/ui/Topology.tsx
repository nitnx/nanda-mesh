import { useMemo, type CSSProperties, type KeyboardEvent } from 'react'
import { REQUESTER_DID, type AdmissionReport, type AgentEdge, type AgentRecord, type DelegationPlan, type HandshakeResult } from '../engine/agentWeb'
import { layoutTopology, type TopologyLayout } from '../engine/layout'
import { ORG_COLORS, TIER_COLOR, TIER_LABEL, initials, ms, shortCap, shortDid, truncate, usd } from '../lib/format'

interface Pt {
  x: number
  y: number
}

const NODE_R = 27
const HUB_R = 46

function edgeGeometry(a: Pt, b: Pt, c: Pt, rA: number, rB: number, bendBoost = 0) {
  const mx = (a.x + b.x) / 2
  const my = (a.y + b.y) / 2
  const chord = Math.hypot(a.x - b.x, a.y - b.y)
  const pull = Math.min(0.78, 0.22 + chord / 1150 + bendBoost)
  const q = { x: mx + (c.x - mx) * pull, y: my + (c.y - my) * pull }
  const unit = (from: Pt, to: Pt): Pt => {
    const d = Math.hypot(to.x - from.x, to.y - from.y) || 1
    return { x: (to.x - from.x) / d, y: (to.y - from.y) / d }
  }
  const ua = unit(a, q)
  const ub = unit(b, q)
  const s = { x: a.x + ua.x * rA, y: a.y + ua.y * rA }
  const e = { x: b.x + ub.x * (rB + 5), y: b.y + ub.y * (rB + 5) }
  const mid = { x: 0.25 * s.x + 0.5 * q.x + 0.25 * e.x, y: 0.25 * s.y + 0.5 * q.y + 0.25 * e.y }
  return { d: `M${s.x.toFixed(1)},${s.y.toFixed(1)} Q${q.x.toFixed(1)},${q.y.toFixed(1)} ${e.x.toFixed(1)},${e.y.toFixed(1)}`, mid }
}

function bandPath(layout: TopologyLayout, start: number, end: number): string {
  const pts: string[] = []
  const steps = Math.max(6, Math.ceil(((end - start) / (Math.PI * 2)) * 90))
  for (let i = 0; i <= steps; i++) {
    const a = start + ((end - start) * i) / steps
    pts.push(`${(layout.cx + layout.rxInner * Math.cos(a)).toFixed(1)},${(layout.cy + layout.ryInner * Math.sin(a)).toFixed(1)}`)
  }
  return `M${pts.join(' L')}`
}

interface TopologyProps {
  admission: AdmissionReport
  plan: DelegationPlan
  handshakes: HandshakeResult[]
  potential: AgentEdge[]
  selectedId: string | null
  hoverId: string | null
  showPotential: boolean
  onSelect: (id: string | null) => void
  onHover: (id: string | null) => void
}

export function Topology({ admission, plan, handshakes, potential, selectedId, hoverId, showPotential, onSelect, onHover }: TopologyProps) {
  const records = admission.records
  const layout = useMemo(
    () => layoutTopology(records.map((r) => ({ entryId: r.entryId, organization: r.organization, status: r.status, did: r.did }))),
    [records],
  )
  const byId = useMemo(() => new Map(records.map((r) => [r.entryId, r])), [records])
  const center: Pt = { x: layout.cx, y: layout.cy }
  const focus = hoverId ?? selectedId

  const planDepth = useMemo(() => {
    const m = new Map<string, number>()
    if (plan.ok) for (const n of plan.nodes) m.set(n.entryId, Math.min(m.get(n.entryId) ?? 99, n.depth))
    return m
  }, [plan])
  const rootEntry = plan.ok ? (plan.nodes[0]?.entryId ?? null) : null

  const handshakeByKey = useMemo(() => {
    const m = new Map<string, HandshakeResult>()
    for (const h of handshakes) m.set(`${h.initiator}|${h.responderEntryId}|${h.capability}`, h)
    return m
  }, [handshakes])

  const neighbours = useMemo(() => {
    const set = new Set<string>()
    if (!focus) return set
    const edges: Array<{ from: string; to: string }> = [...plan.agentEdges, ...(showPotential ? potential : [])]
    for (const e of edges) {
      if (e.from === focus) set.add(e.to)
      if (e.to === focus) set.add(e.from)
    }
    if (rootEntry === focus) set.add('__hub')
    return set
  }, [focus, plan.agentEdges, potential, showPotential, rootEntry])

  const pos = (id: string): Pt => layout.nodes[id] ?? center
  const radiusOf = (id: string): number => (layout.nodes[id]?.ring === 'outer' ? NODE_R - 2 : NODE_R)

  const planPairs = new Set(plan.agentEdges.map((e) => `${e.from}|${e.to}`))
  const potentialShown = showPotential ? potential.filter((e) => !planPairs.has(`${e.from}|${e.to}`)) : []

  const focusRecord: AgentRecord | undefined = focus ? byId.get(focus) : undefined
  const focusNode = focusRecord ? plan.nodes.find((n) => n.entryId === focusRecord.entryId) : undefined

  const onKey = (e: KeyboardEvent, id: string) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      onSelect(id)
    }
  }

  return (
    <div className="topology">
      <svg viewBox={`0 0 ${layout.width} ${layout.height}`} role="group" aria-label="Open Agentic Web discovery topology" onClick={() => onSelect(null)}>
        <defs>
          <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
            <path d="M32 0H0V32" fill="none" stroke="rgba(148,163,184,.055)" strokeWidth="1" />
          </pattern>
          <radialGradient id="vignette" cx="50%" cy="50%" r="60%">
            <stop offset="0" stopColor="rgba(99,102,241,.13)" />
            <stop offset="0.6" stopColor="rgba(34,211,238,.03)" />
            <stop offset="1" stopColor="rgba(0,0,0,0)" />
          </radialGradient>
          <linearGradient id="flow" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="#22d3ee" />
            <stop offset="1" stopColor="#a78bfa" />
          </linearGradient>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3.2" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <marker id="arrow-flow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0 1L9 5L0 9z" fill="#8fb4ff" />
          </marker>
          <marker id="arrow-bad" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0 1L9 5L0 9z" fill="#f87171" />
          </marker>
          <marker id="arrow-faint" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 1L9 5L0 9z" fill="rgba(148,163,184,.55)" />
          </marker>
        </defs>

        <rect width={layout.width} height={layout.height} fill="url(#grid)" />
        <rect width={layout.width} height={layout.height} fill="url(#vignette)" />

        {/* rings */}
        <ellipse cx={layout.cx} cy={layout.cy} rx={layout.rxInner} ry={layout.ryInner} className="ring ring-inner" />
        {admission.rejected.length > 0 ? <ellipse cx={layout.cx} cy={layout.cy} rx={layout.rxOuter} ry={layout.ryOuter} className="ring ring-outer" /> : null}

        {/* organisation territories */}
        {layout.orgs.map((o) => {
          const color = ORG_COLORS[o.index % ORG_COLORS.length] as string
          const lx = layout.cx + layout.rxInner * 0.66 * Math.cos(o.midAngle)
          const ly = layout.cy + layout.ryInner * 0.66 * Math.sin(o.midAngle)
          return (
            <g key={o.organization} className="org-band" aria-hidden="true">
              <path d={bandPath(layout, o.startAngle - 0.02, o.endAngle + 0.02)} stroke={color} />
              <text x={lx} y={ly} textAnchor="middle" fill={color}>
                {truncate(o.organization.toUpperCase(), 22)}
              </text>
            </g>
          )
        })}

        {/* registry spokes */}
        {records.map((r) => {
          const p = pos(r.entryId)
          const rejected = r.status === 'rejected'
          const dx = p.x - center.x
          const dy = p.y - center.y
          const d = Math.hypot(dx, dy) || 1
          const sx = center.x + (dx / d) * (HUB_R + 4)
          const sy = center.y + (dy / d) * (HUB_R + 4)
          const ex = p.x - (dx / d) * (radiusOf(r.entryId) + 4)
          const ey = p.y - (dy / d) * (radiusOf(r.entryId) + 4)
          return <line key={`spoke-${r.entryId}`} x1={sx} y1={sy} x2={ex} y2={ey} className={`spoke ${rejected ? 'bad' : ''} ${focus && focus !== r.entryId ? 'dim' : ''}`} />
        })}

        {/* potential delegation edges */}
        {potentialShown.map((e) => {
          const g = edgeGeometry(pos(e.from), pos(e.to), center, radiusOf(e.from), radiusOf(e.to))
          const connected = focus && (e.from === focus || e.to === focus)
          return <path key={`pot-${e.from}-${e.to}-${e.capabilityId}`} d={g.d} className={`edge potential ${focus && !connected ? 'dim' : ''}`} markerEnd="url(#arrow-faint)" />
        })}

        {/* request → root */}
        {plan.ok && rootEntry ? (
          <g>
            {(() => {
              const p = pos(rootEntry)
              const dx = p.x - center.x
              const dy = p.y - center.y
              const d = Math.hypot(dx, dy) || 1
              const h = handshakeByKey.get(`${REQUESTER_DID}|${rootEntry}|${plan.nodes[0]?.capabilityId}`)
              const bad = h && !h.ok
              return (
                <line
                  x1={center.x + (dx / d) * (HUB_R + 2)}
                  y1={center.y + (dy / d) * (HUB_R + 2)}
                  x2={p.x - (dx / d) * (NODE_R + 6)}
                  y2={p.y - (dy / d) * (NODE_R + 6)}
                  className={`edge plan ${bad ? 'bad' : ''}`}
                  markerEnd={bad ? 'url(#arrow-bad)' : 'url(#arrow-flow)'}
                />
              )
            })()}
          </g>
        ) : null}

        {/* plan delegation edges */}
        {plan.ok
          ? plan.agentEdges.map((e) => {
              const from = byId.get(e.from)
              const hs = handshakeByKey.get(`${from?.did}|${e.to}|${e.capabilityId}`)
              const bad = hs ? !hs.ok : false
              const g = edgeGeometry(pos(e.from), pos(e.to), center, radiusOf(e.from), radiusOf(e.to), 0.06)
              const connected = focus && (e.from === focus || e.to === focus)
              return (
                <g key={`plan-${e.from}-${e.to}-${e.capabilityId}`} className={focus && !connected ? 'dim' : ''}>
                  <path d={g.d} className={`edge plan ${bad ? 'bad' : ''}`} markerEnd={bad ? 'url(#arrow-bad)' : 'url(#arrow-flow)'} />
                  <text x={g.mid.x} y={g.mid.y - 5} textAnchor="middle" className={`edge-label ${bad ? 'bad' : ''}`}>
                    {shortCap(e.capabilityId)}
                    {e.count > 1 ? ` ×${e.count}` : ''}
                    {bad ? ' ✕ ABORT' : ''}
                  </text>
                </g>
              )
            })
          : null}

        {/* nodes */}
        {records.map((r) => {
          const node = layout.nodes[r.entryId]
          if (!node) return null
          const rejected = r.status === 'rejected'
          const hazard = !rejected && r.wouldReject
          const tier = r.trust.tier
          const color = TIER_COLOR[tier]
          const org = ORG_COLORS[Math.max(0, node.orgIndex) % ORG_COLORS.length] as string
          const inPlan = planDepth.has(r.entryId)
          const depth = planDepth.get(r.entryId)
          const isFocus = focus === r.entryId
          const dimmed = focus !== null && !isFocus && !neighbours.has(r.entryId)
          const above = Math.sin(node.angle) < -0.55
          const radius = radiusOf(r.entryId)
          const ringColor = hazard ? '#fb7185' : color
          return (
            <g
              key={r.entryId}
              transform={`translate(${node.x.toFixed(1)} ${node.y.toFixed(1)})`}
              className={`node ${rejected ? 'rejected' : ''} ${hazard ? 'hazard' : ''} ${inPlan ? 'in-plan' : ''} ${dimmed ? 'dim' : ''} ${selectedId === r.entryId ? 'selected' : ''}`}
              style={{ '--tier': ringColor, '--org': org } as CSSProperties}
              tabIndex={0}
              role="button"
              aria-pressed={selectedId === r.entryId}
              aria-label={`${r.name}, ${rejected ? 'rejected' : `${TIER_LABEL[tier]} trust ${r.trust.score.toFixed(2)}`}${inPlan ? `, delegation hop ${depth}` : ''}`}
              onClick={(ev) => {
                ev.stopPropagation()
                onSelect(r.entryId)
              }}
              onPointerEnter={() => onHover(r.entryId)}
              onPointerLeave={() => onHover(null)}
              onFocus={() => onHover(r.entryId)}
              onBlur={() => onHover(null)}
              onKeyDown={(ev) => onKey(ev, r.entryId)}
            >
              <title>{`${r.name} · ${shortDid(r.did)}`}</title>
              {selectedId === r.entryId ? <circle r={radius + 9} className="sel-ring" /> : null}
              {inPlan ? <circle r={radius + 5} className="plan-halo" /> : null}
              <circle r={radius} className="node-body" />
              <circle r={radius} className="node-ring" />
              <circle r={radius - 7} className="node-core" style={{ fill: `${org}22`, stroke: `${org}66` }} />
              <text className="node-initials" textAnchor="middle" dominantBaseline="central" fill={rejected ? '#fca5a5' : '#e6ebf5'}>
                {initials(r.name)}
              </text>
              {rejected ? (
                <g transform={`translate(${radius - 4} ${-radius + 4})`}>
                  <circle r="9" className="badge-bad" />
                  <path d="M-3.2 -3.2L3.2 3.2M3.2 -3.2L-3.2 3.2" className="badge-x" />
                </g>
              ) : hazard ? (
                <g transform={`translate(${radius - 4} ${-radius + 4})`}>
                  <circle r="9" className="badge-bad" />
                  <text className="badge-bang" textAnchor="middle" dominantBaseline="central">!</text>
                </g>
              ) : null}
              {inPlan && depth !== undefined ? (
                <g transform={`translate(${-radius + 4} ${-radius + 4})`}>
                  <circle r="9" className="badge-hop" />
                  <text className="badge-hop-t" textAnchor="middle" dominantBaseline="central">
                    {depth === 0 ? '▶' : depth}
                  </text>
                </g>
              ) : null}
              <text className="node-label" textAnchor="middle" y={above ? -radius - 20 : radius + 17}>
                {truncate(r.name, 24)}
              </text>
              <text className="node-sub" textAnchor="middle" y={above ? -radius - 8 : radius + 29}>
                {truncate(rejected && !r.did ? r.entryId : shortDid(r.did), 30)}
              </text>
            </g>
          )
        })}

        {/* hub */}
        <g className="hub" transform={`translate(${center.x} ${center.y})`} aria-hidden="true">
          <circle r={HUB_R + 16} className="hub-pulse" />
          <circle r={HUB_R + 7} className="hub-halo" />
          <circle r={HUB_R} className="hub-body" />
          <path d="M0 -17 L15 -8.500 L15 8.500 L0 17 L-15 8.500 L-15 -8.500 Z" className="hub-hex" />
          <circle r="4.500" className="hub-dot" />
          <text y="31" textAnchor="middle" className="hub-label">NANDA INDEX</text>
        </g>
      </svg>

      <div className="topo-legend" aria-hidden="true">
        <span style={{ '--c': TIER_COLOR.trusted } as CSSProperties}><i />Trusted</span>
        <span style={{ '--c': TIER_COLOR.provisional } as CSSProperties}><i />Provisional</span>
        <span style={{ '--c': TIER_COLOR.untrusted } as CSSProperties}><i />Untrusted</span>
        <span style={{ '--c': TIER_COLOR.rejected } as CSSProperties}><i />Quarantined</span>
        <span className="legend-line plan"><b />Delegation</span>
        <span className="legend-line pot"><b />Potential</span>
      </div>

      <div className={`topo-readout ${focusRecord ? 'live' : ''}`} aria-live="polite">
        {focusRecord ? (
          <>
            <div className="ro-title">
              <strong>{focusRecord.name}</strong>
              <span className={`ro-status ${focusRecord.status}`}>{focusRecord.status === 'rejected' ? 'quarantined' : focusRecord.wouldReject ? 'unverified' : TIER_LABEL[focusRecord.trust.tier].toLowerCase()}</span>
            </div>
            <div className="ro-did">{focusRecord.did ?? focusRecord.entryId}</div>
            <div className="ro-meta">
              {focusRecord.status === 'admitted' ? <span>trust {focusRecord.trust.score.toFixed(2)}</span> : <span>{focusRecord.findings.filter((f) => f.severity === 'error')[0]?.code ?? 'rejected'}</span>}
              {focusRecord.card ? <span>{usd(focusRecord.card.sla.costPerCallUsd)}/call</span> : null}
              {focusRecord.card ? <span>p95 {ms(focusRecord.card.sla.p95LatencyMs)}</span> : null}
              {focusNode ? <span className="hop">hop {focusNode.depth}</span> : null}
            </div>
          </>
        ) : (
          <span className="ro-hint">Hover or focus a node · click to inspect · click empty space to clear</span>
        )}
      </div>
    </div>
  )
}
