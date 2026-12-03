import type { CSSProperties } from 'react'
import { REQUESTER_DID, type DelegationPlan, type HandshakeResult } from '../engine/agentWeb'
import { TIER_COLOR, ms, shortCap, usd } from '../lib/format'
import { Chip, Icon, Panel, TierBadge } from './primitives'

interface Props {
  plan: DelegationPlan
  handshakes: HandshakeResult[]
  selectedId: string | null
  onSelect: (id: string) => void
  unsafe: boolean
  spoofedHops: number
}

export function PlanPanel({ plan, handshakes, selectedId, onSelect, unsafe, spoofedHops }: Props) {
  const hsFor = (initiator: string | null, entryId: string, cap: string) => handshakes.find((h) => h.responderEntryId === entryId && h.capability === cap && (initiator === null || h.initiator === initiator))
  const nodeById = new Map(plan.nodes.map((n) => [n.id, n]))

  return (
    <Panel
      title="Multi-hop A2A delegation plan"
      kicker={`goal · ${plan.goal}`}
      actions={plan.ok ? <Chip tone="ok">feasible · cycle-free</Chip> : <Chip tone="bad">no feasible plan</Chip>}
    >
      {unsafe && spoofedHops > 0 ? (
        <div className="alert bad" role="alert">
          <Icon name="warn" size={15} />
          <span>
            <b>{spoofedHops} of {plan.nodes.length} calls</b> are routed to agents that strict verification would reject. Their A2A handshakes ABORT — without the handshake, money and data would flow to the attacker.
          </span>
        </div>
      ) : null}

      {plan.ok ? (
        <>
          <ol className="plan-tree">
            {plan.nodes.map((n) => {
              const parent = n.parentId ? nodeById.get(n.parentId) : null
              const h = hsFor(parent ? parent.did : REQUESTER_DID, n.entryId, n.capabilityId)
              return (
                <li key={n.id} style={{ '--depth': n.depth, '--c': TIER_COLOR[n.tier] } as CSSProperties}>
                  <button className={`plan-row ${selectedId === n.entryId ? 'sel' : ''}`} onClick={() => onSelect(n.entryId)}>
                    <span className="hop">{n.depth === 0 ? 'ROOT' : `hop ${n.depth}`}</span>
                    <span className="plan-main">
                      <strong>{n.name}</strong> <code className="entry">{n.entryId}</code>
                      <span className="plan-cap">
                        <code>{n.capabilityId}</code>
                        {n.depth > 0 && n.requirement !== n.capabilityId ? <em> ← semantic match for {shortCap(n.requirement)}</em> : null}
                      </span>
                    </span>
                    <span className="plan-metrics">
                      <span>{usd(n.costUsd)}</span>
                      <span>{ms(n.latencyMs)}</span>
                      <TierBadge tier={n.tier} score={n.trust} />
                      {h ? <Chip tone={h.ok ? 'ok' : 'bad'} title={h.failure ?? 'handshake verified'}>{h.ok ? '🔐 session' : '⛔ abort'}</Chip> : null}
                    </span>
                  </button>
                </li>
              )
            })}
          </ol>
          <dl className="plan-totals">
            <div><dt>Total cost</dt><dd>{usd(plan.totalCostUsd)}<small> / {usd(plan.constraints.maxCostUsd)}</small></dd></div>
            <div><dt>Critical path</dt><dd>{ms(plan.criticalPathLatencyMs)}<small> / {ms(plan.constraints.maxLatencyMs)}</small></dd></div>
            <div><dt>Depth</dt><dd>{plan.maxDepth}<small> / {plan.constraints.maxHops} hops</small></dd></div>
            <div><dt>Chain trust</dt><dd>{plan.chainTrust.toFixed(2)}<small> weakest link</small></dd></div>
          </dl>
        </>
      ) : (
        <div className="plan-fail">
          {plan.failures.length === 0 ? <p className="empty">No plan.</p> : null}
          {plan.failures.map((f, i) => (
            <div className="alert bad" key={i}>
              <Icon name="x" size={14} />
              <span>
                <b>{f.code}</b> · {f.message}
                {f.path.length ? <small> via {f.path.join(' → ')}</small> : null}
              </span>
            </div>
          ))}
          <p className="note">Try raising the budget, lowering min trust, or allowing more hops.</p>
        </div>
      )}

      {plan.cyclesAvoided.length > 0 ? (
        <div className="subsection">
          <div className="sub-h">Cycles avoided ({plan.cyclesAvoided.length})</div>
          <ul className="plain">
            {plan.cyclesAvoided.map((c, i) => (
              <li key={i} className="cycle">
                <Icon name="link" size={12} /> <span>{c.path.join(' → ')}</span> <span className="reason warn">↺ re-entry rejected</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {plan.skipped.filter((s) => s.reason !== 'cycle').length > 0 ? (
        <details className="subsection">
          <summary className="sub-h">Candidates skipped ({plan.skipped.filter((s) => s.reason !== 'cycle').length})</summary>
          <ul className="plain">
            {plan.skipped
              .filter((s) => s.reason !== 'cycle')
              .map((s, i) => (
                <li key={i}>
                  <button className="linklike" onClick={() => onSelect(s.entryId)}>{s.name}</button>
                  <code>{shortCap(s.requirement)}</code>
                  <span className="reason warn">{s.reason} · {s.detail}</span>
                </li>
              ))}
          </ul>
        </details>
      ) : null}
    </Panel>
  )
}
