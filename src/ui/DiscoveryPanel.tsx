import type { CSSProperties } from 'react'
import type { DiscoveryResult } from '../engine/agentWeb'
import { TIER_COLOR, ms, shortCap, usd } from '../lib/format'
import { Chip, Meter, Panel, TierBadge } from './primitives'

interface Props {
  discovery: DiscoveryResult
  query: string
  selectedId: string | null
  onSelect: (id: string) => void
}

export function DiscoveryPanel({ discovery, query, selectedId, onSelect }: Props) {
  const { matches, filtered, quarantined } = discovery
  return (
    <Panel
      title="Semantic capability discovery"
      kicker={query.trim() ? `“${query.trim()}”` : 'Type a query'}
      actions={<Chip tone="info">{matches.length} match{matches.length === 1 ? '' : 'es'}</Chip>}
    >
      {matches.length === 0 ? <p className="empty">No admitted agent matches this query under the current trust constraints.</p> : null}
      <ol className="matches">
        {matches.map((m) => (
          <li key={m.entryId + m.capabilityId}>
            <button className={`match ${selectedId === m.entryId ? 'sel' : ''}`} onClick={() => onSelect(m.entryId)} style={{ '--c': TIER_COLOR[m.tier] } as CSSProperties}>
              <span className="match-rank">{m.rank}</span>
              <span className="match-main">
                <span className="match-top">
                  <strong>{m.name}</strong>
                  <TierBadge tier={m.tier} score={m.trust} />
                </span>
                <span className="match-cap">
                  <code>{m.capabilityId}</code> · {m.organization}
                </span>
                <span className="match-bars">
                  <span title="Semantic relevance">
                    relevance <Meter value={m.relevance} color="#7c9cff" /> <b>{m.relevance.toFixed(2)}</b>
                  </span>
                  <span className="match-sla">
                    {usd(m.costUsd)} · {ms(m.latencyMs)} · {m.ratePerMin}/min
                  </span>
                </span>
                <span className="match-why">{m.reasons.slice(0, 2).join(' · ')}</span>
              </span>
            </button>
          </li>
        ))}
      </ol>

      {filtered.length > 0 ? (
        <div className="subsection">
          <div className="sub-h">Filtered by constraints</div>
          <ul className="plain">
            {filtered.map((f) => (
              <li key={f.entryId + f.capabilityId}>
                <button className="linklike" onClick={() => onSelect(f.entryId)}>
                  {f.name}
                </button>
                <code>{shortCap(f.capabilityId)}</code>
                <span className="reason warn">{f.reason}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {quarantined.length > 0 ? (
        <div className="subsection danger">
          <div className="sub-h">Quarantined — matched your query, but rejected at admission</div>
          <ul className="plain">
            {quarantined.map((q) => (
              <li key={q.entryId}>
                <button className="linklike" onClick={() => onSelect(q.entryId)}>
                  {q.name}
                </button>
                <code>{q.entryId}</code>
                <span className="reason bad">relevance {q.relevance.toFixed(2)} · {q.codes.join(', ')}</span>
              </li>
            ))}
          </ul>
          <p className="note">A naive registry would have ranked these first. NandaMesh never routes to them.</p>
        </div>
      ) : null}
    </Panel>
  )
}
