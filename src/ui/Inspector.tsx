import type { CSSProperties } from 'react'
import type { AdmissionReport, AgentRecord } from '../engine/agentWeb'
import { errorCodes } from '../engine/agentWeb'
import { TIER_COLOR, ms, shortDid, usd } from '../lib/format'
import { CheckRow, Chip, Meter, TierBadge, TrustRing } from './primitives'

interface Props {
  admission: AdmissionReport
  record: AgentRecord | null
  onSelect: (id: string) => void
  onOpenValidator: (id: string) => void
}

export function Inspector({ admission, record, onSelect, onOpenValidator }: Props) {
  if (!record) return <Roster admission={admission} onSelect={onSelect} />
  const card = record.card
  const codes = errorCodes(record)
  return (
    <div className="inspector">
      <div className="insp-head">
        <TrustRing score={record.trust.score} tier={record.trust.tier} />
        <div className="insp-title">
          <h3>{record.name}</h3>
          <code className="did">{record.did ?? '(no valid DID)'}</code>
          <div className="insp-badges">
            <TierBadge tier={record.trust.tier} score={record.trust.score} />
            <Chip tone="muted">{record.organization}</Chip>
            <Chip tone="muted">entry · {record.entryId}</Chip>
            {record.status === 'admitted' && record.wouldReject ? <Chip tone="bad">admitted unverified</Chip> : null}
          </div>
        </div>
      </div>

      {codes.length > 0 ? (
        <div className={`alert ${record.status === 'rejected' ? 'bad' : 'warn'}`}>
          <div>
            <b>{record.status === 'rejected' ? 'Rejected' : 'Would be rejected'}:</b> {codes.map((c) => <code key={c} className="code-pill">{c}</code>)}
            <ul className="findings">
              {record.findings
                .filter((f) => f.severity === 'error')
                .slice(0, 6)
                .map((f, i) => (
                  <li key={i}>
                    <code>{f.path}</code> {f.message}
                  </li>
                ))}
            </ul>
          </div>
        </div>
      ) : null}

      <h4>Admission pipeline</h4>
      <ul className="checks">
        {record.checks.map((c) => (
          <CheckRow key={c.id} check={c} />
        ))}
      </ul>

      {record.status === 'admitted' && record.trust.components.length > 0 ? (
        <>
          <h4>Trust & reputation</h4>
          <ul className="trust-list">
            {record.trust.components.map((c) => (
              <li key={c.label}>
                <span>{c.label}</span>
                <Meter value={Math.abs(c.value)} color={c.value < 0 ? '#f87171' : TIER_COLOR[record.trust.tier]} />
                <b>{c.value >= 0 ? '+' : '−'}{Math.abs(c.value).toFixed(2)}</b>
              </li>
            ))}
          </ul>
          <ul className="notes">
            {record.trust.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </>
      ) : null}

      {record.attestations.length > 0 ? (
        <>
          <h4>Anchor attestations</h4>
          <ul className="att-list">
            {record.attestations.map((a) => (
              <li key={a.attestation.id}>
                <Chip tone={a.valid ? 'ok' : 'bad'}>{a.valid ? 'valid' : a.reason}</Chip>
                <span>{a.attestation.claim}</span>
                <small>{shortDid(a.attestation.issuer)}</small>
              </li>
            ))}
          </ul>
        </>
      ) : null}

      {card ? (
        <>
          <h4>Service level</h4>
          <div className="sla">
            <Chip>{usd(card.sla.costPerCallUsd)} / call</Chip>
            <Chip>p95 {ms(card.sla.p95LatencyMs)}</Chip>
            <Chip>{card.sla.rateLimitPerMin} req/min</Chip>
            <Chip>{(card.sla.availability * 100).toFixed(2)}% avail</Chip>
          </div>

          <h4>Capabilities</h4>
          <ul className="caps">
            {card.capabilities.map((c) => (
              <li key={c.id}>
                <code>{c.id}</code>
                <span>{c.name}</span>
                {c.requires.length > 0 ? (
                  <div className="requires">
                    delegates to {c.requires.map((r) => <code key={r} className="req">{r}</code>)}
                  </div>
                ) : null}
              </li>
            ))}
          </ul>

          <h4>MCP endpoints</h4>
          <ul className="mcp">
            {card.mcp.map((m) => (
              <li key={m.url}>
                <code>{m.url}</code>
                <small>{m.transport} · {m.tools.join(', ') || 'no tools listed'}</small>
              </li>
            ))}
          </ul>
        </>
      ) : null}

      <button className="btn" onClick={() => onOpenValidator(record.entryId)}>
        Open card in live validator
      </button>
    </div>
  )
}

function Roster({ admission, onSelect }: { admission: AdmissionReport; onSelect: (id: string) => void }) {
  return (
    <div className="roster">
      <p className="lede small">
        {admission.admitted.length} admitted · {admission.rejected.length} quarantined. Select a node in the topology, or a row below, to inspect its admission pipeline.
      </p>
      <ul>
        {admission.records.map((r) => (
          <li key={r.entryId}>
            <button className="roster-row" onClick={() => onSelect(r.entryId)} style={{ '--c': r.wouldReject && r.status === 'admitted' ? '#fb7185' : TIER_COLOR[r.trust.tier] } as CSSProperties}>
              <i className="dot" />
              <span className="roster-name">
                <strong>{r.name}</strong>
                <small>{r.did ? shortDid(r.did) : r.entryId}</small>
              </span>
              {r.status === 'rejected' ? <code className="code-pill">{errorCodes(r)[0] ?? 'rejected'}</code> : <TierBadge tier={r.trust.tier} score={r.trust.score} />}
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}
