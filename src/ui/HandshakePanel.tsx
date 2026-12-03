import { useMemo, useState } from 'react'
import type { AdmissionReport, HandshakeResult } from '../engine/agentWeb'
import { shortDid } from '../lib/format'
import { Chip, Icon } from './primitives'

interface Item {
  key: string
  kind: 'session' | 'probe'
  h: HandshakeResult
}

export function HandshakePanel({ admission, handshakes }: { admission: AdmissionReport; handshakes: HandshakeResult[] }) {
  const items = useMemo<Item[]>(
    () => [
      ...handshakes.map((h, i): Item => ({ key: `s${i}`, kind: 'session', h })),
      ...admission.records.filter((r) => r.probe).map((r): Item => ({ key: `p-${r.entryId}`, kind: 'probe', h: r.probe as HandshakeResult })),
    ],
    [admission, handshakes],
  )
  const firstBad = items.find((i) => !i.h.ok)
  const [picked, setPicked] = useState<string | null>(null)
  const current = items.find((i) => i.key === picked) ?? firstBad ?? items[0]

  if (!current) return <p className="empty">No handshakes yet — a feasible delegation plan is required.</p>
  const h = current.h

  return (
    <div className="handshake">
      <p className="lede small">
        Static signatures prove a card was <em>issued</em> by a DID; the handshake proves the endpoint currently <em>controls</em> that DID's key. A replayed card cannot answer the challenge.
      </p>
      <div className="hs-list" role="listbox" aria-label="Handshakes">
        {items.map((it) => (
          <button key={it.key} role="option" aria-selected={it.key === current.key} className={`hs-item ${it.key === current.key ? 'sel' : ''} ${it.h.ok ? 'ok' : 'bad'}`} onClick={() => setPicked(it.key)}>
            <i className="dot" />
            <span>
              <b>{it.kind === 'probe' ? 'probe' : 'session'}</b> {shortDid(it.h.initiator).split('.')[0]} → {it.h.responderEntryId}
            </span>
            <small>{it.h.ok ? 'verified' : it.h.failure}</small>
          </button>
        ))}
      </div>

      <div className="seq">
        <div className="lanes">
          <div><small>initiator</small><code>{shortDid(h.initiator)}</code></div>
          <div><small>responder</small><code>{shortDid(h.responder)}</code></div>
        </div>
        <ol className="msgs">
          {h.messages.map((m) => {
            const toRight = m.from === h.initiator
            return (
              <li key={m.step} className={`msg ${m.type.toLowerCase()} ${toRight ? 'r' : 'l'}`}>
                <div className="msg-h">
                  <span className="msg-n">{m.step}</span>
                  <b>{m.type}</b>
                  <span className="msg-arrow"><Icon name="arrow" size={14} /></span>
                </div>
                <p>{m.summary}</p>
                <dl>
                  {Object.entries(m.payload).map(([k, v]) => (
                    <div key={k}>
                      <dt>{k}</dt>
                      <dd>{String(v).length > 44 ? `${String(v).slice(0, 44)}…` : String(v)}</dd>
                    </div>
                  ))}
                </dl>
              </li>
            )
          })}
        </ol>
        <div className={`verdict ${h.ok ? 'verified' : 'rejected'}`}>
          <span className="verdict-ic"><Icon name={h.ok ? 'check' : 'x'} size={16} /></span>
          <div>
            <strong>{h.ok ? `SESSION ESTABLISHED · ${h.sessionId}` : `HANDSHAKE ABORTED · ${h.failure}`}</strong>
            <small>{current.kind === 'probe' ? 'Admission probe from the registry' : 'Delegation hop'} · capability <code>{h.capability}</code> · nonce <code>{h.nonce.slice(0, 12)}…</code></small>
          </div>
          <Chip tone={h.ok ? 'ok' : 'bad'}>{h.ok ? 'key control proven' : 'no key control'}</Chip>
        </div>
      </div>
    </div>
  )
}
