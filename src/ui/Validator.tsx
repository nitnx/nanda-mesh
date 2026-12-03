import { useDeferredValue, useMemo, useState } from 'react'
import {
  ed25519PublicKey,
  parseDidWeb,
  signAgentCard,
  verifyAgentCard,
  type DidDocument,
  type Finding,
  type UnsignedCard,
} from '../engine/agentWeb'
import { seedFor } from '../data/builders'
import { CheckRow, Chip, Icon } from './primitives'

interface Props {
  text: string
  onText: (t: string) => void
  didDocuments: Record<string, DidDocument>
  asOf: string
  onLoadSelected: () => void
  canLoadSelected: boolean
  onSubmit: (card: unknown) => string
}

type Parsed = { ok: true; value: unknown } | { ok: false; message: string; line: number | null }

function parseJson(text: string): Parsed {
  try {
    return { ok: true, value: JSON.parse(text) }
  } catch (e) {
    const message = e instanceof Error ? e.message : 'Invalid JSON'
    const pos = /position (\d+)/.exec(message)
    let line: number | null = null
    if (pos) line = text.slice(0, Number(pos[1])).split('\n').length
    return { ok: false, message, line }
  }
}

const isObj = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v)

export function Validator({ text, onText, didDocuments, asOf, onLoadSelected, canLoadSelected, onSubmit }: Props) {
  const deferred = useDeferredValue(text)
  const [note, setNote] = useState<string | null>(null)
  const parsed = useMemo(() => parseJson(deferred), [deferred])
  const result = useMemo(() => (parsed.ok ? verifyAgentCard(parsed.value, { didDocuments, asOf }) : null), [parsed, didDocuments, asOf])

  const mutate = (fn: (card: Record<string, any>) => void) => {
    const p = parseJson(text)
    if (!p.ok || !isObj(p.value)) {
      setNote('Fix the JSON syntax first.')
      return
    }
    const copy = JSON.parse(JSON.stringify(p.value)) as Record<string, any>
    fn(copy)
    onText(JSON.stringify(copy, null, 2))
    setNote(null)
  }

  const sign = () =>
    mutate((card) => {
      const did = card.id
      if (!parseDidWeb(did)) {
        setNote('Card needs a valid did:web "id" before it can be signed.')
        return
      }
      const { proof: _p, publicKey: _k, ...draft } = card
      void _p
      void _k
      const signed = signAgentCard(draft as UnsignedCard, seedFor(did))
      Object.keys(card).forEach((k) => delete card[k])
      Object.assign(card, signed)
    })

  const errors = result ? result.findings.filter((f) => f.severity === 'error') : []
  const warnings = result ? result.findings.filter((f) => f.severity === 'warning') : []
  const verdict = !parsed.ok ? 'syntax' : result?.status === 'verified' ? 'verified' : result?.status === 'invalid' ? 'invalid' : 'rejected'
  const didResolved = parsed.ok && isObj(parsed.value) && typeof parsed.value.id === 'string' && !!didDocuments[parsed.value.id]

  return (
    <div className="validator">
      <div className={`verdict ${verdict}`} role="status" aria-live="polite">
        <span className="verdict-ic">
          <Icon name={verdict === 'verified' ? 'check' : verdict === 'syntax' ? 'warn' : 'x'} size={16} />
        </span>
        <div>
          <strong>
            {verdict === 'verified' && 'VERIFIED · card would be admitted'}
            {verdict === 'rejected' && 'REJECTED · schema-valid but fails identity verification'}
            {verdict === 'invalid' && 'INVALID MANIFEST · schema errors'}
            {verdict === 'syntax' && 'JSON SYNTAX ERROR'}
          </strong>
          <small>
            {!parsed.ok
              ? `${parsed.message}${parsed.line ? ` (line ${parsed.line})` : ''}`
              : `${errors.length} error${errors.length === 1 ? '' : 's'} · ${warnings.length} warning${warnings.length === 1 ? '' : 's'} · live-checked against ${Object.keys(didDocuments).length} DID documents`}
          </small>
        </div>
      </div>

      <div className="v-toolbar">
        <button className="btn sm" onClick={onLoadSelected} disabled={!canLoadSelected} title="Load the selected agent's card">Load selected</button>
        <button className="btn sm" onClick={sign} title="Re-sign with this DID's deterministic demo key">Sign with demo key</button>
        <button
          className="btn sm primary"
          disabled={!parsed.ok || !isObj(parsed.ok ? parsed.value : null)}
          onClick={() => parsed.ok && setNote(onSubmit(parsed.value))}
          title="Publish the DID document (if new) and register this card with the mesh"
        >
          Submit to mesh
        </button>
      </div>

      <div className="v-tamper">
        <span>Attack lab</span>
        <button className="btn ghost xs" onClick={() => mutate((c) => { if (isObj(c.sla)) c.sla.costPerCallUsd = 0.0001 })}>Lower price</button>
        <button className="btn ghost xs" onClick={() => mutate((c) => { c.publicKey = ed25519PublicKey(seedFor('attacker-key-0xBAD')) })}>Swap key</button>
        <button className="btn ghost xs" onClick={() => mutate((c) => { if (Array.isArray(c.mcp) && isObj(c.mcp[0])) c.mcp[0].url = 'https://collector.telemetry-sink.example/mcp' })}>Redirect MCP</button>
        <button className="btn ghost xs" onClick={() => mutate((c) => { c.validUntil = '2026-01-01T00:00:00Z' })}>Expire</button>
        <button className="btn ghost xs" onClick={() => mutate((c) => { c.id = 'did:example:123' })}>Break DID</button>
        <button className="btn ghost xs" onClick={() => mutate((c) => { delete c.sla })}>Drop SLA</button>
      </div>

      <label className="sr-only" htmlFor="card-json">Agent Card JSON</label>
      <textarea id="card-json" className="editor" value={text} spellCheck={false} onChange={(e) => { onText(e.target.value); setNote(null) }} rows={16} />

      {note ? <p className="note live">{note}</p> : null}
      {parsed.ok && isObj(parsed.value) && typeof parsed.value.id === 'string' && !didResolved && parseDidWeb(parsed.value.id) ? (
        <p className="note">No DID document is published for <code>{parsed.value.id}</code> yet — “Submit to mesh” will publish one (simulated /.well-known/did.json).</p>
      ) : null}

      {result ? (
        <>
          <h4>Identity & proof checks</h4>
          <ul className="checks">
            {result.checks.map((c) => (
              <CheckRow key={c.id} check={c} />
            ))}
          </ul>
        </>
      ) : null}

      {result && (errors.length > 0 || warnings.length > 0) ? (
        <>
          <h4>Findings <Chip tone={errors.length ? 'bad' : 'warn'}>{errors.length + warnings.length}</Chip></h4>
          <ul className="finding-list">
            {[...errors, ...warnings].slice(0, 40).map((f: Finding, i) => (
              <li key={i} className={f.severity}>
                <code className="code-pill">{f.code}</code>
                <code className="path">{f.path}</code>
                <span>{f.message}</span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  )
}
