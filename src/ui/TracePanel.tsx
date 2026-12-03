import { useMemo, useState } from 'react'
import { traceToJson, traceToMarkdown, type MeshRun, type ProtocolTrace } from '../engine/agentWeb'
import { copyText, downloadText } from '../lib/download'
import { Chip, Icon } from './primitives'

type View = 'events' | 'json' | 'markdown'

export function TracePanel({ trace, run, slug }: { trace: ProtocolTrace; run: MeshRun; slug: string }) {
  const [view, setView] = useState<View>('events')
  const [phase, setPhase] = useState<string>('all')
  const [flash, setFlash] = useState<string | null>(null)
  const json = useMemo(() => traceToJson(trace), [trace])
  const markdown = useMemo(() => traceToMarkdown(trace, run), [trace, run])
  const phases = useMemo(() => ['all', ...new Set(trace.events.map((e) => e.phase))], [trace])
  const events = phase === 'all' ? trace.events : trace.events.filter((e) => e.phase === phase)

  const say = (m: string) => {
    setFlash(m)
    setTimeout(() => setFlash(null), 1600)
  }
  const copy = async (text: string, label: string) => say((await copyText(text)) ? `${label} copied` : 'Copy failed')

  return (
    <div className="trace">
      <div className="trace-actions">
        <button className="btn primary sm" onClick={() => downloadText(`nandamesh-${slug}-trace.json`, 'application/json', json)}><Icon name="download" size={13} /> JSON</button>
        <button className="btn primary sm" onClick={() => downloadText(`nandamesh-${slug}-trace.md`, 'text/markdown', markdown)}><Icon name="download" size={13} /> Markdown</button>
        <button className="btn sm" onClick={() => copy(json, 'JSON')}><Icon name="copy" size={13} /> Copy JSON</button>
        <button className="btn sm" onClick={() => copy(markdown, 'Markdown')}><Icon name="copy" size={13} /> Copy MD</button>
        {flash ? <span className="flash" role="status">{flash}</span> : null}
      </div>
      <div className="digest">
        <span>digest</span> <code title={trace.digest}>sha256:{trace.digest.slice(0, 24)}…</code>
        <Chip tone="muted">{trace.events.length} events</Chip>
      </div>
      <div className="seg" role="tablist" aria-label="Trace view">
        {(['events', 'json', 'markdown'] as View[]).map((v) => (
          <button key={v} role="tab" aria-selected={view === v} className={view === v ? 'on' : ''} onClick={() => setView(v)}>{v}</button>
        ))}
      </div>

      {view === 'events' ? (
        <>
          <div className="phase-chips">
            {phases.map((p) => (
              <button key={p} className={`chip-btn ${phase === p ? 'on' : ''}`} onClick={() => setPhase(p)}>{p}</button>
            ))}
          </div>
          <ol className="events">
            {events.map((e) => (
              <li key={e.seq} className={e.status}>
                <span className="ev-n">{e.seq}</span>
                <span className="ev-body">
                  <code>{e.type}</code>
                  <span>{e.message}</span>
                </span>
              </li>
            ))}
          </ol>
        </>
      ) : (
        <pre className="code-view" tabIndex={0}>{view === 'json' ? json : markdown}</pre>
      )}
    </div>
  )
}
