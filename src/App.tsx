import { startTransition, useMemo, useState, type CSSProperties } from 'react'
import { getPresets, type Preset } from './data/presets'
import { seedFor } from './data/builders'
import {
  admitRegistry,
  buildMesh,
  buildTrace,
  createDidDocument,
  discoverAgents,
  parseDidWeb,
  planDelegation,
  potentialEdges,
  runHandshakes,
  type DidDocument,
  type MeshRegistry,
  type MeshRun,
  type PlanConstraints,
  type RegistryEntry,
} from './engine/agentWeb'
import { ms, usd } from './lib/format'
import { DiscoveryPanel } from './ui/DiscoveryPanel'
import { HandshakePanel } from './ui/HandshakePanel'
import { Inspector } from './ui/Inspector'
import { MissionControl } from './ui/MissionControl'
import { PlanPanel } from './ui/PlanPanel'
import { Icon, Logo } from './ui/primitives'
import { Topology } from './ui/Topology'
import { TracePanel } from './ui/TracePanel'
import { Validator } from './ui/Validator'

type Tab = 'inspector' | 'validator' | 'handshake' | 'trace'

interface Custom {
  entries: RegistryEntry[]
  didDocuments: Record<string, DidDocument>
  controllers: Record<string, string>
}
const NO_CUSTOM: Custom = { entries: [], didDocuments: {}, controllers: {} }

function defaultValidatorText(p: Preset): string {
  const pick = p.registry.entries.find((e) => e.entryId.includes('impostor')) ?? p.registry.entries[0]
  return JSON.stringify(pick?.card ?? {}, null, 2)
}

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'inspector', label: 'Inspector' },
  { id: 'validator', label: 'Validator' },
  { id: 'handshake', label: 'Handshake' },
  { id: 'trace', label: 'Trace' },
]

export function App() {
  const presets = useMemo(() => getPresets(), [])
  const [presetId, setPresetId] = useState(presets[0]?.id as string)
  const preset = presets.find((p) => p.id === presetId) as Preset

  const [enforce, setEnforce] = useState(preset.defaults.enforce)
  const [query, setQuery] = useState(preset.defaults.query)
  const [goal, setGoal] = useState(preset.defaults.goal)
  const [constraints, setConstraints] = useState<PlanConstraints>(preset.defaults.constraints)
  const [custom, setCustom] = useState<Custom>(NO_CUSTOM)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [hoverId, setHoverId] = useState<string | null>(null)
  const [tab, setTab] = useState<Tab>('inspector')
  const [showPotential, setShowPotential] = useState(false)
  const [validatorText, setValidatorText] = useState(() => defaultValidatorText(preset))

  const choosePreset = (id: string) => {
    const p = presets.find((x) => x.id === id) as Preset
    startTransition(() => {
      setPresetId(id)
      setEnforce(p.defaults.enforce)
      setQuery(p.defaults.query)
      setGoal(p.defaults.goal)
      setConstraints(p.defaults.constraints)
      setCustom(NO_CUSTOM)
      setSelectedId(null)
      setHoverId(null)
      setValidatorText(defaultValidatorText(p))
    })
  }

  const registry = useMemo<MeshRegistry>(
    () => ({ ...preset.registry, entries: [...preset.registry.entries, ...custom.entries], didDocuments: { ...preset.registry.didDocuments, ...custom.didDocuments } }),
    [preset, custom],
  )
  const controllers = useMemo(() => ({ ...preset.controllers, ...custom.controllers }), [preset, custom])

  const admission = useMemo(() => admitRegistry(registry, { controllers, enforce }), [registry, controllers, enforce])
  const mesh = useMemo(() => buildMesh(admission), [admission])
  const discovery = useMemo(
    () => discoverAgents(mesh, { text: query, minTrust: constraints.minTrust, minRatePerMin: constraints.demandPerMin }),
    [mesh, query, constraints.minTrust, constraints.demandPerMin],
  )
  const plan = useMemo(() => planDelegation(mesh, goal, constraints), [mesh, goal, constraints])
  const handshakes = useMemo(() => runHandshakes(mesh, plan, registry, controllers), [mesh, plan, registry, controllers])
  const potential = useMemo(() => potentialEdges(mesh), [mesh])
  const run = useMemo<MeshRun>(
    () => ({ input: { registry, controllers, enforce, query: { text: query }, goal, constraints }, admission, mesh, discovery, plan, handshakes }),
    [registry, controllers, enforce, query, goal, constraints, admission, mesh, discovery, plan, handshakes],
  )
  const trace = useMemo(() => buildTrace(run, { id: preset.id, title: preset.title }), [run, preset])

  const goals = useMemo(() => [...new Set(mesh.agents.flatMap((a) => a.card?.capabilities.map((c) => c.id) ?? []))].sort(), [mesh])
  const selected = admission.records.find((r) => r.entryId === selectedId) ?? null

  const select = (id: string | null) => {
    setSelectedId(id)
    if (id) setTab((t) => (t === 'handshake' ? t : 'inspector'))
  }

  const openValidator = (id: string) => {
    const e = registry.entries.find((x) => x.entryId === id)
    if (e) setValidatorText(JSON.stringify(e.card, null, 2))
    setTab('validator')
  }

  const submit = (card: unknown): string => {
    const entryId = `custom-${custom.entries.length + 1}`
    const did = typeof card === 'object' && card !== null && typeof (card as { id?: unknown }).id === 'string' ? (card as { id: string }).id : null
    const newDoc = did && parseDidWeb(did) && !registry.didDocuments[did] ? { [did]: createDidDocument(did, seedFor(did)) } : {}
    setCustom((c) => ({
      entries: [...c.entries, { entryId, card }],
      didDocuments: { ...c.didDocuments, ...newDoc },
      controllers: did && parseDidWeb(did) ? { ...c.controllers, [entryId]: seedFor(did) } : c.controllers,
    }))
    setSelectedId(entryId)
    setTab('inspector')
    return `Submitted as ${entryId}${Object.keys(newDoc).length ? ' · DID document published' : ''}.`
  }

  const resetControls = () => {
    setEnforce(preset.defaults.enforce)
    setQuery(preset.defaults.query)
    setGoal(preset.defaults.goal)
    setConstraints(preset.defaults.constraints)
  }

  const s = trace.summary
  const kpis: Array<{ k: string; v: string; tone?: string; sub?: string }> = [
    { k: 'Admitted', v: `${s.admitted}/${s.entries}`, tone: 'ok', sub: 'verified did:web agents' },
    { k: 'Quarantined', v: `${s.rejected}`, tone: s.rejected ? 'bad' : 'muted', sub: 'rejected cards' },
    { k: 'Plan cost', v: plan.ok ? usd(plan.totalCostUsd) : '—', sub: `budget ${usd(constraints.maxCostUsd)}` },
    { k: 'Critical path', v: plan.ok ? ms(plan.criticalPathLatencyMs) : '—', sub: `limit ${ms(constraints.maxLatencyMs)}` },
    { k: 'Hops', v: plan.ok ? `${plan.maxDepth}` : '—', sub: `${plan.nodes.length} calls` },
    { k: 'Chain trust', v: plan.ok ? plan.chainTrust.toFixed(2) : '—', sub: 'weakest link' },
    { k: 'Handshakes', v: `${s.handshakesOk}✓ ${s.handshakesFailed}✗`, tone: s.handshakesFailed ? 'bad' : 'ok', sub: 'key-control proofs' },
  ]

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <Logo />
          <div>
            <h1>NandaMesh</h1>
            <p>Open Agentic Web discovery · capability-card registry · A2A trust-handshake studio</p>
          </div>
        </div>
        <nav className="top-links" aria-label="Project links">
          <span className="pill">Deterministic · offline · 0 APIs</span>
          <a href="https://github.com/nitnx/nanda-mesh" target="_blank" rel="noreferrer">
            <Icon name="github" size={15} /> nitnx/nanda-mesh
          </a>
        </nav>
      </header>

      <div className="deck" role="tablist" aria-label="Scenario presets">
        {presets.map((p, i) => (
          <button key={p.id} role="tab" aria-selected={p.id === presetId} className={`deck-card ${p.id === presetId ? 'on' : ''}`} onClick={() => choosePreset(p.id)}>
            <span className="deck-n">0{i + 1}</span>
            <span className="deck-t">
              <small>{p.kicker}</small>
              <strong>{p.title}</strong>
            </span>
          </button>
        ))}
      </div>

      <div className="kpis" aria-label="Run summary">
        {kpis.map((k) => (
          <div key={k.k} className={`kpi ${k.tone ?? ''}`}>
            <span>{k.k}</span>
            <b>{k.v}</b>
            <small>{k.sub}</small>
          </div>
        ))}
      </div>

      <main className="workspace">
        <MissionControl
          preset={preset}
          enforce={enforce}
          onEnforce={setEnforce}
          query={query}
          onQuery={setQuery}
          goal={goal}
          onGoal={setGoal}
          goals={goals}
          constraints={constraints}
          onConstraints={setConstraints}
          showPotential={showPotential}
          onShowPotential={setShowPotential}
          customCount={custom.entries.length}
          onResetCustom={() => setCustom(NO_CUSTOM)}
          onResetAll={resetControls}
        />

        <section className="stage panel" aria-label="Topology">
          <header className="panel-h">
            <div>
              <div className="kicker">Open Agentic Web</div>
              <h2>Discovery topology</h2>
            </div>
            {!enforce ? <span className="chip bad">verification OFF</span> : <span className="chip ok">zero-trust admission</span>}
          </header>
          <Topology
            admission={admission}
            plan={plan}
            handshakes={handshakes}
            potential={potential}
            selectedId={selectedId}
            hoverId={hoverId}
            showPotential={showPotential}
            onSelect={select}
            onHover={setHoverId}
          />
        </section>

        <aside className="side panel" aria-label="Inspector and tools">
          <div className="tabs" role="tablist">
            {TABS.map((t) => (
              <button key={t.id} role="tab" aria-selected={tab === t.id} className={tab === t.id ? 'on' : ''} onClick={() => setTab(t.id)}>
                {t.label}
              </button>
            ))}
          </div>
          <div className="tab-body" style={{ '--tab': tab } as CSSProperties}>
            {tab === 'inspector' ? <Inspector admission={admission} record={selected} onSelect={select} onOpenValidator={openValidator} /> : null}
            {tab === 'validator' ? (
              <Validator
                text={validatorText}
                onText={setValidatorText}
                didDocuments={registry.didDocuments}
                asOf={registry.asOf}
                onLoadSelected={() => selectedId && openValidator(selectedId)}
                canLoadSelected={!!selectedId}
                onSubmit={submit}
              />
            ) : null}
            {tab === 'handshake' ? <HandshakePanel admission={admission} handshakes={handshakes} /> : null}
            {tab === 'trace' ? <TracePanel trace={trace} run={run} slug={preset.id} /> : null}
          </div>
        </aside>
      </main>

      <div className="bottom">
        <DiscoveryPanel discovery={discovery} query={query} selectedId={selectedId} onSelect={select} />
        <PlanPanel plan={plan} handshakes={handshakes} selectedId={selectedId} onSelect={select} unsafe={!enforce} spoofedHops={s.spoofedHops} />
      </div>

      <footer className="foot">
        <span>MIT licensed · built for the Open Agentic Web Challenge · all agents, domains and keys are fictional demo data (<code>.example</code>)</span>
        <span>trace digest <code>{trace.digest.slice(0, 16)}…</code></span>
      </footer>
    </div>
  )
}
