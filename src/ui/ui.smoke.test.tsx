import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { App } from '../App'
import { getPresets } from '../data/presets'
import { buildTrace, potentialEdges, runMesh } from '../engine/agentWeb'
import { DiscoveryPanel } from './DiscoveryPanel'
import { HandshakePanel } from './HandshakePanel'
import { Inspector } from './Inspector'
import { PlanPanel } from './PlanPanel'
import { Topology } from './Topology'
import { TracePanel } from './TracePanel'
import { Validator } from './Validator'

describe('UI smoke (server-rendered, every preset)', () => {
  it('renders the full app shell', () => {
    const html = renderToStaticMarkup(<App />)
    expect(html).toContain('NandaMesh')
    for (const p of getPresets()) expect(html).toContain(p.title.replace(/&/g, '&amp;'))
    expect(html).toContain('Discovery topology')
  })

  it.each([true, false])('renders every panel for every preset (enforcement=%s)', (enforce) => {
    for (const p of getPresets()) {
      const run = runMesh({ registry: p.registry, controllers: p.controllers, enforce, query: { text: p.defaults.query }, goal: p.defaults.goal, constraints: p.defaults.constraints })
      const noop = () => {}
      const topo = renderToStaticMarkup(
        <Topology admission={run.admission} plan={run.plan} handshakes={run.handshakes} potential={potentialEdges(run.mesh)} selectedId={run.admission.records[0]?.entryId ?? null} hoverId={null} showPotential onSelect={noop} onHover={noop} />,
      )
      expect(topo).toContain('<svg')
      expect(topo.match(/class="node /g)?.length).toBe(run.admission.records.length)
      for (const rec of run.admission.records) expect(renderToStaticMarkup(<Inspector admission={run.admission} record={rec} onSelect={noop} onOpenValidator={noop} />)).toContain(rec.name)
      expect(renderToStaticMarkup(<Inspector admission={run.admission} record={null} onSelect={noop} onOpenValidator={noop} />)).toContain('quarantined')
      expect(renderToStaticMarkup(<DiscoveryPanel discovery={run.discovery} query={p.defaults.query} selectedId={null} onSelect={noop} />)).toContain('Semantic capability discovery')
      expect(renderToStaticMarkup(<PlanPanel plan={run.plan} handshakes={run.handshakes} selectedId={null} onSelect={noop} unsafe={!enforce} spoofedHops={0} />)).toContain('delegation plan')
      expect(renderToStaticMarkup(<HandshakePanel admission={run.admission} handshakes={run.handshakes} />)).toContain('handshake')
      const trace = buildTrace(run, { id: p.id, title: p.title })
      expect(renderToStaticMarkup(<TracePanel trace={trace} run={run} slug={p.id} />)).toContain('sha256:')
      const text = JSON.stringify(p.registry.entries[0]?.card, null, 2)
      expect(renderToStaticMarkup(<Validator text={text} onText={noop} didDocuments={p.registry.didDocuments} asOf={p.registry.asOf} onLoadSelected={noop} canLoadSelected onSubmit={() => ''} />)).toContain('VERIFIED')
      expect(renderToStaticMarkup(<Validator text="{ nope" onText={noop} didDocuments={p.registry.didDocuments} asOf={p.registry.asOf} onLoadSelected={noop} canLoadSelected={false} onSubmit={() => ''} />)).toContain('JSON SYNTAX ERROR')
    }
  })
})
