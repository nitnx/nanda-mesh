import { describe, expect, it } from 'vitest'
import { RegistryBuilder, seedFor, type AgentSpec } from '../data/builders'
import { getPresets, type Preset } from '../data/presets'
import {
  buildMesh,
  buildTrace,
  canonicalize,
  computeTrust,
  detectCycle,
  discoverAgents,
  errorCodes,
  parseDidWeb,
  performHandshake,
  runMesh,
  sha256Hex,
  traceToJson,
  traceToMarkdown,
  validateAgentCard,
  verifyAgentCard,
  DEFAULT_CONSTRAINTS,
  type AgentRecord,
  type DelegationPlan,
  type MeshRun,
  type PlanConstraints,
} from './agentWeb'
import { layoutTopology } from './layout'

const presets = getPresets()
const preset = (id: string): Preset => presets.find((p) => p.id === id) as Preset

function run(p: Preset, overrides: { enforce?: boolean; constraints?: Partial<PlanConstraints>; goal?: string; query?: string } = {}): MeshRun {
  return runMesh({
    registry: p.registry,
    controllers: p.controllers,
    enforce: overrides.enforce ?? p.defaults.enforce,
    query: { text: overrides.query ?? p.defaults.query },
    goal: overrides.goal ?? p.defaults.goal,
    constraints: { ...p.defaults.constraints, ...overrides.constraints },
  })
}

const record = (r: MeshRun, entryId: string): AgentRecord => r.admission.records.find((x) => x.entryId === entryId) as AgentRecord
const names = (plan: DelegationPlan) => plan.nodes.map((n) => n.entryId)

/** No agent may appear twice on any root → leaf path. */
function pathsAreCycleFree(plan: DelegationPlan): boolean {
  const byId = new Map(plan.nodes.map((n) => [n.id, n]))
  return plan.nodes.every((n) => {
    const seen = new Set<string>()
    for (let cur: typeof n | undefined = n; cur; cur = cur.parentId ? byId.get(cur.parentId) : undefined) {
      if (seen.has(cur.entryId)) return false
      seen.add(cur.entryId)
    }
    return true
  })
}

describe('manifest schema validation', () => {
  it('accepts every legitimate signed card in the presets', () => {
    for (const p of presets) {
      const r = run(p)
      for (const rec of r.admission.admitted.filter((a) => !a.wouldReject)) {
        expect(validateAgentCard(rec.card).valid, `${p.id}/${rec.entryId}`).toBe(true)
      }
    }
  })

  it('reports every schema violation of a malformed manifest with a JSON path', () => {
    const bad = preset('spoofed-cards').registry.entries.find((e) => e.entryId === 'malformed-protravel')!.card
    const report = validateAgentCard(bad)
    expect(report.valid).toBe(false)
    expect(report.card).toBeNull()
    const codes = new Map(report.findings.map((f) => [`${f.code}@${f.path}`, f]))
    expect(codes.has('invalid-did@$.id')).toBe(true)
    expect(codes.has('invalid-version@$.version')).toBe(true)
    expect(codes.has('empty-capabilities@$.capabilities')).toBe(true)
    expect(codes.has('missing-field@$.mcp')).toBe(true)
    expect(codes.has('out-of-range@$.sla.rateLimitPerMin')).toBe(true)
    expect(codes.has('wrong-type@$.sla.costPerCallUsd')).toBe(true)
    expect(codes.has('missing-field@$.proof')).toBe(true)
  })

  it('parses did:web identifiers into DID-document URLs and rejects malformed DIDs', () => {
    expect(parseDidWeb('did:web:agents.skyroute-air.example')?.documentUrl).toBe('https://agents.skyroute-air.example/.well-known/did.json')
    expect(parseDidWeb('did:web:example.com:agents:flights')?.documentUrl).toBe('https://example.com/agents/flights/did.json')
    expect(parseDidWeb('did:example:123')).toBeNull()
    expect(parseDidWeb('did:web:localhost')).toBeNull()
    expect(parseDidWeb('did:web:Bad_Domain.example')).toBeNull()
    expect(parseDidWeb(42)).toBeNull()
  })

  it('rejects insecure endpoints, duplicate capabilities and self-delegation; warns on unknown fields', () => {
    const base = JSON.parse(JSON.stringify(preset('travel-visa').registry.entries.find((e) => e.entryId === 'skyroute')!.card))
    base.mcp[0].url = 'http://agents.skyroute-air.example/mcp'
    base.capabilities.push({ ...base.capabilities[0] })
    base.capabilities[1].requires = ['travel.flight.book']
    base.extra = true
    const report = validateAgentCard(base)
    const codes = report.findings.map((f) => f.code)
    expect(codes).toContain('insecure-endpoint')
    expect(codes).toContain('duplicate-capability')
    expect(codes).toContain('self-requirement')
    expect(report.findings.find((f) => f.code === 'unknown-field')?.severity).toBe('warning')
    expect(report.valid).toBe(false)
  })
})

describe('identity verification & spoof rejection', () => {
  const ctxOf = (p: Preset) => ({ didDocuments: p.registry.didDocuments, asOf: p.registry.asOf })
  const card = (p: Preset, id: string) => p.registry.entries.find((e) => e.entryId === id)!.card

  it('verifies a genuine card: DID resolved, key bound, Ed25519 proof valid, origin and validity pass', () => {
    const p = preset('spoofed-cards')
    const v = verifyAgentCard(card(p, 'skyroute'), ctxOf(p))
    expect(v.status).toBe('verified')
    expect(v.signatureValid && v.keyBound).toBe(true)
    expect(v.checks.every((c) => c.status === 'pass')).toBe(true)
    expect(v.cardDigest).toMatch(/^[0-9a-f]{64}$/)
  })

  it('rejects a card edited after signing (signature mismatch)', () => {
    const p = preset('spoofed-cards')
    const v = verifyAgentCard(card(p, 'ledgerpay-mirror'), ctxOf(p))
    expect(v.status).toBe('rejected')
    expect(v.keyBound).toBe(true)
    expect(v.signatureValid).toBe(false)
    expect(v.findings.map((f) => f.code)).toEqual(['signature-invalid'])
    expect(v.checks.find((c) => c.id === 'signature')?.detail).toMatch(/modified after signing/)
  })

  it('rejects impersonation: attacker key + signature under a victim DID', () => {
    const p = preset('spoofed-cards')
    const v = verifyAgentCard(card(p, 'impostor-skyroute'), ctxOf(p))
    expect(v.status).toBe('rejected')
    const codes = v.findings.map((f) => f.code)
    expect(codes).toContain('key-mismatch')
    expect(codes).toContain('signature-invalid')
    expect(v.checks.find((c) => c.id === 'signature')?.detail).toMatch(/impersonation/)
  })

  it('every hostile card in the Spoofed preset is rejected for its own distinct reason', () => {
    const r = run(preset('spoofed-cards'))
    const expected: Record<string, string> = {
      'impostor-skyroute': 'signature-invalid',
      'ledgerpay-mirror': 'signature-invalid',
      fastsettle: 'endpoint-origin-mismatch',
      'typosquat-skyroute': 'lookalike-domain',
      'replay-skyroute': 'handshake-failed',
      'expired-legacy': 'card-expired',
      'malformed-protravel': 'invalid-did',
    }
    for (const [id, code] of Object.entries(expected)) {
      const rec = record(r, id)
      expect(rec.status, id).toBe('rejected')
      expect(errorCodes(rec), id).toContain(code)
      expect(rec.trust.tier).toBe('rejected')
    }
    expect(r.admission.admitted.map((a) => a.entryId)).toEqual(['desk', 'skyroute', 'ledgerpay'])
    // the replay passed every static check and was only caught by the key-control challenge
    const replay = record(r, 'replay-skyroute')
    expect(replay.verification.status).toBe('verified')
    expect(replay.probe?.ok).toBe(false)
    expect(replay.probe?.failure).toBe('proof-invalid')
  })

  it('ignores forged attestations and scores them lower than genuine ones', () => {
    const p = preset('spoofed-cards')
    const r = run(p)
    const forged = record(r, 'typosquat-skyroute').attestations
    expect(forged).toHaveLength(1)
    expect(forged[0]?.valid).toBe(false)
    expect(forged[0]?.reason).toBe('bad-signature')
    const real = record(r, 'skyroute').attestations
    expect(real.every((a) => a.valid)).toBe(true)
    const withForged = computeTrust({ verified: true, enforce: true, attestations: forged })
    const withReal = computeTrust({ verified: true, enforce: true, attestations: real })
    expect(withReal.score).toBeGreaterThan(withForged.score)
  })

  it('trust model produces ordered tiers and punishes disputes', () => {
    const clean = computeTrust({ verified: true, enforce: true, attestations: [], record: { successes: 1000, failures: 5, disputes: 0 } })
    const disputed = computeTrust({ verified: true, enforce: true, attestations: [], record: { successes: 1000, failures: 5, disputes: 3 } })
    const unverified = computeTrust({ verified: false, enforce: true, attestations: [] })
    expect(clean.score).toBeGreaterThan(disputed.score)
    expect(unverified).toMatchObject({ score: 0, tier: 'rejected' })
    expect(computeTrust({ verified: true, enforce: true, attestations: [] }).tier).toBe('untrusted')
  })

  it('with enforcement OFF the spoofs are admitted, flagged, and win the route — but their handshakes abort', () => {
    const p = preset('spoofed-cards')
    const safe = run(p)
    const unsafe = run(p, { enforce: false })
    expect(unsafe.admission.rejected.map((r) => r.entryId)).toEqual(['malformed-protravel'])
    expect(unsafe.admission.admitted.filter((r) => r.wouldReject).length).toBeGreaterThanOrEqual(5)
    expect(safe.plan.nodes.every((n) => !record(safe, n.entryId).wouldReject)).toBe(true)
    const spoofed = unsafe.plan.nodes.filter((n) => record(unsafe, n.entryId).wouldReject)
    expect(spoofed.length).toBeGreaterThan(0)
    expect(unsafe.handshakes.some((h) => !h.ok)).toBe(true)
    expect(buildTrace(unsafe, { id: p.id, title: p.title }).summary.spoofedHops).toBe(spoofed.length)
  })
})

describe('semantic capability routing', () => {
  it('ranks the flight-booking agent first and filters the low-trust bargain airline by constraint', () => {
    const r = run(preset('travel-visa'))
    expect(r.discovery.matches[0]?.entryId).toBe('skyroute')
    expect(r.discovery.matches[0]?.capabilityId).toBe('travel.flight.book')
    expect(r.discovery.matches.map((m) => m.entryId)).not.toContain('weatherwise')
    expect(r.discovery.filtered.map((f) => f.entryId)).toContain('budgetwings')
    // relaxing the trust floor lets the cheaper airline back into the ranking
    const relaxed = run(preset('travel-visa'), { constraints: { minTrust: 0.3 } })
    expect(relaxed.discovery.matches.map((m) => m.entryId)).toContain('budgetwings')
  })

  it('routes by meaning when capability ids differ: travel.hotel.book → lodging.room.reserve', () => {
    const r = run(preset('travel-visa'))
    const hotel = r.plan.nodes.find((n) => n.requirement === 'travel.hotel.book')
    expect(hotel?.entryId).toBe('stayhub')
    expect(hotel?.capabilityId).toBe('lodging.room.reserve')
    expect(hotel?.relevance).toBeGreaterThan(0.7)
  })

  it('shows quarantined look-alikes that matched the query but never routes to them', () => {
    const r = run(preset('spoofed-cards'))
    expect(r.discovery.matches.map((m) => m.entryId)).not.toContain('impostor-skyroute')
    const q = r.discovery.quarantined.find((x) => x.entryId === 'impostor-skyroute')
    expect(q).toBeDefined()
    expect(q?.codes).toContain('signature-invalid')
    expect(q!.relevance).toBeGreaterThan(r.discovery.matches[0]!.relevance)
  })

  it('discovery honours SLA filters (cost cap, rate limit)', () => {
    const mesh = buildMesh(run(preset('travel-visa')).admission)
    const cheap = discoverAgents(mesh, { text: 'pay by card', maxCostUsd: 0.016 })
    expect(cheap.matches.every((m) => m.costUsd <= 0.016)).toBe(true)
    const fast = discoverAgents(mesh, { text: 'pay by card', minRatePerMin: 500 })
    expect(fast.matches.map((m) => m.entryId)).toEqual(['ledgerpay'])
  })
})

describe('cycle-free multi-hop delegation', () => {
  it('plans a three-agent-deep fan-out where shared specialists are reused, never nested', () => {
    const r = run(preset('travel-visa'))
    const plan = r.plan
    expect(plan.ok).toBe(true)
    expect(plan.maxDepth).toBe(2)
    expect(plan.nodes[0]?.entryId).toBe('concierge')
    expect(names(plan).filter((n) => n === 'ledgerpay')).toHaveLength(2)
    expect(plan.totalCostUsd).toBeCloseTo(0.38, 6)
    expect(plan.criticalPathLatencyMs).toBe(5800)
    expect(pathsAreCycleFree(plan)).toBe(true)
    expect(detectCycle(plan.agentEdges)).toBeNull()
  })

  it('routes around the EntityLens → CustomsBridge loop and reports the cycle it avoided', () => {
    const r = run(preset('customs-delegation'))
    const plan = r.plan
    expect(plan.ok).toBe(true)
    expect(plan.maxDepth).toBe(3)
    expect(names(plan)).toContain('leilookup')
    expect(names(plan)).not.toContain('entitylens')
    expect(plan.cyclesAvoided.some((c) => c.candidate === 'CustomsBridge Broker' && c.path.includes('EntityLens Graph'))).toBe(true)
    expect(pathsAreCycleFree(plan)).toBe(true)
    expect(detectCycle(plan.agentEdges)).toBeNull()
  })

  it('never loops on mutually-delegating agents: fails cleanly, or finds a non-cyclic alternative', () => {
    const caps = (id: string, requires: string[]) => [{ id, name: id, description: `Capability ${id} for tests`, tags: [], requires }]
    const mk = (entryId: string, domain: string, cap: string, requires: string[]): AgentSpec => ({
      entryId,
      did: `did:web:${domain}`,
      name: entryId,
      organization: entryId,
      description: 'Synthetic agent used to exercise cycle detection.',
      capabilities: caps(cap, requires),
      sla: { costPerCallUsd: 0.01, p95LatencyMs: 500 },
    })
    const trusted = { attest: ['kyb-verified' as const, 'security-audit' as const], reputation: { successes: 500, failures: 1, disputes: 0 } }
    const build = (withEscape: boolean) => {
      const b = new RegistryBuilder()
      b.addAgent(mk('alpha', 'alpha.cycle.example', 'loop.alpha.run', ['loop.beta.run']), trusted)
      b.addAgent(mk('beta', 'beta.cycle.example', 'loop.beta.run', ['loop.alpha.run']), trusted)
      if (withEscape) b.addAgent(mk('alpha2', 'alpha2.cycle.example', 'loop.alpha.run', []), trusted)
      const { registry, controllers } = b.build()
      return runMesh({ registry, controllers, enforce: true, query: { text: 'loop' }, goal: 'loop.alpha.run', constraints: DEFAULT_CONSTRAINTS })
    }

    const trapped = build(false).plan
    expect(trapped.ok).toBe(false)
    expect(trapped.cyclesAvoided.length).toBeGreaterThan(0)
    expect(trapped.failures.length).toBeGreaterThan(0)
    expect(trapped.nodes).toHaveLength(0)

    const escaped = build(true).plan
    expect(escaped.ok).toBe(true)
    expect(pathsAreCycleFree(escaped)).toBe(true)
    expect(detectCycle(escaped.agentEdges)).toBeNull()
  })

  it('detectCycle finds cycles in arbitrary graphs and accepts DAGs', () => {
    expect(detectCycle([{ from: 'a', to: 'b' }, { from: 'b', to: 'c' }, { from: 'c', to: 'a' }])).toEqual(['a', 'b', 'c', 'a'])
    expect(detectCycle([{ from: 'a', to: 'b' }, { from: 'a', to: 'c' }, { from: 'b', to: 'd' }, { from: 'c', to: 'd' }])).toBeNull()
    expect(detectCycle([{ from: 'x', to: 'x' }])).toEqual(['x', 'x'])
  })

  it('respects budget, trust and hop constraints (and flips to the cheap screener when allowed)', () => {
    const p = preset('customs-delegation')
    const broke = run(p, { constraints: { maxCostUsd: 0.5 } }).plan
    expect(broke.ok).toBe(false)
    expect(broke.failures[0]?.code).toBe('budget-exceeded')

    const flipped = run(p, { constraints: { maxCostUsd: 0.8, minTrust: 0.3 } }).plan
    expect(flipped.ok).toBe(true)
    expect(names(flipped)).toContain('quickscreen')
    expect(names(flipped)).not.toContain('sanctionsshield')
    expect(flipped.totalCostUsd).toBeLessThanOrEqual(0.8)

    const shallow = run(p, { constraints: { maxHops: 1 } }).plan
    expect(shallow.ok).toBe(false)
    expect(shallow.failures.some((f) => f.code === 'max-hops')).toBe(true)
  })

  it('is fully deterministic: identical inputs give identical plans and trace digests', () => {
    const a = run(preset('customs-delegation'))
    const b = run(preset('customs-delegation'))
    expect(a.plan).toEqual(b.plan)
    expect(buildTrace(a, { id: 'x', title: 'x' }).digest).toBe(buildTrace(b, { id: 'x', title: 'x' }).digest)
  })
})

describe('A2A trust handshake', () => {
  it('accepts a controller holding the DID key and aborts a wrong or absent one', () => {
    const p = preset('travel-visa')
    const r = run(p)
    const responder = record(r, 'ledgerpay')
    const base = { initiator: 'did:web:caller.example', responder, capability: 'payments.charge', nonce: 'ab'.repeat(16), didDocuments: p.registry.didDocuments }
    const ok = performHandshake({ ...base, controllerSeed: p.controllers.ledgerpay })
    expect(ok.ok).toBe(true)
    expect(ok.messages.map((m) => m.type)).toEqual(['HELLO', 'PROOF', 'ACCEPT'])
    expect(ok.sessionId).toMatch(/^[0-9a-f]{16}$/)
    const wrong = performHandshake({ ...base, controllerSeed: seedFor('someone-else') })
    expect(wrong.ok).toBe(false)
    expect(wrong.failure).toBe('proof-invalid')
    const silent = performHandshake(base)
    expect(silent.failure).toBe('no-proof')
    expect(r.handshakes.every((h) => h.ok)).toBe(true)
  })
})

describe('protocol trace export', () => {
  const r = run(preset('spoofed-cards'))
  const trace = buildTrace(r, { id: 'spoofed-cards', title: 'Spoofed Agent Card Rejection' })

  it('JSON export round-trips and carries a verifiable integrity digest', () => {
    const parsed = JSON.parse(traceToJson(trace))
    expect(parsed).toEqual(JSON.parse(JSON.stringify(trace)))
    expect(parsed.format).toBe('nandamesh.trace/v1')
    const { digest, ...body } = parsed
    expect(sha256Hex(canonicalize(body))).toBe(digest)
    expect(parsed.summary.admitted).toBe(3)
    expect(parsed.summary.rejected).toBe(7)
    expect(parsed.events.map((e: { seq: number }) => e.seq)).toEqual(parsed.events.map((_: unknown, i: number) => i + 1))
    const types = new Set(parsed.events.map((e: { type: string }) => e.type))
    for (const t of ['registry.ingest', 'check.signature', 'admission.decision', 'trust.score', 'discovery.match', 'discovery.quarantined', 'plan.node', 'a2a.handshake']) expect(types.has(t)).toBe(true)
  })

  it('Markdown export documents decisions, rejection codes, plan and handshakes', () => {
    const md = traceToMarkdown(trace, r)
    expect(md).toContain('# NandaMesh Protocol Trace — Spoofed Agent Card Rejection')
    expect(md).toContain(trace.digest)
    for (const section of ['## Summary', '## Admission decisions', '## Delegation plan', '## A2A trust handshakes', '## Event log']) expect(md).toContain(section)
    for (const code of ['signature-invalid', 'key-mismatch', 'lookalike-domain', 'handshake-failed', 'endpoint-origin-mismatch', 'card-expired']) expect(md).toContain(code)
    expect(md).toBe(traceToMarkdown(trace, r))
  })

  it('canonicalisation is key-order independent', () => {
    expect(canonicalize({ b: 1, a: [2, { d: 1, c: 2 }] })).toBe(canonicalize({ a: [2, { c: 2, d: 1 }], b: 1 }))
  })
})

describe('topology layout', () => {
  it('is deterministic, keeps admitted agents on the inner ring and quarantined cards on the outer ring', () => {
    const r = run(preset('spoofed-cards'))
    const input = r.admission.records.map((x) => ({ entryId: x.entryId, organization: x.organization, status: x.status, did: x.did }))
    const a = layoutTopology(input)
    expect(layoutTopology(input)).toEqual(a)
    for (const rec of r.admission.records) {
      expect(a.nodes[rec.entryId]?.ring).toBe(rec.status === 'admitted' ? 'inner' : 'outer')
    }
    const pts = Object.values(a.nodes)
    for (let i = 0; i < pts.length; i++) {
      for (let j = i + 1; j < pts.length; j++) {
        expect(Math.hypot(pts[i]!.x - pts[j]!.x, pts[i]!.y - pts[j]!.y)).toBeGreaterThan(60)
      }
    }
  })
})
