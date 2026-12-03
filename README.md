# NandaMesh

**Open Agentic Web Discovery, Capability-Card Registry & A2A Trust-Handshake Studio**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Live demo](https://img.shields.io/badge/demo-live-22d3ee)](https://nitnx.github.io/nanda-mesh/)

Built for the [Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/) (Cognizant AI Lab · MIT Media Lab NANDA · Mozilla · AWS) — *infrastructure and first pages of the open agentic web*.

**Live demo:** https://nitnx.github.io/nanda-mesh/ · **Repo:** https://github.com/nitnx/nanda-mesh

> Agents that have never met need to answer three questions before they trust each other with money or data:
> **Who are you? What can you do? Can I safely hand you part of this job?**
> NandaMesh is a complete, runnable answer — a protocol engine plus a studio UI to see, attack and export every decision it makes.

Everything runs **in the browser, deterministically, with zero external APIs, no LLM calls and no network access.** Same inputs always produce byte-identical outputs (including the exported trace digest).

---

## What it does

| Layer | What happens | Where |
| --- | --- | --- |
| **Agent-Card manifests** | NANDA-style `nanda.agent-card/v1` JSON is validated: `did:web` identity, capabilities (with delegation `requires`), MCP endpoints, rate / cost / latency SLAs, validity window, Ed25519 proof. Every problem is reported with a JSON path. | `validateAgentCard` |
| **Identity & spoof rejection** | The card's DID document (simulated `did:web` resolution) is the root of trust. Checks: key binding, **real Ed25519 signature verification**, MCP-endpoint origin binding, validity window, look-alike (typosquat) domains, duplicate DIDs, forged attestations. | `verifyAgentCard`, `admitRegistry` |
| **A2A trust handshake** | Static signatures prove who *issued* a card; a signed challenge-response proves the endpoint currently *controls* the key. A verbatim replayed card passes every static check and is still caught here. | `performHandshake` |
| **Trust & reputation** | Explainable 0–1 score: verified identity + anchor-signed attestations + Bayesian track record − disputes → `trusted / provisional / untrusted / rejected`. | `computeTrust` |
| **Semantic discovery** | Capability matching with no embeddings API: a built-in concept ontology + TF-IDF cosine + hierarchical capability-id match. Admitted agents only; quarantined look-alikes are shown separately. | `discoverAgents` |
| **Multi-hop delegation planning** | Expands each capability's `requires` into a delegation tree under trust, SLA, cost, latency and hop budgets. Agents never repeat on a root→leaf path; avoided cycles are reported. | `planDelegation` |
| **Protocol trace** | Every ingest, check, decision, match, plan node and handshake becomes an ordered event with a SHA-256 integrity digest. Export as **JSON** or **Markdown**. | `buildTrace`, `traceToJson`, `traceToMarkdown` |

### The studio

* **Discovery topology** — interactive SVG: NANDA-index hub, admitted agents on an inner ring clustered by organisation, quarantined cards on an outer ring pinned beside the identity they claim. Animated delegation edges, hop badges, handshake ABORT marks, optional potential-delegation links, keyboard-operable nodes.
* **Three presets**
  1. **Cross-Org Travel & Visa Mesh** — concierge → airline / hotel / consulate → payments / KYC. Hotel is found *semantically* (`travel.hotel.book` → `lodging.room.reserve`); a cheap low-trust airline is filtered by the trust floor.
  2. **Supply-Chain Customs Delegation** — importer → broker → classifier / duty / sanctions → entity resolver. A deliberate **delegation cycle** (`EntityLens → CustomsBridge`) is routed around; budget + trust sliders flip the plan to a cheaper screener.
  3. **Spoofed Agent Card Rejection** — seven hostile cards: impersonation, price-tampered mirror, endpoint hijack, typosquat, verbatim replay, expired card, malformed manifest. Each is rejected for a *different, explainable* reason. Flip **Signature enforcement OFF** to watch a naive registry route the booking to the attacker.
* **Live Agent-Card validator** — edit JSON and watch schema findings and the full identity pipeline update on every keystroke. An *Attack lab* (lower price, swap key, redirect MCP, expire, break DID, drop SLA) mutates the card; *Sign with demo key* re-signs it; *Submit to mesh* registers it (publishing a DID document if the DID is new) and re-runs the whole mesh.
* **Handshake studio** — sequence view (HELLO → PROOF → ACCEPT/ABORT) for every delegation hop and every admission probe.
* **Trace export** — events view, raw JSON, Markdown; download or copy.

---

## Architecture

```
src/
├─ engine/
│  ├─ crypto.ts      SHA-256 / SHA-512 / Ed25519 (RFC 8032) — pure TS, sync, cross-checked vs node:crypto
│  ├─ semantic.ts    concept ontology + TF-IDF cosine index
│  ├─ agentWeb.ts    the protocol engine (schema → identity → admission → discovery → planning → handshake → trace)
│  └─ layout.ts      deterministic orbital topology layout
├─ data/
│  ├─ builders.ts    RegistryBuilder: signs cards, publishes DID docs, issues attestations
│  └─ presets.ts     the three scenarios
└─ ui/               React studio (Topology, MissionControl, Inspector, Validator, HandshakePanel, TracePanel, …)
```

Pipeline:

```
raw card JSON ─▶ validateAgentCard ─▶ verifyAgentCard ─▶ admitRegistry ─▶ buildMesh ─▶ discoverAgents
                                      (DID doc, key,     (attestations,    (semantic     │
                                       Ed25519, origin,   look-alike,       index)        ▼
                                       validity)          key-control                planDelegation ─▶ runHandshakes ─▶ buildTrace
                                                          challenge, trust)
```

### Agent-Card format (`nanda.agent-card/v1`)

```jsonc
{
  "schema": "nanda.agent-card/v1",
  "id": "did:web:agents.skyroute-air.example",
  "name": "SkyRoute Flight Desk",
  "description": "Airline fare search and ticketing …",
  "version": "2.3.0",
  "organization": "SkyRoute Airlines",
  "capabilities": [{
    "id": "travel.flight.book", "name": "Book and ticket flights",
    "description": "Reserve airline seats and issue an e-ticket …",
    "tags": ["flight", "booking"], "inputs": ["flight.offer"], "outputs": ["flight.ticket"],
    "requires": ["payments.charge", "identity.verify"]          // A2A sub-tasks this agent delegates
  }],
  "mcp": [{ "url": "https://agents.skyroute-air.example/mcp", "transport": "streamable-http", "tools": ["flight_book"] }],
  "sla": { "rateLimitPerMin": 240, "costPerCallUsd": 0.04, "p95LatencyMs": 900, "availability": 0.999 },
  "issuedAt": "2026-10-01T00:00:00Z", "validUntil": "2027-04-01T00:00:00Z",
  "publicKey": "<32-byte Ed25519 key, hex>",
  "proof": { "type": "Ed25519Signature2020", "created": "…", "verificationMethod": "did:web:…#key-1", "signature": "<64-byte hex>" }
}
```

The signature covers the **canonical JSON** (sorted keys) of the whole card, including `proof` options. The verification key comes from the DID document — never from the card.

### Trust model

```
score = 0.30  verified did:web identity
      + ≤0.35 anchor-signed attestations   (kyb-verified 0.15 · security-audit 0.12 · sla-conformance 0.08)
      + ≤0.30 track record                 0.30 · (c·posteriorMean + (1−c)·0.4),  c = n/(n+20)
      − ≤0.20 disputes                     0.04 each
tier  = trusted ≥ 0.75 · provisional ≥ 0.50 · untrusted < 0.50 · rejected (failed admission)
```

### Planner

Each candidate gets `fit = 0.55·relevance + 0.35·trust + 0.10·efficiency`. Capability-id matches are tried first; pure semantic matches are a fallback that must clear a 0.70 relevance bar. The planner enumerates feasible sub-trees (top-5 by fit plus the cheapest and fastest per node, so a tight budget can still find a path), excludes any candidate already on the root→leaf path, and returns the best-fit combination within the total cost budget, critical-path latency budget and hop limit. Ties break deterministically on entry id.

---

## Run it

```bash
npm install
npm run dev        # http://localhost:5173/nanda-mesh/
npm test           # Vitest — 33 tests
npm run build      # tsc --noEmit && vite build  → dist/
npm run preview
```

Deploy (GitHub Pages, `base: '/nanda-mesh/'`):

```bash
npm run build && npx --yes gh-pages -d dist
```

### Tests

33 Vitest tests, all passing:

* **crypto** — SHA-256/512 vs `node:crypto`, RFC 8032 Ed25519 vector, byte-identical signatures vs Node, tamper/wrong-key/malformed-input rejection.
* **manifest schema** — valid cards, JSON-path error reporting, `did:web` parsing, insecure endpoint / duplicate capability / self-delegation / unknown-field handling.
* **spoof & signature mismatch** — tampered-after-signing, impersonation, origin hijack, typosquat, replay (caught only by the handshake), expiry, forged attestations, enforcement-OFF behaviour.
* **capability routing** — semantic ranking, SLA/trust filters, id-vs-meaning matching, quarantined look-alikes.
* **cycle-free delegation** — shared specialists, the EntityLens→CustomsBridge loop, mutually-delegating agents, `detectCycle`, budget/trust/hop constraints, determinism.
* **export** — JSON round-trip with verifiable digest, Markdown sections, canonicalisation.
* **layout & UI smoke** — deterministic topology; every panel server-rendered for every preset with enforcement on and off.

---

## Honest limits

* **Simulated resolution.** DID documents come from an in-memory map standing in for `https://<domain>/.well-known/did.json`. The engine never touches the network.
* **Demo keys.** Keys are derived from public strings so scenarios are reproducible. The Ed25519 implementation is correct (verified against RFC 8032 and Node) but not constant-time — it is not for protecting real secrets.
* **Fictional world.** All agents, organisations and attestation anchors use reserved `.example` domains. Nothing here is affiliated with, or endorsed by, any real organisation.
* **Semantic matching is an ontology, not an LLM.** It is explainable and reproducible, and covers the demo domains; a production deployment would plug a real embedding model or router in behind the same `score()` interface.
* **Presentation note.** The UI was verified through type-checking, the production build and server-rendered smoke tests of every panel; it was not visually inspected in a real browser in the authoring environment.

## Related work

NandaMesh is inspired by the MIT NANDA index / verifiable *AgentFacts* line of research, `did:web`, the Model Context Protocol and agent-to-agent (A2A) delegation. It is an independent open-source project.

## License

[MIT](LICENSE) © 2026 nitnx
