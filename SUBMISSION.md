# Devpost Submission — NandaMesh

## Title

**NandaMesh — Open Agentic Web Discovery, Capability-Card Registry & A2A Trust-Handshake Studio**

## Tagline

Verify, discover & delegate across the open agentic web.

## Built With

`typescript` · `react` · `vite` · `vitest` · `svg` · `ed25519` · `sha-256` · `did:web` · `model-context-protocol` · `a2a` · `github-pages`

## Try it out

* **Live demo:** https://nitnx.github.io/nanda-mesh/
* **Source code (MIT):** https://github.com/nitnx/nanda-mesh

## Story

### Inspiration

The Open Agentic Web Challenge asks a simple, hard question: if every business is going to be reachable by agents, how do agents find each other, know who they are talking to, and decide whom to trust — *without* a closed platform in the middle?

Three failure modes kept coming up when we thought about it:

1. **Discovery without identity is a phishing directory.** The agent that best matches "book a cheap flight" is exactly the one an attacker will keyword-stuff.
2. **A valid signature is not proof of control.** A genuine, correctly signed card can be copied verbatim to an attacker's endpoint.
3. **Delegation is a graph, and graphs have cycles.** When agents subcontract to agents that subcontract back, you get loops, runaway spend and unaccountable chains.

We wanted a small, inspectable reference for the *infrastructure layer* — registry, identity, trust, routing, handshake — that anyone can open in a browser and attack.

### What it does

NandaMesh is a protocol engine and a studio UI.

**The engine** ingests NANDA-style Agent Cards (`did:web` identity, capabilities with delegation requirements, MCP endpoints, rate/cost/latency SLAs, Ed25519 proof) and runs them through a zero-trust admission pipeline: schema validation → DID-document resolution → key binding → real Ed25519 signature verification → MCP origin binding → validity window → anchor-signed attestations → look-alike domain screening → a signed key-control challenge. Admitted agents get an explainable trust score. Semantic, capability-based discovery ranks them, and a planner builds **cycle-free, multi-hop A2A delegation plans** under trust, cost, latency and hop budgets. Every delegation hop gets a signed challenge-response handshake.

**The studio** makes every decision visible:

* an interactive SVG **Open Agentic Web discovery topology** — admitted agents on an inner ring grouped by organisation, quarantined cards on an outer ring beside the identity they impersonate, animated delegation edges and handshake ABORT marks;
* **three presets** — *Cross-Org Travel & Visa Mesh*, *Supply-Chain Customs Delegation* (with a deliberate delegation cycle the planner routes around) and *Spoofed Agent Card Rejection* (seven different attacks, seven different rejection reasons);
* a **live Agent-Card JSON validator** with an attack lab (lower the price, swap the key, redirect the MCP endpoint, expire the card…) and "submit to mesh" to watch the topology change;
* a **handshake sequence view**, and **JSON / Markdown protocol-trace export** with a SHA-256 integrity digest.

A single switch turns signature enforcement off. The same registry then happily routes the booking — and the payment — to the spoofers. The handshake still aborts, which is the point: defense in depth, made visible.

### How we built it

* **TypeScript, React, Vite, Vitest.** No backend, no paid or external API, no LLM calls. The whole thing is static files on GitHub Pages.
* **Real cryptography, written from scratch for determinism.** Synchronous SHA-256, SHA-512 and Ed25519 (RFC 8032) in pure TypeScript with BigInt, so the engine can be a pure function. The SHA round constants are *derived* from prime roots rather than pasted in, and the whole stack is cross-checked byte-for-byte against `node:crypto` and the RFC 8032 vectors in the test suite.
* **Semantic discovery without embeddings.** A concept ontology over stemmed tokens plus TF-IDF cosine similarity and hierarchical capability-id matching. It's explainable ("shared concepts: book, lodging") and perfectly reproducible. In the travel preset the hotel is found by *meaning*: `travel.hotel.book` resolves to `lodging.room.reserve`.
* **A planner that treats delegation as a constrained search.** Capability-id matches are tried first, semantic matches are a fallback behind a relevance bar, candidates already on the current path are excluded (cycle-freedom by construction, plus a post-hoc `detectCycle` assertion), and per-node alternative sets keep the cheapest and fastest options so a tight budget can still find a feasible path.
* **Determinism as a feature.** The engine never reads the clock or random numbers. Presets use a fixed "as of" date and derived demo keys, so a trace is reproducible and carries a digest you can recompute.
* **33 tests** covering crypto, manifest validation, spoof and signature-mismatch rejection, capability routing, cycle-free delegation, trace export and the layout — plus server-rendered smoke tests of every UI panel for every preset.

### Challenges we ran into

* **Planning that rewards the right thing.** Our first quality metric (product of per-node scores) quietly preferred *smaller* plans, so a partially-matching leaf agent beat the real root capability. Moving to "best local fit, globally feasible" and tiering id-matches ahead of semantic fallbacks fixed it — and cleaned up a lot of spurious "cycle avoided" noise.
* **Failing for the right reason.** A budget failure was being reported as an internal cycle dead-end. Top-level verdicts now supersede the dead-ends explored on the way.
* **Making attacks different from each other.** It's easy to build one "bad signature" demo. Building seven attacks that fail on *distinct* checks — and one (verbatim replay) that passes every static check and is only caught by the handshake — forced a cleaner pipeline.
* **Crypto without a library.** Getting Ed25519 and SHA-512 right in BigInt, then proving it against Node, was the part we trusted least until the byte-identical test passed.

### Accomplishments that we're proud of

* A **real** verification path — not a mock `signatureValid: true` — that runs offline in the browser and is tested against independent implementations.
* An attack lab where you can break a card with one click and see *which* layer of the protocol catches it, and why.
* A planner that provably never repeats an agent on a delegation path, with the avoided cycles surfaced to the user rather than silently dropped.
* Exportable, reproducible protocol traces that double as audit evidence.

### What we learned

* Identity, discovery and trust are separable concerns, and the interesting bugs live in the seams: a card can be *authentic* and still *not controlled by the party you are talking to*.
* Explainability is cheap when you design for it: every rejection, skip and avoided cycle in NandaMesh carries a code, a JSON path and a human sentence.
* Deterministic engines are dramatically easier to test, to demo and to trust.

### What's next

* Resolve real `did:web` documents and verify against live well-known endpoints behind the same interface.
* Pluggable semantic scorers (embedding models or an LLM router) behind `SemanticIndex.score()`, keeping the ontology as the explainable baseline.
* Revocation and key rotation, richer verifiable credentials for capabilities, and signed reputation receipts from completed A2A sessions.
* Federated registries: merge several indexes and surface disagreements between them.
* Execute the plans against real MCP servers and feed outcomes back into the reputation model.

### Notes on scope and honesty

All agents, organisations, domains and attestation anchors in the demo are fictional (`.example`). Demo keys are derived from public strings so scenarios are reproducible; the Ed25519 implementation is correct but not constant-time and not intended for protecting real secrets. NandaMesh is an independent open-source project inspired by public NANDA research (index and verifiable AgentFacts), `did:web`, MCP and A2A delegation; it is not affiliated with or endorsed by the challenge organisers or any named organisation.
