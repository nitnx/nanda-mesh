import {
  INDEX_DID,
  createDidDocument,
  parseDidWeb,
  deriveDemoSeed,
  signAgentCard,
  signAttestation,
  type AgentCard,
  type Attestation,
  type AttestationClaim,
  type Capability,
  type DidDocument,
  type MeshRegistry,
  type ReputationRecord,
  type ServiceLevel,
} from '../engine/agentWeb'

/** Deterministic "now" for every scenario — the engine never reads the wall clock. */
export const AS_OF = '2026-12-02T00:00:00Z'
export const AUDIT_DID = 'did:web:audit.openweb.example'

export const seedFor = (label: string): string => deriveDemoSeed(label)

export interface CapSpec {
  id: string
  name: string
  description: string
  tags?: string[]
  inputs?: string[]
  outputs?: string[]
  requires?: string[]
}

export interface AgentSpec {
  entryId: string
  did: string
  name: string
  organization: string
  description: string
  version?: string
  capabilities: CapSpec[]
  sla: Partial<ServiceLevel> & Pick<ServiceLevel, 'costPerCallUsd' | 'p95LatencyMs'>
  /** Host that serves the MCP endpoint (defaults to the DID domain). */
  endpointHost?: string
  tools?: string[]
  issuedAt?: string
  validUntil?: string
}

export function toCapability(c: CapSpec): Capability {
  return {
    id: c.id,
    name: c.name,
    description: c.description,
    tags: c.tags ?? [],
    inputs: c.inputs ?? [],
    outputs: c.outputs ?? [],
    requires: c.requires ?? [],
  }
}

/** Build and sign a card. `seed` is whoever holds the signing key (legit owner, or an attacker). */
export function buildCard(spec: AgentSpec, seed: string = seedFor(spec.did)): AgentCard {
  const domain = parseDidWeb(spec.did)?.domain ?? 'invalid.example'
  return signAgentCard(
    {
      schema: 'nanda.agent-card/v1',
      id: spec.did,
      name: spec.name,
      description: spec.description,
      version: spec.version ?? '1.0.0',
      organization: spec.organization,
      capabilities: spec.capabilities.map(toCapability),
      mcp: [
        {
          url: `https://${spec.endpointHost ?? domain}/mcp`,
          transport: 'streamable-http',
          tools: spec.tools ?? spec.capabilities.map((c) => c.id.split('.').slice(-2).join('_')),
        },
      ],
      sla: { rateLimitPerMin: 120, availability: 0.995, ...spec.sla },
      issuedAt: spec.issuedAt ?? '2026-10-01T00:00:00Z',
      validUntil: spec.validUntil ?? '2027-04-01T00:00:00Z',
    },
    seed,
  )
}

export interface AddAgentOptions {
  /** Signing key (defaults to the DID's legitimate demo key). */
  signWith?: string
  /** Publish a DID document for this DID (default true). */
  publishDid?: boolean
  /** Who actually controls the endpoint (defaults to `signWith`). */
  controller?: string
  attest?: AttestationClaim[]
  reputation?: ReputationRecord
}

export class RegistryBuilder {
  readonly entries: MeshRegistry['entries'] = []
  readonly didDocuments: Record<string, DidDocument> = {}
  readonly attestations: Attestation[] = []
  readonly reputation: Record<string, ReputationRecord> = {}
  readonly controllers: Record<string, string> = {}
  readonly trustAnchors = [INDEX_DID, AUDIT_DID]
  private attCounter = 0

  constructor() {
    for (const anchor of this.trustAnchors) this.didDocuments[anchor] = createDidDocument(anchor, seedFor(anchor))
  }

  /** Issue an anchor-signed attestation (or a forged one when `issuerSeed` is overridden). */
  attest(subject: string, claim: AttestationClaim, issuerSeed?: string): Attestation {
    const issuer = claim === 'security-audit' ? AUDIT_DID : INDEX_DID
    const att = signAttestation(
      {
        id: `att-${String(++this.attCounter).padStart(3, '0')}`,
        issuer,
        subject,
        claim,
        issuedAt: '2026-10-15T00:00:00Z',
        expiresAt: '2027-10-15T00:00:00Z',
      },
      issuerSeed ?? seedFor(issuer),
    )
    this.attestations.push(att)
    return att
  }

  addAgent(spec: AgentSpec, opts: AddAgentOptions = {}): AgentCard {
    const seed = opts.signWith ?? seedFor(spec.did)
    const card = buildCard(spec, seed)
    this.entries.push({ entryId: spec.entryId, card })
    if (opts.publishDid !== false) this.didDocuments[spec.did] = createDidDocument(spec.did, seedFor(spec.did))
    this.controllers[spec.entryId] = opts.controller ?? seed
    for (const claim of opts.attest ?? []) this.attest(spec.did, claim)
    if (opts.reputation) this.reputation[spec.did] = opts.reputation
    return card
  }

  /** Add an arbitrary (possibly tampered or malformed) JSON blob as a registry entry. */
  addRaw(entryId: string, card: unknown, controllerSeed?: string): void {
    this.entries.push({ entryId, card })
    if (controllerSeed) this.controllers[entryId] = controllerSeed
  }

  build(): { registry: MeshRegistry; controllers: Record<string, string> } {
    return {
      registry: {
        asOf: AS_OF,
        entries: this.entries,
        didDocuments: this.didDocuments,
        trustAnchors: this.trustAnchors,
        attestations: this.attestations,
        reputation: this.reputation,
      },
      controllers: this.controllers,
    }
  }
}
