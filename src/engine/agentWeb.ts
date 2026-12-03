/**
 * NandaMesh — deterministic Agentic Web protocol engine.
 *
 * Pipeline (every stage is a pure function of its inputs; no clock, no network, no RNG):
 *
 *   raw Agent-Card JSON
 *     └─ validateAgentCard      schema: did:web identity, capabilities, MCP endpoints, rate/cost SLAs
 *     └─ verifyAgentCard        DID-document resolution, key binding, Ed25519 proof, origin binding, validity window
 *     └─ admitRegistry          attestations, look-alike screening, key-control challenge, trust scoring
 *     └─ buildMesh / discover   semantic capability discovery (concept ontology + TF-IDF cosine)
 *     └─ planDelegation         cycle-free multi-hop A2A delegation planning under trust / cost / latency / hop budgets
 *     └─ runHandshakes          signed challenge-response session handshake for every delegation edge
 *     └─ buildTrace             JSON / Markdown protocol trace with an integrity digest
 */

import { ed25519PublicKey, ed25519Sign, ed25519Verify, sha256Hex, utf8 } from './crypto'
import { SemanticIndex, type SemanticDoc } from './semantic'

export { deriveDemoSeed, ed25519PublicKey, sha256Hex } from './crypto'

// ════════════════════════════════════════════════════════════════════════════
// Types
// ════════════════════════════════════════════════════════════════════════════

export const CARD_SCHEMA_ID = 'nanda.agent-card/v1' as const
export const PROOF_TYPE = 'Ed25519Signature2020' as const
export const REQUESTER_DID = 'did:web:requester.nandamesh.example'
export const INDEX_DID = 'did:web:index.nanda.example'

export type Severity = 'error' | 'warning' | 'info'

export interface Finding {
  code: string
  severity: Severity
  path: string
  message: string
}

export interface Capability {
  id: string
  name: string
  description: string
  tags: string[]
  inputs: string[]
  outputs: string[]
  /** Capability ids this capability delegates to other agents (A2A sub-tasks). */
  requires: string[]
}

export type McpTransport = 'streamable-http' | 'sse' | 'websocket' | 'stdio'

export interface McpEndpoint {
  url: string
  transport: McpTransport
  tools: string[]
}

export interface ServiceLevel {
  rateLimitPerMin: number
  costPerCallUsd: number
  p95LatencyMs: number
  availability: number
}

export interface CardProof {
  type: typeof PROOF_TYPE
  created: string
  verificationMethod: string
  signature: string
}

export interface AgentCard {
  schema: typeof CARD_SCHEMA_ID
  id: string
  name: string
  description: string
  version: string
  organization: string
  capabilities: Capability[]
  mcp: McpEndpoint[]
  sla: ServiceLevel
  issuedAt: string
  validUntil: string
  publicKey: string
  proof: CardProof
}

export type UnsignedCard = Omit<AgentCard, 'proof' | 'publicKey'>

export interface VerificationMethod {
  id: string
  type: 'Ed25519VerificationKey2020'
  controller: string
  publicKeyHex: string
}

export interface DidDocument {
  id: string
  verificationMethod: VerificationMethod[]
}

export type AttestationClaim = 'kyb-verified' | 'security-audit' | 'sla-conformance'

export interface Attestation {
  id: string
  issuer: string
  subject: string
  claim: AttestationClaim
  issuedAt: string
  expiresAt: string
  proof: { verificationMethod: string; signature: string }
}

export interface ReputationRecord {
  successes: number
  failures: number
  disputes: number
}

export interface RegistryEntry {
  entryId: string
  /** Raw JSON as submitted — it may be malformed on purpose. */
  card: unknown
}

export interface MeshRegistry {
  /** Deterministic "now" (ISO-8601 UTC). */
  asOf: string
  entries: RegistryEntry[]
  /** Simulated did:web resolution results keyed by DID. */
  didDocuments: Record<string, DidDocument>
  trustAnchors: string[]
  attestations: Attestation[]
  reputation: Record<string, ReputationRecord>
}

export type CheckId =
  | 'schema'
  | 'did-syntax'
  | 'did-resolve'
  | 'key-binding'
  | 'signature'
  | 'origin'
  | 'validity'
  | 'lookalike'
  | 'handshake'
  | 'uniqueness'

export interface Check {
  id: CheckId
  label: string
  status: 'pass' | 'fail' | 'warn' | 'skip'
  detail: string
}

export type VerifyStatus = 'verified' | 'rejected' | 'invalid'

export interface VerificationResult {
  status: VerifyStatus
  checks: Check[]
  findings: Finding[]
  signatureValid: boolean
  keyBound: boolean
  /** SHA-256 of the signed payload — pinned by peers during the A2A handshake. */
  cardDigest: string | null
}

export interface SchemaReport {
  valid: boolean
  findings: Finding[]
  card: AgentCard | null
}

export type TrustTier = 'trusted' | 'provisional' | 'untrusted' | 'rejected'

export interface AttestationResult {
  attestation: Attestation
  valid: boolean
  reason: 'ok' | 'untrusted-issuer' | 'issuer-unresolvable' | 'bad-signature' | 'expired' | 'subject-mismatch'
}

export interface TrustComponent {
  label: string
  value: number
}

export interface TrustBreakdown {
  score: number
  tier: TrustTier
  components: TrustComponent[]
  notes: string[]
}

export interface HandshakeMessage {
  step: number
  type: 'HELLO' | 'PROOF' | 'ACCEPT' | 'ABORT'
  from: string
  to: string
  summary: string
  payload: Record<string, string | number>
}

export interface HandshakeResult {
  ok: boolean
  initiator: string
  responder: string
  responderEntryId: string
  capability: string
  nonce: string
  messages: HandshakeMessage[]
  failure: string | null
  sessionId: string | null
}

export interface AgentRecord {
  entryId: string
  did: string | null
  name: string
  organization: string
  domain: string | null
  card: AgentCard | null
  status: 'admitted' | 'rejected'
  verification: VerificationResult
  /** Static verification checks + mesh-level checks (look-alike, handshake, uniqueness). */
  checks: Check[]
  attestations: AttestationResult[]
  probe: HandshakeResult | null
  /** Findings that explain the admission decision. */
  findings: Finding[]
  trust: TrustBreakdown
  reputation: ReputationRecord
  /** True when the strict pipeline would reject this card (only differs from `status` when enforcement is OFF). */
  wouldReject: boolean
}

export interface AdmissionReport {
  asOf: string
  enforce: boolean
  records: AgentRecord[]
  admitted: AgentRecord[]
  rejected: AgentRecord[]
}

export interface AdmitOptions {
  /** Simulation only: entryId → Ed25519 seed of whoever actually controls that endpoint. */
  controllers: Record<string, string>
  /** `false` simulates a naive registry that trusts any schema-valid card (trust-on-first-use). */
  enforce: boolean
}

// ════════════════════════════════════════════════════════════════════════════
// Canonical JSON, DIDs and small helpers
// ════════════════════════════════════════════════════════════════════════════

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const round = (n: number, digits = 3): number => Math.round(n * 10 ** digits) / 10 ** digits
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const shortHex = (hex: string, n = 12): string => (hex.length > n ? `${hex.slice(0, n)}…` : hex)

/** Deterministic JSON (sorted keys, no whitespace) — the byte string that gets signed. */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null'
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(',')}}`
}

export interface DidWebParts {
  did: string
  domain: string
  path: string[]
  documentUrl: string
}

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/

/** Parse `did:web:<domain>[:path…]` and derive the DID-document URL per the did:web method. */
export function parseDidWeb(did: unknown): DidWebParts | null {
  if (typeof did !== 'string' || !did.startsWith('did:web:')) return null
  const segments = did.slice('did:web:'.length).split(':')
  const rawDomain = segments[0]
  if (!rawDomain) return null
  let domain: string
  try {
    domain = decodeURIComponent(rawDomain)
  } catch {
    return null
  }
  const host = domain.replace(/:\d+$/, '')
  if (!DOMAIN_RE.test(host)) return null
  const path = segments.slice(1)
  if (!path.every((s) => /^[A-Za-z0-9._-]+$/.test(s))) return null
  const documentUrl = path.length ? `https://${domain}/${path.join('/')}/did.json` : `https://${domain}/.well-known/did.json`
  return { did, domain: host, path, documentUrl }
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i)
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0] as number
    prev[0] = i
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j] as number
      prev[j] = Math.min(tmp + 1, (prev[j - 1] as number) + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1))
      diag = tmp
    }
  }
  return prev[b.length] as number
}

// ════════════════════════════════════════════════════════════════════════════
// 1. Manifest schema validation
// ════════════════════════════════════════════════════════════════════════════

const CAPABILITY_ID_RE = /^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+$/
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/
const HEX_KEY_RE = /^[0-9a-fA-F]{64}$/
const HEX_SIG_RE = /^[0-9a-fA-F]{128}$/
const TRANSPORTS: McpTransport[] = ['streamable-http', 'sse', 'websocket', 'stdio']
const KNOWN_FIELDS = new Set([
  'schema', 'id', 'name', 'description', 'version', 'organization', 'capabilities', 'mcp', 'sla', 'issuedAt', 'validUntil', 'publicKey', 'proof',
])

/**
 * Validate an Agent-Card manifest (`nanda.agent-card/v1`). Returns *all* findings with JSON paths,
 * and a normalised card (optional arrays defaulted) when there are no errors.
 */
export function validateAgentCard(input: unknown): SchemaReport {
  const findings: Finding[] = []
  const error = (code: string, path: string, message: string) => findings.push({ code, severity: 'error', path, message })
  const warn = (code: string, path: string, message: string) => findings.push({ code, severity: 'warning', path, message })

  if (!isRecord(input)) {
    error('not-an-object', '$', 'An Agent Card must be a JSON object.')
    return { valid: false, findings, card: null }
  }

  for (const key of Object.keys(input)) {
    if (!KNOWN_FIELDS.has(key)) warn('unknown-field', `$.${key}`, `Unknown field "${key}" — NANDA v1 consumers ignore it.`)
  }

  const str = (obj: Record<string, unknown>, key: string, path: string, opts: { max?: number; min?: number } = {}): string | null => {
    const v = obj[key]
    if (v === undefined) {
      error('missing-field', `${path}.${key}`, `Required field "${key}" is missing.`)
      return null
    }
    if (typeof v !== 'string' || v.trim() === '') {
      error('wrong-type', `${path}.${key}`, `"${key}" must be a non-empty string.`)
      return null
    }
    if (opts.max && v.length > opts.max) error('too-long', `${path}.${key}`, `"${key}" must be at most ${opts.max} characters.`)
    if (opts.min && v.length < opts.min) warn('too-short', `${path}.${key}`, `"${key}" is very short (<${opts.min} chars) — add detail for semantic discovery.`)
    return v
  }

  const strArray = (obj: Record<string, unknown>, key: string, path: string): string[] => {
    const v = obj[key]
    if (v === undefined) return []
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) {
      error('wrong-type', `${path}.${key}`, `"${key}" must be an array of strings.`)
      return []
    }
    return v as string[]
  }

  if (input.schema === undefined) error('missing-field', '$.schema', `Required field "schema" is missing (expected "${CARD_SCHEMA_ID}").`)
  else if (input.schema !== CARD_SCHEMA_ID) error('schema-mismatch', '$.schema', `Unsupported schema "${String(input.schema)}" — expected "${CARD_SCHEMA_ID}".`)

  const id = str(input, 'id', '$')
  if (id !== null && !parseDidWeb(id)) error('invalid-did', '$.id', `"${id}" is not a valid did:web identifier (expected did:web:<domain>[:path]).`)
  const name = str(input, 'name', '$', { max: 80 })
  const description = str(input, 'description', '$', { min: 20, max: 600 })
  const version = str(input, 'version', '$')
  if (version !== null && !SEMVER_RE.test(version)) error('invalid-version', '$.version', `"${version}" is not a semantic version (x.y.z).`)
  const organization = str(input, 'organization', '$', { max: 80 })

  // capabilities
  const capabilities: Capability[] = []
  const rawCaps = input.capabilities
  if (rawCaps === undefined) error('missing-field', '$.capabilities', 'Required field "capabilities" is missing.')
  else if (!Array.isArray(rawCaps)) error('wrong-type', '$.capabilities', '"capabilities" must be an array.')
  else if (rawCaps.length === 0) error('empty-capabilities', '$.capabilities', 'An agent must advertise at least one capability.')
  else if (rawCaps.length > 32) error('too-many-capabilities', '$.capabilities', 'At most 32 capabilities per card.')
  else {
    const seen = new Set<string>()
    rawCaps.forEach((raw, i) => {
      const path = `$.capabilities[${i}]`
      if (!isRecord(raw)) return error('wrong-type', path, 'Capability must be an object.')
      const capId = str(raw, 'id', path)
      if (capId !== null) {
        if (!CAPABILITY_ID_RE.test(capId)) error('invalid-capability-id', `${path}.id`, `"${capId}" must be a dotted namespace such as "travel.flight.book".`)
        if (seen.has(capId)) error('duplicate-capability', `${path}.id`, `Capability "${capId}" is declared twice.`)
        seen.add(capId)
      }
      const capName = str(raw, 'name', path, { max: 80 })
      const capDesc = str(raw, 'description', path, { min: 12, max: 400 })
      const tags = strArray(raw, 'tags', path)
      const inputs = strArray(raw, 'inputs', path)
      const outputs = strArray(raw, 'outputs', path)
      const requires = strArray(raw, 'requires', path)
      requires.forEach((r, j) => {
        if (!CAPABILITY_ID_RE.test(r)) error('invalid-capability-id', `${path}.requires[${j}]`, `"${r}" must be a dotted capability id.`)
        if (r === capId) error('self-requirement', `${path}.requires[${j}]`, `Capability "${r}" cannot delegate to itself.`)
      })
      if (capId && capName && capDesc) capabilities.push({ id: capId, name: capName, description: capDesc, tags, inputs, outputs, requires })
    })
  }

  // MCP endpoints
  const mcp: McpEndpoint[] = []
  const rawMcp = input.mcp
  if (rawMcp === undefined) error('missing-field', '$.mcp', 'Required field "mcp" is missing — advertise at least one MCP endpoint.')
  else if (!Array.isArray(rawMcp) || rawMcp.length === 0) error('wrong-type', '$.mcp', '"mcp" must be a non-empty array of endpoints.')
  else {
    rawMcp.forEach((raw, i) => {
      const path = `$.mcp[${i}]`
      if (!isRecord(raw)) return error('wrong-type', path, 'MCP endpoint must be an object.')
      const url = str(raw, 'url', path)
      let urlOk = false
      if (url !== null) {
        try {
          const u = new URL(url)
          urlOk = true
          if (u.protocol !== 'https:' && u.protocol !== 'wss:') {
            urlOk = false
            error('insecure-endpoint', `${path}.url`, `Endpoint must use https:// or wss:// (got "${u.protocol}//").`)
          }
        } catch {
          error('invalid-endpoint-url', `${path}.url`, `"${url}" is not a valid URL.`)
        }
      }
      const transport = raw.transport
      if (!TRANSPORTS.includes(transport as McpTransport)) error('invalid-transport', `${path}.transport`, `transport must be one of ${TRANSPORTS.join(', ')}.`)
      const tools = strArray(raw, 'tools', path)
      if (urlOk && TRANSPORTS.includes(transport as McpTransport)) mcp.push({ url: url as string, transport: transport as McpTransport, tools })
    })
  }

  // SLA
  let sla: ServiceLevel | null = null
  if (input.sla === undefined) error('missing-field', '$.sla', 'Required field "sla" (rate / cost / latency) is missing.')
  else if (!isRecord(input.sla)) error('wrong-type', '$.sla', '"sla" must be an object.')
  else {
    const s = input.sla
    const num = (key: string, min: number, max: number, integer: boolean): number | null => {
      const v = s[key]
      const path = `$.sla.${key}`
      if (v === undefined) return error('missing-field', path, `SLA field "${key}" is missing.`), null
      if (typeof v !== 'number' || !Number.isFinite(v)) return error('wrong-type', path, `"${key}" must be a finite number.`), null
      if (integer && !Number.isInteger(v)) return error('wrong-type', path, `"${key}" must be an integer.`), null
      if (v < min || v > max) return error('out-of-range', path, `"${key}" must be between ${min} and ${max}.`), null
      return v
    }
    const rate = num('rateLimitPerMin', 1, 1_000_000, true)
    const cost = num('costPerCallUsd', 0, 100, false)
    const latency = num('p95LatencyMs', 1, 600_000, true)
    const availability = num('availability', 0, 1, false)
    if (rate !== null && cost !== null && latency !== null && availability !== null) {
      sla = { rateLimitPerMin: rate, costPerCallUsd: cost, p95LatencyMs: latency, availability }
    }
  }

  // validity window
  const issuedAt = str(input, 'issuedAt', '$')
  const validUntil = str(input, 'validUntil', '$')
  for (const [key, v] of [['issuedAt', issuedAt], ['validUntil', validUntil]] as const) {
    if (v !== null && (!ISO_RE.test(v) || Number.isNaN(Date.parse(v)))) error('invalid-timestamp', `$.${key}`, `"${key}" must be an ISO-8601 UTC timestamp (e.g. 2026-12-01T00:00:00Z).`)
  }
  if (issuedAt && validUntil && ISO_RE.test(issuedAt) && ISO_RE.test(validUntil) && Date.parse(validUntil) <= Date.parse(issuedAt)) {
    error('invalid-validity-window', '$.validUntil', '"validUntil" must be later than "issuedAt".')
  }

  const publicKey = str(input, 'publicKey', '$')
  if (publicKey !== null && !HEX_KEY_RE.test(publicKey)) error('invalid-public-key', '$.publicKey', 'publicKey must be a 32-byte Ed25519 key as 64 hex characters.')

  // proof
  let proof: CardProof | null = null
  if (input.proof === undefined) error('missing-field', '$.proof', 'Required field "proof" is missing — Agent Cards must be signed.')
  else if (!isRecord(input.proof)) error('wrong-type', '$.proof', '"proof" must be an object.')
  else {
    const p = input.proof
    if (p.type !== PROOF_TYPE) error('invalid-proof-type', '$.proof.type', `proof.type must be "${PROOF_TYPE}".`)
    const created = str(p, 'created', '$.proof')
    if (created !== null && (!ISO_RE.test(created) || Number.isNaN(Date.parse(created)))) error('invalid-timestamp', '$.proof.created', '"created" must be an ISO-8601 UTC timestamp.')
    const vm = str(p, 'verificationMethod', '$.proof')
    if (vm !== null && id !== null && !vm.startsWith(`${id}#`)) error('verification-method-mismatch', '$.proof.verificationMethod', `verificationMethod must be a fragment of the card id ("${id}#key-1").`)
    const sig = str(p, 'signature', '$.proof')
    if (sig !== null && !HEX_SIG_RE.test(sig)) error('invalid-signature-format', '$.proof.signature', 'signature must be a 64-byte Ed25519 signature as 128 hex characters.')
    if (p.type === PROOF_TYPE && created && vm && sig) proof = { type: PROOF_TYPE, created, verificationMethod: vm, signature: sig }
  }

  const valid = !findings.some((f) => f.severity === 'error')
  const card: AgentCard | null =
    valid && id && name && description && version && organization && sla && issuedAt && validUntil && publicKey && proof
      ? { schema: CARD_SCHEMA_ID, id, name, description, version, organization, capabilities, mcp, sla, issuedAt, validUntil, publicKey, proof }
      : null
  return { valid: valid && card !== null, findings, card }
}

// ════════════════════════════════════════════════════════════════════════════
// 2. Signing & identity verification
// ════════════════════════════════════════════════════════════════════════════

/** The exact byte string covered by an Agent-Card signature (everything except `proof.signature`). */
export function signingPayload(card: Record<string, unknown>): string {
  const proof = isRecord(card.proof) ? card.proof : {}
  const { signature: _omitted, ...proofOptions } = proof
  void _omitted
  return canonicalize({ ...card, proof: proofOptions })
}

export function verificationMethodId(did: string, keyId = 'key-1'): string {
  return `${did}#${keyId}`
}

/** Build the DID document a did:web resolver would return for a demo key. */
export function createDidDocument(did: string, seedHex: string): DidDocument {
  return {
    id: did,
    verificationMethod: [
      { id: verificationMethodId(did), type: 'Ed25519VerificationKey2020', controller: did, publicKeyHex: ed25519PublicKey(seedHex) },
    ],
  }
}

/** Sign an Agent Card with an Ed25519 seed. The embedded `publicKey` is derived from the seed. */
export function signAgentCard(draft: UnsignedCard, seedHex: string, created?: string): AgentCard {
  const publicKey = ed25519PublicKey(seedHex)
  const proofOptions = { type: PROOF_TYPE, created: created ?? draft.issuedAt, verificationMethod: verificationMethodId(draft.id) }
  const base = { ...draft, publicKey, proof: proofOptions }
  const signature = ed25519Sign(utf8(signingPayload(base)), seedHex)
  return { ...draft, publicKey, proof: { ...proofOptions, signature } }
}

export interface VerifyContext {
  didDocuments: Record<string, DidDocument>
  asOf: string
}

const CHECK_LABELS: Record<CheckId, string> = {
  schema: 'Manifest schema · nanda.agent-card/v1',
  'did-syntax': 'did:web identity syntax',
  'did-resolve': 'DID document resolution',
  'key-binding': 'Key binding · card key = DID key',
  signature: 'Ed25519 proof of integrity',
  origin: 'MCP endpoint origin binding',
  validity: 'Validity window',
  lookalike: 'Look-alike domain screening',
  handshake: 'Key-control challenge · A2A handshake',
  uniqueness: 'One live controller per DID',
}

const mkCheck = (id: CheckId, status: Check['status'], detail: string): Check => ({ id, label: CHECK_LABELS[id], status, detail })

/**
 * Cryptographically verify an Agent Card against the DID document published by its did:web domain.
 * The DID document — never the card — is the root of trust for the verification key.
 */
export function verifyAgentCard(raw: unknown, ctx: VerifyContext): VerificationResult {
  const schema = validateAgentCard(raw)
  const findings: Finding[] = [...schema.findings]
  const checks: Check[] = []
  const errors = schema.findings.filter((f) => f.severity === 'error')

  if (!schema.valid || !schema.card) {
    checks.push(mkCheck('schema', 'fail', `${errors.length} schema error${errors.length === 1 ? '' : 's'} — first: ${errors[0]?.message ?? 'invalid'}`))
    for (const id of ['did-syntax', 'did-resolve', 'key-binding', 'signature', 'origin', 'validity'] as CheckId[]) checks.push(mkCheck(id, 'skip', 'Skipped — manifest is not schema-valid.'))
    return { status: 'invalid', checks, findings, signatureValid: false, keyBound: false, cardDigest: null }
  }

  const card = schema.card
  const warnCount = schema.findings.length
  checks.push(mkCheck('schema', warnCount ? 'warn' : 'pass', warnCount ? `Valid, with ${warnCount} warning${warnCount === 1 ? '' : 's'}.` : 'All required fields present and well-typed.'))

  const did = parseDidWeb(card.id) as DidWebParts
  checks.push(mkCheck('did-syntax', 'pass', `Resolves to ${did.documentUrl}`))
  const fail = (code: string, path: string, message: string) => findings.push({ code, severity: 'error', path, message })

  // DID document resolution
  const doc = ctx.didDocuments[card.id]
  let resolved = false
  if (!doc) {
    fail('did-unresolvable', '$.id', `No DID document found at ${did.documentUrl}.`)
    checks.push(mkCheck('did-resolve', 'fail', `GET ${did.documentUrl} → no DID document.`))
  } else if (doc.id !== card.id) {
    fail('did-document-mismatch', '$.id', `DID document id "${doc.id}" does not match card id.`)
    checks.push(mkCheck('did-resolve', 'fail', `Document id "${doc.id}" ≠ card id.`))
  } else {
    resolved = true
    checks.push(mkCheck('did-resolve', 'pass', `Resolved ${doc.verificationMethod.length} verification method(s) from ${did.domain}.`))
  }

  // key binding + signature
  const payload = signingPayload(card as unknown as Record<string, unknown>)
  const cardDigest = sha256Hex(payload)
  let keyBound = false
  let signatureValid = false
  const vm = resolved ? doc?.verificationMethod.find((m) => m.id === card.proof.verificationMethod) : undefined
  if (!resolved) {
    checks.push(mkCheck('key-binding', 'skip', 'Skipped — DID document unavailable.'))
    checks.push(mkCheck('signature', 'skip', 'Skipped — no trusted key to verify against.'))
  } else if (!vm) {
    fail('unknown-verification-method', '$.proof.verificationMethod', `"${card.proof.verificationMethod}" is not listed in the DID document.`)
    checks.push(mkCheck('key-binding', 'fail', `Verification method ${card.proof.verificationMethod} not found in DID document.`))
    checks.push(mkCheck('signature', 'skip', 'Skipped — no trusted key to verify against.'))
  } else {
    if (vm.controller !== card.id) {
      fail('controller-mismatch', '$.proof.verificationMethod', `Key controller "${vm.controller}" is not the card subject.`)
      checks.push(mkCheck('key-binding', 'fail', `Key is controlled by ${vm.controller}, not ${card.id}.`))
    } else if (vm.publicKeyHex.toLowerCase() !== card.publicKey.toLowerCase()) {
      fail('key-mismatch', '$.publicKey', `Card publicKey ${shortHex(card.publicKey)} differs from the key ${shortHex(vm.publicKeyHex)} published by ${did.domain}.`)
      checks.push(mkCheck('key-binding', 'fail', `Card key ${shortHex(card.publicKey)} ≠ DID-published key ${shortHex(vm.publicKeyHex)}.`))
    } else {
      keyBound = true
      checks.push(mkCheck('key-binding', 'pass', `Card key matches ${shortHex(vm.publicKeyHex)} published at ${did.domain}.`))
    }
    signatureValid = ed25519Verify(card.proof.signature, utf8(payload), vm.publicKeyHex)
    if (signatureValid) {
      checks.push(mkCheck('signature', 'pass', `Ed25519 signature valid over ${payload.length} canonical bytes (digest ${shortHex(cardDigest)}).`))
    } else {
      const selfConsistent = ed25519Verify(card.proof.signature, utf8(payload), card.publicKey)
      const hint = selfConsistent
        ? 'The signature is valid for the key embedded in the card, but that is not the DID-published key → impersonation.'
        : 'The signed content does not match the signature → the card was modified after signing.'
      fail('signature-invalid', '$.proof.signature', `Signature does not verify against the DID-published key. ${hint}`)
      checks.push(mkCheck('signature', 'fail', hint))
    }
  }

  // endpoint origin binding
  const badOrigins: string[] = []
  card.mcp.forEach((endpoint, i) => {
    const host = new URL(endpoint.url).hostname.toLowerCase()
    if (host !== did.domain && !host.endsWith(`.${did.domain}`)) {
      badOrigins.push(host)
      fail('endpoint-origin-mismatch', `$.mcp[${i}].url`, `MCP endpoint host "${host}" is outside the identity domain "${did.domain}".`)
    }
  })
  checks.push(
    badOrigins.length
      ? mkCheck('origin', 'fail', `Endpoint host(s) ${badOrigins.join(', ')} are not under ${did.domain}.`)
      : mkCheck('origin', 'pass', `All ${card.mcp.length} MCP endpoint(s) are hosted under ${did.domain}.`),
  )

  // validity window
  const now = Date.parse(ctx.asOf)
  if (now > Date.parse(card.validUntil)) {
    fail('card-expired', '$.validUntil', `Card expired on ${card.validUntil} (as of ${ctx.asOf}).`)
    checks.push(mkCheck('validity', 'fail', `Expired ${card.validUntil}.`))
  } else if (now < Date.parse(card.issuedAt)) {
    fail('card-not-yet-valid', '$.issuedAt', `Card is not valid before ${card.issuedAt}.`)
    checks.push(mkCheck('validity', 'fail', `Not valid before ${card.issuedAt}.`))
  } else {
    checks.push(mkCheck('validity', 'pass', `Valid ${card.issuedAt.slice(0, 10)} → ${card.validUntil.slice(0, 10)}.`))
  }

  const status: VerifyStatus = findings.some((f) => f.severity === 'error') ? 'rejected' : 'verified'
  return { status, checks, findings, signatureValid, keyBound, cardDigest }
}

// ════════════════════════════════════════════════════════════════════════════
// 3. Attestations & reputation
// ════════════════════════════════════════════════════════════════════════════

export const ATTESTATION_WEIGHTS: Record<AttestationClaim, number> = {
  'kyb-verified': 0.15,
  'security-audit': 0.12,
  'sla-conformance': 0.08,
}
const ATTESTATION_CAP = 0.35
const BASE_VERIFIED = 0.3
const RECORD_MAX = 0.3
const DISPUTE_PENALTY = 0.04
const DISPUTE_CAP = 0.2

function attestationPayload(a: Omit<Attestation, 'proof'> & { proof?: unknown }, verificationMethod: string): string {
  return canonicalize({ id: a.id, issuer: a.issuer, subject: a.subject, claim: a.claim, issuedAt: a.issuedAt, expiresAt: a.expiresAt, verificationMethod })
}

export function signAttestation(draft: Omit<Attestation, 'proof'>, issuerSeedHex: string): Attestation {
  const verificationMethod = verificationMethodId(draft.issuer)
  const signature = ed25519Sign(utf8(attestationPayload(draft, verificationMethod)), issuerSeedHex)
  return { ...draft, proof: { verificationMethod, signature } }
}

export function verifyAttestation(a: Attestation, ctx: VerifyContext & { trustAnchors: string[] }, subject: string): AttestationResult {
  const result = (reason: AttestationResult['reason']): AttestationResult => ({ attestation: a, valid: reason === 'ok', reason })
  if (a.subject !== subject) return result('subject-mismatch')
  if (!ctx.trustAnchors.includes(a.issuer)) return result('untrusted-issuer')
  const doc = ctx.didDocuments[a.issuer]
  const vm = doc?.verificationMethod.find((m) => m.id === a.proof.verificationMethod && m.controller === a.issuer)
  if (!vm) return result('issuer-unresolvable')
  if (!ed25519Verify(a.proof.signature, utf8(attestationPayload(a, a.proof.verificationMethod)), vm.publicKeyHex)) return result('bad-signature')
  if (Date.parse(ctx.asOf) > Date.parse(a.expiresAt)) return result('expired')
  return result('ok')
}

export function tierOf(score: number): TrustTier {
  return score >= 0.75 ? 'trusted' : score >= 0.5 ? 'provisional' : 'untrusted'
}

/**
 * Reputation model (0‥1):
 *   0.30  verified did:web identity
 * + ≤0.35 anchor-signed attestations (kyb 0.15 · audit 0.12 · sla 0.08)
 * + ≤0.30 track record — Beta(1,1) posterior mean blended with a 0.4 prior by confidence n/(n+20)
 * − ≤0.20 disputes (0.04 each)
 */
export function computeTrust(input: {
  verified: boolean
  enforce: boolean
  attestations: AttestationResult[]
  record?: ReputationRecord
}): TrustBreakdown {
  if (!input.enforce) {
    return {
      score: 0.6,
      tier: 'provisional',
      components: [{ label: 'Trust-on-first-use (verification OFF)', value: 0.6 }],
      notes: ['Signature enforcement is disabled — every schema-valid card is treated as equally trustworthy.'],
    }
  }
  if (!input.verified) {
    return { score: 0, tier: 'rejected', components: [], notes: ['Identity not verified — excluded from routing.'] }
  }
  const notes: string[] = [`+${BASE_VERIFIED.toFixed(2)} verified did:web identity`]
  const components: TrustComponent[] = [{ label: 'Verified identity', value: BASE_VERIFIED }]

  let att = 0
  for (const r of input.attestations) {
    if (r.valid) {
      att += ATTESTATION_WEIGHTS[r.attestation.claim]
      notes.push(`+${ATTESTATION_WEIGHTS[r.attestation.claim].toFixed(2)} ${r.attestation.claim} (signed by ${r.attestation.issuer.replace('did:web:', '')})`)
    } else {
      notes.push(`+0.00 ${r.attestation.claim} ignored — ${r.reason}`)
    }
  }
  att = Math.min(att, ATTESTATION_CAP)
  components.push({ label: 'Anchor attestations', value: round(att) })

  const rec = input.record ?? { successes: 0, failures: 0, disputes: 0 }
  const n = rec.successes + rec.failures
  const mean = (rec.successes + 1) / (n + 2)
  const confidence = n / (n + 20)
  const record = RECORD_MAX * (confidence * mean + (1 - confidence) * 0.4)
  components.push({ label: 'Track record', value: round(record) })
  notes.push(`+${record.toFixed(2)} track record ${rec.successes}/${n} ok (${n ? ((rec.successes / n) * 100).toFixed(1) : '—'}%, confidence ${(confidence * 100).toFixed(0)}%)`)

  const penalty = Math.min(DISPUTE_CAP, DISPUTE_PENALTY * rec.disputes)
  if (penalty > 0) {
    components.push({ label: 'Disputes', value: -round(penalty) })
    notes.push(`−${penalty.toFixed(2)} ${rec.disputes} open dispute${rec.disputes === 1 ? '' : 's'}`)
  }

  const score = round(Math.max(0, Math.min(1, BASE_VERIFIED + att + record - penalty)))
  return { score, tier: tierOf(score), components, notes }
}

// ════════════════════════════════════════════════════════════════════════════
// 4. A2A trust handshake
// ════════════════════════════════════════════════════════════════════════════

export function handshakeMessage(h: { nonce: string; initiator: string; responder: string; capability: string; cardDigest: string }): string {
  return ['nandamesh/handshake/v1', h.nonce, h.initiator, h.responder, h.capability, h.cardDigest].join('\n')
}

export function deterministicNonce(...parts: string[]): string {
  return sha256Hex(`nonce|${parts.join('|')}`).slice(0, 32)
}

/**
 * Challenge-response proof of key control.
 *   HELLO  initiator → responder  (capability, nonce, pinned card digest)
 *   PROOF  responder → initiator  Ed25519 signature over the transcript
 *   ACCEPT / ABORT                initiator verifies against the DID-published key (never the card's key)
 *
 * `controllerSeed` simulates whoever actually holds the private key behind the responder's endpoint.
 * A replayed or impersonating card passes static checks but cannot answer the challenge.
 */
export function performHandshake(args: {
  initiator: string
  responder: AgentRecord
  capability: string
  nonce: string
  didDocuments: Record<string, DidDocument>
  controllerSeed?: string
}): HandshakeResult {
  const { initiator, responder, capability, nonce, didDocuments, controllerSeed } = args
  const responderDid = responder.did ?? responder.entryId
  const digest = responder.verification.cardDigest ?? ''
  const messages: HandshakeMessage[] = [
    {
      step: 1,
      type: 'HELLO',
      from: initiator,
      to: responderDid,
      summary: `Request "${capability}" · challenge nonce ${shortHex(nonce, 10)} · pinned card ${shortHex(digest, 10)}`,
      payload: { capability, nonce, cardDigest: digest, protocol: 'nandamesh-a2a/1' },
    },
  ]
  const base = { initiator, responder: responderDid, responderEntryId: responder.entryId, capability, nonce }
  const methods = responder.did ? didDocuments[responder.did]?.verificationMethod ?? [] : []
  const trustedKey = (methods.find((m) => m.id === responder.card?.proof.verificationMethod) ?? methods[0])?.publicKeyHex

  if (!controllerSeed || !trustedKey) {
    messages.push({
      step: 2,
      type: 'ABORT',
      from: initiator,
      to: responderDid,
      summary: 'No signed response before timeout — responder cannot demonstrate key control.',
      payload: { reason: 'no-proof' },
    })
    return { ...base, ok: false, messages, failure: 'no-proof', sessionId: null }
  }

  const transcript = handshakeMessage({ nonce, initiator, responder: responderDid, capability, cardDigest: digest })
  const signature = ed25519Sign(utf8(transcript), controllerSeed)
  messages.push({
    step: 2,
    type: 'PROOF',
    from: responderDid,
    to: initiator,
    summary: `Ed25519 signature ${shortHex(signature, 16)} over transcript`,
    payload: { signature, signedBytes: transcript.length },
  })

  if (ed25519Verify(signature, utf8(transcript), trustedKey)) {
    const sessionId = sha256Hex(`${nonce}|${signature}`).slice(0, 16)
    messages.push({
      step: 3,
      type: 'ACCEPT',
      from: initiator,
      to: responderDid,
      summary: `Signature verified against DID key ${shortHex(trustedKey)} → session ${sessionId}`,
      payload: { sessionId, verifiedKey: trustedKey },
    })
    return { ...base, ok: true, messages, failure: null, sessionId }
  }
  messages.push({
    step: 3,
    type: 'ABORT',
    from: initiator,
    to: responderDid,
    summary: `Signature does NOT verify against DID key ${shortHex(trustedKey)} — responder does not control the identity it claims.`,
    payload: { reason: 'proof-invalid', expectedKey: trustedKey },
  })
  return { ...base, ok: false, messages, failure: 'proof-invalid', sessionId: null }
}

// ════════════════════════════════════════════════════════════════════════════
// 5. Registry admission
// ════════════════════════════════════════════════════════════════════════════

const textOf = (raw: unknown, key: string): string | null => (isRecord(raw) && typeof raw[key] === 'string' ? (raw[key] as string) : null)

/**
 * Admit or quarantine every registry entry:
 * schema → DID resolution → key binding → signature → origin → validity → attestations →
 * look-alike screening → key-control challenge → uniqueness → trust scoring.
 */
export function admitRegistry(registry: MeshRegistry, options: AdmitOptions): AdmissionReport {
  const { enforce, controllers } = options
  const ctx: VerifyContext = { didDocuments: registry.didDocuments, asOf: registry.asOf }

  interface Work {
    entry: RegistryEntry
    verification: VerificationResult
    card: AgentCard | null
    domain: string | null
    attestations: AttestationResult[]
    checks: Check[]
    findings: Finding[]
    probe: HandshakeResult | null
    /** Verdict of the strict pipeline, regardless of whether enforcement is on. */
    rejected: boolean
  }

  const work: Work[] = registry.entries.map((entry) => {
    const verification = verifyAgentCard(entry.card, ctx)
    const schema = validateAgentCard(entry.card)
    const card = schema.card
    const did = card ? parseDidWeb(card.id) : null
    const attestations = card
      ? registry.attestations
          .filter((a) => a.subject === card.id)
          .map((a) => verifyAttestation(a, { ...ctx, trustAnchors: registry.trustAnchors }, card.id))
      : []
    return {
      entry,
      verification,
      card,
      domain: did?.domain ?? null,
      attestations,
      checks: [...verification.checks],
      findings: verification.findings.filter((f) => f.severity !== 'info'),
      probe: null,
      rejected: verification.status !== 'verified',
    }
  })

  // The strict pipeline always runs so the UI can show what enforcement *would* have done.
  {
    // Look-alike screening against attested (anchor-vouched) domains.
    const anchored = work.filter((w) => !w.rejected && w.domain && w.attestations.some((a) => a.valid))
    for (const w of work) {
      if (w.rejected || !w.domain) continue
      if (w.attestations.some((a) => a.valid)) {
        w.checks.push(mkCheck('lookalike', 'pass', 'Domain is vouched for by a trust anchor.'))
        continue
      }
      const twin = anchored.find((a) => a.domain !== w.domain && levenshtein(a.domain as string, w.domain as string) <= 2)
      if (twin) {
        const distance = levenshtein(twin.domain as string, w.domain as string)
        w.findings.push({
          code: 'lookalike-domain',
          severity: 'error',
          path: '$.id',
          message: `Domain "${w.domain}" is ${distance} edit${distance === 1 ? '' : 's'} away from attested domain "${twin.domain}" (typosquatting).`,
        })
        w.checks.push(mkCheck('lookalike', 'fail', `"${w.domain}" is ${distance} edit${distance === 1 ? '' : 's'} from attested "${twin.domain}".`))
        w.rejected = true
      } else {
        w.checks.push(mkCheck('lookalike', 'pass', 'No attested domain within edit distance 2.'))
      }
    }

    // Key-control challenge for every statically-verified survivor.
    for (const w of work) {
      if (w.rejected || !w.card) continue
      const responder: AgentRecord = shell(w)
      const probe = performHandshake({
        initiator: INDEX_DID,
        responder,
        capability: 'registry.admission.probe',
        nonce: deterministicNonce('probe', registry.asOf, w.entry.entryId),
        didDocuments: registry.didDocuments,
        controllerSeed: controllers[w.entry.entryId],
      })
      w.probe = probe
      if (probe.ok) w.checks.push(mkCheck('handshake', 'pass', `Responder signed the challenge with the DID-published key (session ${probe.sessionId}).`))
      else {
        const detail =
          probe.failure === 'no-proof'
            ? 'Endpoint returned no signed proof — it cannot demonstrate key control.'
            : 'Challenge signature does not verify against the DID-published key — the card is a replay / impersonation.'
        w.findings.push({ code: 'handshake-failed', severity: 'error', path: '$.proof', message: detail })
        w.checks.push(mkCheck('handshake', 'fail', detail))
        w.rejected = true
      }
    }

    // Uniqueness: at most one live controller per DID.
    // First registration wins (registry order), later claimants are rejected.
    const claimed = new Map<string, Work>()
    for (const w of work) {
      if (w.rejected || !w.card) continue
      const first = claimed.get(w.card.id)
      if (first) {
        w.findings.push({ code: 'duplicate-did', severity: 'error', path: '$.id', message: `DID already served by registry entry "${first.entry.entryId}".` })
        w.checks.push(mkCheck('uniqueness', 'fail', `DID already served by "${first.entry.entryId}".`))
        w.rejected = true
      } else {
        claimed.set(w.card.id, w)
        w.checks.push(mkCheck('uniqueness', 'pass', 'Sole live controller for this DID.'))
      }
    }
  }

  if (!enforce) {
    for (const w of work) {
      if (w.verification.status === 'invalid' || !w.rejected) continue
      w.findings.push({
        code: 'verification-disabled',
        severity: 'warning',
        path: '$',
        message: 'Signature enforcement is OFF — this card failed verification but was admitted anyway (trust-on-first-use).',
      })
    }
  }

  function shell(w: Work): AgentRecord {
    return finalize(w, false)
  }

  function finalize(w: Work, withTrust: boolean): AgentRecord {
    const card = w.card
    const did = card?.id ?? textOf(w.entry.card, 'id')
    const reputation = (did && registry.reputation[did]) || { successes: 0, failures: 0, disputes: 0 }
    const admitted = enforce ? !w.rejected : w.verification.status !== 'invalid'
    const trust: TrustBreakdown =
      withTrust && admitted
        ? computeTrust({ verified: true, enforce, attestations: w.attestations, record: reputation })
        : { score: 0, tier: 'rejected', components: [], notes: [] }
    return {
      entryId: w.entry.entryId,
      did,
      name: card?.name ?? textOf(w.entry.card, 'name') ?? w.entry.entryId,
      organization: card?.organization ?? textOf(w.entry.card, 'organization') ?? 'Unknown organization',
      domain: w.domain,
      card,
      status: admitted ? 'admitted' : 'rejected',
      verification: w.verification,
      checks: w.checks,
      attestations: w.attestations,
      probe: w.probe,
      findings: w.findings,
      trust,
      reputation,
      wouldReject: w.rejected,
    }
  }

  const records = work.map((w) => finalize(w, true))
  return {
    asOf: registry.asOf,
    enforce,
    records,
    admitted: records.filter((r) => r.status === 'admitted'),
    rejected: records.filter((r) => r.status === 'rejected'),
  }
}

// ════════════════════════════════════════════════════════════════════════════
// 6. Semantic capability discovery
// ════════════════════════════════════════════════════════════════════════════

export interface Mesh {
  admission: AdmissionReport
  /** Admitted agents — the only ones that may be routed to. */
  agents: AgentRecord[]
  /** Rejected records that still carry a parseable card (used to show what *would* have matched). */
  quarantined: AgentRecord[]
  index: SemanticIndex
}

const docKey = (entryId: string, capabilityId: string) => `${entryId}::${capabilityId}`

export function buildMesh(admission: AdmissionReport): Mesh {
  const agents = admission.admitted.filter((r) => r.card)
  const quarantined = admission.rejected.filter((r) => r.card)
  const docs: SemanticDoc[] = []
  for (const record of [...agents, ...quarantined]) {
    for (const cap of (record.card as AgentCard).capabilities) {
      docs.push({
        key: docKey(record.entryId, cap.id),
        fields: [
          { text: cap.id, weight: 3 },
          { text: cap.name, weight: 2 },
          { text: cap.tags.join(' '), weight: 2 },
          { text: cap.description, weight: 1 },
          { text: [...cap.inputs, ...cap.outputs].join(' '), weight: 1 },
        ],
      })
    }
  }
  return { admission, agents, quarantined, index: new SemanticIndex(docs) }
}

export function scoreFit(relevance: number, trust: number, costUsd: number, latencyMs: number): number {
  const efficiency = 0.5 / (1 + costUsd / 0.1) + 0.5 / (1 + latencyMs / 2000)
  return 0.55 * relevance + 0.35 * trust + 0.1 * efficiency
}

export interface Candidate {
  agent: AgentRecord
  capability: Capability
  relevance: number
  semantic: number
  structural: number
  fit: number
  reasons: string[]
}

interface RankRequest {
  text?: string
  capability?: string
}

function structuralMatch(have: string, want: string | undefined): number {
  if (!want) return 0
  if (have === want) return 1
  if (have.startsWith(`${want}.`) || want.startsWith(`${have}.`)) return 0.8
  return 0
}

function rankCandidates(mesh: Mesh, req: RankRequest, minRelevance: number, pool: AgentRecord[]): Candidate[] {
  const queryText = [req.capability?.replace(/[._-]/g, ' '), req.text].filter(Boolean).join(' ')
  const scores = mesh.index.score(queryText)
  const out: Candidate[] = []
  for (const agent of pool) {
    const card = agent.card as AgentCard
    let best: Candidate | null = null
    for (const cap of card.capabilities) {
      const semantic = scores.get(docKey(agent.entryId, cap.id)) ?? 0
      const structural = structuralMatch(cap.id, req.capability)
      const relevance = round(structural > 0 ? Math.min(1, structural * 0.9 + 0.1 * semantic) : semantic, 4)
      if (relevance < minRelevance) continue
      const trust = agent.trust.score
      const fit = scoreFit(relevance, trust, card.sla.costPerCallUsd, card.sla.p95LatencyMs)
      const reasons: string[] = []
      if (structural === 1) reasons.push(`exact capability id "${cap.id}"`)
      else if (structural > 0) reasons.push(`namespace-compatible capability "${cap.id}"`)
      const shared = mesh.index.sharedConcepts(queryText, docKey(agent.entryId, cap.id))
      if (shared.length) reasons.push(`shared concepts: ${shared.join(', ')}`)
      const cand: Candidate = { agent, capability: cap, relevance, semantic: round(semantic, 4), structural, fit, reasons }
      if (!best || cand.relevance > best.relevance || (cand.relevance === best.relevance && cmp(cap.id, best.capability.id) < 0)) best = cand
    }
    if (best) out.push(best)
  }
  return out.sort((a, b) => b.fit - a.fit || cmp(a.agent.entryId, b.agent.entryId))
}

export interface DiscoveryQuery {
  text?: string
  capability?: string
  minTrust?: number
  maxCostUsd?: number
  maxLatencyMs?: number
  minRatePerMin?: number
  minRelevance?: number
  limit?: number
}

export interface DiscoveryMatch {
  rank: number
  entryId: string
  did: string
  name: string
  organization: string
  capabilityId: string
  capabilityName: string
  relevance: number
  semantic: number
  structural: number
  trust: number
  tier: TrustTier
  costUsd: number
  latencyMs: number
  ratePerMin: number
  fit: number
  reasons: string[]
}

export interface DiscoveryResult {
  query: DiscoveryQuery
  matches: DiscoveryMatch[]
  filtered: Array<{ entryId: string; name: string; capabilityId: string; relevance: number; reason: string }>
  /** Agents that matched the query but were rejected by admission — "what a naive registry would have routed to". */
  quarantined: Array<{ entryId: string; name: string; capabilityId: string; relevance: number; codes: string[] }>
}

function toMatch(c: Candidate, rank: number): DiscoveryMatch {
  const card = c.agent.card as AgentCard
  return {
    rank,
    entryId: c.agent.entryId,
    did: card.id,
    name: card.name,
    organization: card.organization,
    capabilityId: c.capability.id,
    capabilityName: c.capability.name,
    relevance: c.relevance,
    semantic: c.semantic,
    structural: c.structural,
    trust: c.agent.trust.score,
    tier: c.agent.trust.tier,
    costUsd: card.sla.costPerCallUsd,
    latencyMs: card.sla.p95LatencyMs,
    ratePerMin: card.sla.rateLimitPerMin,
    fit: round(c.fit, 4),
    reasons: [...c.reasons, `trust ${c.agent.trust.score.toFixed(2)} (${c.agent.trust.tier})`],
  }
}

/** Rank admitted agents for a natural-language and/or capability-id query, applying SLA / trust filters. */
export function discoverAgents(mesh: Mesh, query: DiscoveryQuery): DiscoveryResult {
  const minRelevance = query.minRelevance ?? 0.2
  const ranked = rankCandidates(mesh, query, minRelevance, mesh.agents)
  const matches: DiscoveryMatch[] = []
  const filtered: DiscoveryResult['filtered'] = []
  for (const c of ranked) {
    const card = c.agent.card as AgentCard
    let reason: string | null = null
    if (query.minTrust !== undefined && c.agent.trust.score < query.minTrust) reason = `trust ${c.agent.trust.score.toFixed(2)} < min ${query.minTrust.toFixed(2)}`
    else if (query.maxCostUsd !== undefined && card.sla.costPerCallUsd > query.maxCostUsd) reason = `cost $${card.sla.costPerCallUsd} > cap $${query.maxCostUsd}`
    else if (query.maxLatencyMs !== undefined && card.sla.p95LatencyMs > query.maxLatencyMs) reason = `p95 ${card.sla.p95LatencyMs}ms > cap ${query.maxLatencyMs}ms`
    else if (query.minRatePerMin !== undefined && card.sla.rateLimitPerMin < query.minRatePerMin) reason = `rate limit ${card.sla.rateLimitPerMin}/min < required ${query.minRatePerMin}/min`
    if (reason) filtered.push({ entryId: c.agent.entryId, name: card.name, capabilityId: c.capability.id, relevance: c.relevance, reason })
    else matches.push(toMatch(c, matches.length + 1))
  }
  const limit = query.limit ?? 8
  const shadow = rankCandidates(mesh, query, Math.max(minRelevance, 0.3), mesh.quarantined)
    .slice(0, 5)
    .map((c) => ({
      entryId: c.agent.entryId,
      name: c.agent.name,
      capabilityId: c.capability.id,
      relevance: c.relevance,
      codes: [...new Set(c.agent.findings.filter((f) => f.severity === 'error').map((f) => f.code))],
    }))
  return { query, matches: matches.slice(0, limit), filtered, quarantined: shadow }
}

// ════════════════════════════════════════════════════════════════════════════
// 7. Multi-hop delegation planning
// ════════════════════════════════════════════════════════════════════════════

export interface PlanConstraints {
  /** Minimum per-agent trust score. */
  minTrust: number
  /** Total USD budget across every call in the plan. */
  maxCostUsd: number
  /** Critical-path p95 latency budget (children are called in parallel). */
  maxLatencyMs: number
  /** Maximum delegation depth below the root agent. */
  maxHops: number
  /** Expected calls/minute — agents with a lower rate limit are skipped. */
  demandPerMin: number
}

export const DEFAULT_CONSTRAINTS: PlanConstraints = { minTrust: 0.5, maxCostUsd: 1.5, maxLatencyMs: 15000, maxHops: 5, demandPerMin: 10 }

export interface PlanNode {
  id: string
  entryId: string
  did: string
  name: string
  organization: string
  capabilityId: string
  requirement: string
  depth: number
  parentId: string | null
  relevance: number
  trust: number
  tier: TrustTier
  costUsd: number
  latencyMs: number
}

export interface PlanEdge {
  from: string
  to: string
  fromEntry: string
  toEntry: string
  capabilityId: string
}

export interface AgentEdge {
  from: string
  to: string
  capabilityId: string
  count: number
}

export interface PlanFailure {
  code: 'no-candidate' | 'unsatisfiable' | 'max-hops' | 'budget-exceeded' | 'latency-exceeded' | 'cycle'
  requirement: string
  path: string[]
  message: string
}

export interface SkippedCandidate {
  entryId: string
  name: string
  requirement: string
  reason: 'below-min-trust' | 'rate-limit' | 'cycle' | 'over-latency' | 'over-budget' | 'no-downstream'
  detail: string
}

export interface CycleAvoided {
  requirement: string
  candidate: string
  path: string[]
}

export interface DelegationPlan {
  ok: boolean
  goal: string
  constraints: PlanConstraints
  nodes: PlanNode[]
  edges: PlanEdge[]
  agentEdges: AgentEdge[]
  totalCostUsd: number
  criticalPathLatencyMs: number
  maxDepth: number
  /** Weakest-link trust along the plan. */
  chainTrust: number
  failures: PlanFailure[]
  skipped: SkippedCandidate[]
  cyclesAvoided: CycleAvoided[]
  alternativesExplored: number
}

/** Returns one cycle (as a closed path) if the directed graph has any, else null. */
export function detectCycle(edges: Array<{ from: string; to: string }>): string[] | null {
  const adjacency = new Map<string, string[]>()
  for (const e of edges) adjacency.set(e.from, [...(adjacency.get(e.from) ?? []), e.to])
  const state = new Map<string, 1 | 2>()
  const stack: string[] = []
  const visit = (node: string): string[] | null => {
    state.set(node, 1)
    stack.push(node)
    for (const next of adjacency.get(node) ?? []) {
      if (state.get(next) === 1) return [...stack.slice(stack.indexOf(next)), next]
      if (!state.has(next)) {
        const found = visit(next)
        if (found) return found
      }
    }
    stack.pop()
    state.set(node, 2)
    return null
  }
  for (const node of [...adjacency.keys()].sort()) if (!state.has(node)) {
    const found = visit(node)
    if (found) return found
  }
  return null
}

interface Alt {
  cand: Candidate
  children: Alt[]
  cost: number
  latency: number
  /** Sum of candidate fit over the subtree, and its node count — quality is the size-invariant mean. */
  sumFit: number
  nodes: number
  quality: number
}

const BRANCH_LIMIT = 4
const KEEP_BEST = 5
/** Capability-id matches are always tried first; pure semantic matches are a fallback and must clear this bar. */
const SEMANTIC_FALLBACK_MIN = 0.7

/** Best local fit first (the agent that best matches the sub-task), then the healthiest subtree, then cheapest. */
function altOrder(a: Alt, b: Alt): number {
  const df = b.cand.fit - a.cand.fit
  if (Math.abs(df) > 1e-9) return df
  const dq = b.quality - a.quality
  if (Math.abs(dq) > 1e-9) return dq
  return a.cost - b.cost || cmp(a.cand.agent.entryId, b.cand.agent.entryId)
}

function prune(alts: Alt[]): Alt[] {
  const sorted = [...alts].sort(altOrder)
  const keep = new Set(sorted.slice(0, KEEP_BEST))
  const cheapest = [...alts].sort((a, b) => a.cost - b.cost || altOrder(a, b))[0]
  const fastest = [...alts].sort((a, b) => a.latency - b.latency || altOrder(a, b))[0]
  if (cheapest) keep.add(cheapest)
  if (fastest) keep.add(fastest)
  return sorted.filter((a) => keep.has(a))
}

function product<T>(lists: T[][]): T[][] {
  return lists.reduce<T[][]>((acc, list) => acc.flatMap((prefix) => list.map((item) => [...prefix, item])), [[]])
}

/**
 * Plan a cycle-free multi-hop A2A delegation tree rooted at `goal` (a capability id).
 *
 * Each capability's `requires` list is a set of sub-tasks the agent subcontracts. The planner enumerates
 * trust/SLA-feasible candidates for every sub-task, never lets an agent appear twice on the same root-to-leaf
 * path (cycle-freedom), and picks the highest-quality combination that satisfies the cost, latency and hop budgets.
 */
export function planDelegation(mesh: Mesh, goal: string, constraints: PlanConstraints): DelegationPlan {
  const skipped = new Map<string, SkippedCandidate>()
  const cycles = new Map<string, CycleAvoided>()
  const failures = new Map<string, PlanFailure>()
  const memo = new Map<string, Alt[]>()
  const rankMemo = new Map<string, Candidate[]>()
  const nameOf = (entryId: string) => mesh.agents.find((a) => a.entryId === entryId)?.name ?? entryId
  let explored = 0

  const rank = (requirement: string): Candidate[] => {
    let ranked = rankMemo.get(requirement)
    if (!ranked) {
      ranked = rankCandidates(mesh, { capability: requirement }, 0.5, mesh.agents)
      rankMemo.set(requirement, ranked)
    }
    return ranked
  }
  const skip = (c: Candidate, requirement: string, reason: SkippedCandidate['reason'], detail: string) =>
    skipped.set(`${requirement}|${c.agent.entryId}|${reason}`, { entryId: c.agent.entryId, name: c.agent.name, requirement, reason, detail })
  const fail = (code: PlanFailure['code'], requirement: string, path: string[], message: string) =>
    failures.set(`${code}|${requirement}|${path.join('>')}`, { code, requirement, path: path.map(nameOf), message })

  function alternatives(requirement: string, path: string[]): Alt[] {
    const key = `${requirement}|${[...path].sort().join(',')}|${path.length}`
    const hit = memo.get(key)
    if (hit) return hit
    memo.set(key, [])
    if (path.length > constraints.maxHops) {
      fail('max-hops', requirement, path, `Delegation depth ${path.length} exceeds the ${constraints.maxHops}-hop limit while resolving "${requirement}".`)
      return []
    }
    const out: Alt[] = []
    let viable = 0
    const ranked = rank(requirement)
    const tiers = [ranked.filter((c) => c.structural > 0), ranked.filter((c) => c.structural === 0 && c.relevance >= SEMANTIC_FALLBACK_MIN)]
    for (const tier of tiers) {
      viable = 0
      for (const cand of tier) {
        const card = cand.agent.card as AgentCard
        const id = cand.agent.entryId
        if (path.includes(id)) {
          cycles.set(`${requirement}|${id}|${path.join('>')}`, {
            requirement,
            candidate: cand.agent.name,
            path: [...path.map(nameOf), cand.agent.name],
          })
          skip(cand, requirement, 'cycle', `Already on the delegation path (${[...path.map(nameOf), cand.agent.name].join(' → ')}).`)
          continue
        }
        if (cand.agent.trust.score < constraints.minTrust) {
          skip(cand, requirement, 'below-min-trust', `trust ${cand.agent.trust.score.toFixed(2)} < ${constraints.minTrust.toFixed(2)}`)
          continue
        }
        if (card.sla.rateLimitPerMin < constraints.demandPerMin) {
          skip(cand, requirement, 'rate-limit', `rate limit ${card.sla.rateLimitPerMin}/min < demand ${constraints.demandPerMin}/min`)
          continue
        }
        if (card.sla.p95LatencyMs > constraints.maxLatencyMs) {
          skip(cand, requirement, 'over-latency', `p95 ${card.sla.p95LatencyMs}ms > latency budget ${constraints.maxLatencyMs}ms`)
          continue
        }
        if (card.sla.costPerCallUsd > constraints.maxCostUsd) {
          skip(cand, requirement, 'over-budget', `$${card.sla.costPerCallUsd} per call > budget $${constraints.maxCostUsd}`)
          continue
        }
        if (viable >= BRANCH_LIMIT) break
        const childLists = cand.capability.requires.map((r) => alternatives(r, [...path, id]))
        const emptyIdx = childLists.findIndex((l) => l.length === 0)
        if (emptyIdx >= 0) {
          skip(cand, requirement, 'no-downstream', `cannot satisfy sub-task "${cand.capability.requires[emptyIdx]}"`)
          continue
        }
        viable++
        for (const combo of product(childLists)) {
          explored++
          const sumFit = cand.fit + combo.reduce((sum, c) => sum + c.sumFit, 0)
          const nodes = 1 + combo.reduce((sum, c) => sum + c.nodes, 0)
          out.push({
            cand,
            children: combo,
            cost: card.sla.costPerCallUsd + combo.reduce((sum, c) => sum + c.cost, 0),
            latency: card.sla.p95LatencyMs + combo.reduce((m, c) => Math.max(m, c.latency), 0),
            sumFit,
            nodes,
            quality: sumFit / nodes,
          })
        }
      }
      if (out.length > 0) break
    }
    if (out.length === 0) {
      const anyCycle = ranked.some((c) => path.includes(c.agent.entryId))
      fail(
        anyCycle && viable === 0 ? 'cycle' : ranked.length === 0 ? 'no-candidate' : 'unsatisfiable',
        requirement,
        path,
        ranked.length === 0
          ? `No admitted agent advertises a capability matching "${requirement}".`
          : `Every candidate for "${requirement}" was filtered out (trust, SLA, cycle or downstream failure).`,
      )
    }
    const pruned = prune(out)
    memo.set(key, pruned)
    return pruned
  }

  const empty = (extra: PlanFailure[] = []): DelegationPlan => ({
    ok: false,
    goal,
    constraints,
    nodes: [],
    edges: [],
    agentEdges: [],
    totalCostUsd: 0,
    criticalPathLatencyMs: 0,
    maxDepth: 0,
    chainTrust: 0,
    // a top-level budget/latency/cycle verdict supersedes the internal dead-ends explored on the way
    failures: extra.length ? extra : [...failures.values()],
    skipped: [...skipped.values()],
    cyclesAvoided: [...cycles.values()],
    alternativesExplored: explored,
  })

  const roots = alternatives(goal, [])
  if (roots.length === 0) return empty()
  const withinBudget = roots.filter((a) => a.cost <= constraints.maxCostUsd + 1e-9)
  if (withinBudget.length === 0) {
    const cheapest = [...roots].sort((a, b) => a.cost - b.cost)[0] as Alt
    return empty([
      { code: 'budget-exceeded', requirement: goal, path: [], message: `Cheapest feasible plan costs $${round(cheapest.cost, 4)} but the budget is $${constraints.maxCostUsd}.` },
    ])
  }
  const feasible = withinBudget.filter((a) => a.latency <= constraints.maxLatencyMs)
  if (feasible.length === 0) {
    const fastest = [...withinBudget].sort((a, b) => a.latency - b.latency)[0] as Alt
    return empty([
      { code: 'latency-exceeded', requirement: goal, path: [], message: `Fastest feasible plan has a ${fastest.latency}ms critical path but the budget is ${constraints.maxLatencyMs}ms.` },
    ])
  }
  const best = feasible[0] as Alt

  const nodes: PlanNode[] = []
  const edges: PlanEdge[] = []
  const flatten = (alt: Alt, parentId: string | null, depth: number, requirement: string) => {
    const card = alt.cand.agent.card as AgentCard
    const id = `n${nodes.length}`
    nodes.push({
      id,
      entryId: alt.cand.agent.entryId,
      did: card.id,
      name: card.name,
      organization: card.organization,
      capabilityId: alt.cand.capability.id,
      requirement,
      depth,
      parentId,
      relevance: alt.cand.relevance,
      trust: alt.cand.agent.trust.score,
      tier: alt.cand.agent.trust.tier,
      costUsd: card.sla.costPerCallUsd,
      latencyMs: card.sla.p95LatencyMs,
    })
    if (parentId) {
      const parent = nodes.find((n) => n.id === parentId) as PlanNode
      edges.push({ from: parentId, to: id, fromEntry: parent.entryId, toEntry: alt.cand.agent.entryId, capabilityId: alt.cand.capability.id })
    }
    alt.children.forEach((child, i) => flatten(child, id, depth + 1, alt.cand.capability.requires[i] as string))
  }
  flatten(best, null, 0, goal)

  const agentEdgeMap = new Map<string, AgentEdge>()
  for (const e of edges) {
    const k = `${e.fromEntry}|${e.toEntry}|${e.capabilityId}`
    const existing = agentEdgeMap.get(k)
    if (existing) existing.count++
    else agentEdgeMap.set(k, { from: e.fromEntry, to: e.toEntry, capabilityId: e.capabilityId, count: 1 })
  }
  const agentEdges = [...agentEdgeMap.values()]
  const cycle = detectCycle(agentEdges)
  if (cycle) {
    return empty([{ code: 'cycle', requirement: goal, path: cycle.map(nameOf), message: `Plan contains a delegation cycle: ${cycle.map(nameOf).join(' → ')}.` }])
  }

  return {
    ok: true,
    goal,
    constraints,
    nodes,
    edges,
    agentEdges,
    totalCostUsd: round(best.cost, 6),
    criticalPathLatencyMs: best.latency,
    maxDepth: Math.max(...nodes.map((n) => n.depth)),
    chainTrust: Math.min(...nodes.map((n) => n.trust)),
    failures: [],
    skipped: [...skipped.values()],
    cyclesAvoided: [...cycles.values()],
    alternativesExplored: explored,
  }
}

/** All *possible* delegation links implied by `requires` (for the topology's faint edges). */
export function potentialEdges(mesh: Mesh): AgentEdge[] {
  const out = new Map<string, AgentEdge>()
  for (const agent of mesh.agents) {
    for (const cap of (agent.card as AgentCard).capabilities) {
      for (const req of cap.requires) {
        const ranked = rankCandidates(mesh, { capability: req }, 0.5, mesh.agents).filter((c) => c.agent.entryId !== agent.entryId)
        const exact = ranked.filter((c) => c.structural > 0)
        const cands = (exact.length ? exact : ranked.filter((c) => c.relevance >= SEMANTIC_FALLBACK_MIN)).slice(0, 3)
        for (const c of cands) {
          const k = `${agent.entryId}|${c.agent.entryId}|${req}`
          if (!out.has(k)) out.set(k, { from: agent.entryId, to: c.agent.entryId, capabilityId: req, count: 1 })
        }
      }
    }
  }
  return [...out.values()]
}

// ════════════════════════════════════════════════════════════════════════════
// 8. Plan handshakes
// ════════════════════════════════════════════════════════════════════════════

/** Run the signed A2A handshake for the requester → root hop and every delegation edge in the plan. */
export function runHandshakes(mesh: Mesh, plan: DelegationPlan, registry: MeshRegistry, controllers: Record<string, string>): HandshakeResult[] {
  if (!plan.ok) return []
  const byEntry = new Map(mesh.agents.map((a) => [a.entryId, a]))
  const out: HandshakeResult[] = []
  const root = plan.nodes[0] as PlanNode
  const hop = (initiator: string, responderEntry: string, capability: string, fromEntry: string) => {
    const responder = byEntry.get(responderEntry) as AgentRecord
    out.push(
      performHandshake({
        initiator,
        responder,
        capability,
        nonce: deterministicNonce('a2a', registry.asOf, fromEntry, responderEntry, capability),
        didDocuments: registry.didDocuments,
        controllerSeed: controllers[responderEntry],
      }),
    )
  }
  hop(REQUESTER_DID, root.entryId, root.capabilityId, 'requester')
  for (const e of plan.agentEdges) hop((byEntry.get(e.from) as AgentRecord).did as string, e.to, e.capabilityId, e.from)
  return out
}

// ════════════════════════════════════════════════════════════════════════════
// 9. End-to-end run + protocol trace export
// ════════════════════════════════════════════════════════════════════════════

export interface MeshInput {
  registry: MeshRegistry
  controllers: Record<string, string>
  enforce: boolean
  query: DiscoveryQuery
  goal: string
  constraints: PlanConstraints
}

export interface MeshRun {
  input: MeshInput
  admission: AdmissionReport
  mesh: Mesh
  discovery: DiscoveryResult
  plan: DelegationPlan
  handshakes: HandshakeResult[]
}

export function runMesh(input: MeshInput): MeshRun {
  const admission = admitRegistry(input.registry, { controllers: input.controllers, enforce: input.enforce })
  const mesh = buildMesh(admission)
  const discovery = discoverAgents(mesh, { ...input.query, minTrust: input.query.minTrust ?? input.constraints.minTrust })
  const plan = planDelegation(mesh, input.goal, input.constraints)
  const handshakes = runHandshakes(mesh, plan, input.registry, input.controllers)
  return { input, admission, mesh, discovery, plan, handshakes }
}

export type TraceStatus = 'ok' | 'warn' | 'reject' | 'info'

export interface TraceEvent {
  seq: number
  phase: 'ingest' | 'identity' | 'proof' | 'attestation' | 'admission' | 'trust' | 'discovery' | 'plan' | 'handshake' | 'summary'
  type: string
  subject: string
  status: TraceStatus
  message: string
  data?: Record<string, unknown>
}

export interface ProtocolTrace {
  format: 'nandamesh.trace/v1'
  scenario: { id: string; title: string }
  generatedAt: string
  enforce: boolean
  query: DiscoveryQuery
  goal: string
  constraints: PlanConstraints
  summary: {
    entries: number
    admitted: number
    rejected: number
    planOk: boolean
    planCostUsd: number
    planLatencyMs: number
    planHops: number
    chainTrust: number
    handshakesOk: number
    handshakesFailed: number
    /** Plan calls routed to agents the strict pipeline would have rejected (only non-zero when enforcement is OFF). */
    spoofedHops: number
    rejectionCodes: Record<string, number>
  }
  events: TraceEvent[]
  digest: string
}

export function errorCodes(record: AgentRecord): string[] {
  return [...new Set(record.findings.filter((f) => f.severity === 'error').map((f) => f.code))]
}

export function buildTrace(run: MeshRun, meta: { id: string; title: string }): ProtocolTrace {
  const events: TraceEvent[] = []
  const emit = (e: Omit<TraceEvent, 'seq'>) => events.push({ seq: events.length + 1, ...e })
  const { admission, discovery, plan, handshakes } = run

  for (const r of admission.records) {
    const subject = r.did ?? r.entryId
    const v = r.verification
    const schemaErrors = v.status === 'invalid' ? v.findings.filter((f) => f.severity === 'error') : []
    emit({
      phase: 'ingest',
      type: 'registry.ingest',
      subject,
      status: v.status === 'invalid' ? 'reject' : 'ok',
      message: v.status === 'invalid' ? `Entry "${r.entryId}" failed schema validation (${schemaErrors.length} error${schemaErrors.length === 1 ? '' : 's'}).` : `Entry "${r.entryId}" ingested — "${r.name}" by ${r.organization}.`,
      data: { entryId: r.entryId, errors: schemaErrors.map((f) => ({ code: f.code, path: f.path })) },
    })
    for (const c of r.checks) {
      if (c.id === 'schema') continue
      const phase: TraceEvent['phase'] =
        c.id === 'did-syntax' || c.id === 'did-resolve' ? 'identity' : c.id === 'lookalike' || c.id === 'handshake' || c.id === 'uniqueness' ? 'admission' : 'proof'
      emit({
        phase,
        type: `check.${c.id}`,
        subject,
        status: c.status === 'pass' ? 'ok' : c.status === 'warn' ? 'warn' : c.status === 'fail' ? 'reject' : 'info',
        message: `${c.label}: ${c.detail}`,
        data: { entryId: r.entryId, status: c.status },
      })
    }
    for (const a of r.attestations) {
      emit({
        phase: 'attestation',
        type: 'attestation.verify',
        subject,
        status: a.valid ? 'ok' : 'warn',
        message: `${a.attestation.claim} from ${a.attestation.issuer} — ${a.valid ? 'valid' : `ignored (${a.reason})`}.`,
        data: { entryId: r.entryId, claim: a.attestation.claim, issuer: a.attestation.issuer, reason: a.reason },
      })
    }
    const codes = errorCodes(r)
    emit({
      phase: 'admission',
      type: 'admission.decision',
      subject,
      status: r.status === 'admitted' ? (r.wouldReject ? 'warn' : 'ok') : 'reject',
      message:
        r.status === 'rejected'
          ? `REJECTED "${r.name}" (${r.entryId}): ${codes.join(', ')}.`
          : r.wouldReject
            ? `ADMITTED WITHOUT VERIFICATION "${r.name}" (${r.entryId}) — strict mode would reject: ${codes.join(', ')}.`
            : `ADMITTED "${r.name}" (${r.entryId}).`,
      data: { entryId: r.entryId, status: r.status, wouldReject: r.wouldReject, codes },
    })
    if (r.status === 'admitted') {
      emit({
        phase: 'trust',
        type: 'trust.score',
        subject,
        status: r.trust.tier === 'trusted' ? 'ok' : r.trust.tier === 'provisional' ? 'info' : 'warn',
        message: `Trust ${r.trust.score.toFixed(2)} → ${r.trust.tier}.`,
        data: { entryId: r.entryId, score: r.trust.score, tier: r.trust.tier, components: r.trust.components },
      })
    }
  }

  emit({
    phase: 'discovery',
    type: 'discovery.query',
    subject: INDEX_DID,
    status: 'info',
    message: `Discovery for ${discovery.query.text ? `"${discovery.query.text}"` : discovery.query.capability ?? '(none)'} → ${discovery.matches.length} match(es), ${discovery.filtered.length} filtered.`,
    data: { query: discovery.query as unknown as Record<string, unknown> },
  })
  for (const m of discovery.matches) {
    emit({
      phase: 'discovery',
      type: 'discovery.match',
      subject: m.did,
      status: 'ok',
      message: `#${m.rank} ${m.name} · ${m.capabilityId} · relevance ${m.relevance.toFixed(2)} · trust ${m.trust.toFixed(2)} · $${m.costUsd}/call.`,
      data: { entryId: m.entryId, relevance: m.relevance, trust: m.trust, fit: m.fit, reasons: m.reasons },
    })
  }
  for (const f of discovery.filtered) {
    emit({ phase: 'discovery', type: 'discovery.filtered', subject: f.entryId, status: 'warn', message: `${f.name} · ${f.capabilityId} filtered — ${f.reason}.`, data: { relevance: f.relevance } })
  }
  for (const q of discovery.quarantined) {
    emit({
      phase: 'discovery',
      type: 'discovery.quarantined',
      subject: q.entryId,
      status: 'reject',
      message: `${q.name} · ${q.capabilityId} matched (relevance ${q.relevance.toFixed(2)}) but is QUARANTINED: ${q.codes.join(', ')}.`,
      data: { relevance: q.relevance, codes: q.codes },
    })
  }

  for (const c of plan.cyclesAvoided) {
    emit({ phase: 'plan', type: 'plan.cycle-avoided', subject: c.candidate, status: 'warn', message: `Cycle avoided for "${c.requirement}": ${c.path.join(' → ')}.`, data: { path: c.path } })
  }
  for (const s of plan.skipped.filter((x) => x.reason !== 'cycle')) {
    emit({ phase: 'plan', type: 'plan.skip', subject: s.entryId, status: 'info', message: `Skipped ${s.name} for "${s.requirement}": ${s.reason} (${s.detail}).`, data: { reason: s.reason } })
  }
  if (plan.ok) {
    for (const n of plan.nodes) {
      emit({
        phase: 'plan',
        type: 'plan.node',
        subject: n.did,
        status: 'ok',
        message: `${'  '.repeat(n.depth)}${n.depth === 0 ? 'ROOT' : `hop ${n.depth}`} ${n.name} · ${n.capabilityId} · $${n.costUsd} · ${n.latencyMs}ms · trust ${n.trust.toFixed(2)}.`,
        data: { id: n.id, parentId: n.parentId, depth: n.depth, requirement: n.requirement },
      })
    }
    emit({
      phase: 'plan',
      type: 'plan.result',
      subject: plan.goal,
      status: 'ok',
      message: `Plan OK: ${plan.nodes.length} calls, ${plan.maxDepth} hop(s), $${plan.totalCostUsd.toFixed(4)}, critical path ${plan.criticalPathLatencyMs}ms, chain trust ${plan.chainTrust.toFixed(2)}.`,
      data: { cost: plan.totalCostUsd, latency: plan.criticalPathLatencyMs, hops: plan.maxDepth },
    })
  } else {
    for (const f of plan.failures) emit({ phase: 'plan', type: 'plan.failure', subject: f.requirement, status: 'reject', message: f.message, data: { code: f.code, path: f.path } })
    emit({ phase: 'plan', type: 'plan.result', subject: plan.goal, status: 'reject', message: `No feasible delegation plan for "${plan.goal}".` })
  }

  for (const h of handshakes) {
    emit({
      phase: 'handshake',
      type: 'a2a.handshake',
      subject: h.responder,
      status: h.ok ? 'ok' : 'reject',
      message: `${h.initiator} → ${h.responder} · ${h.capability} · ${h.ok ? `session ${h.sessionId}` : `ABORT (${h.failure})`}.`,
      data: { nonce: h.nonce, messages: h.messages.map((m) => ({ step: m.step, type: m.type, summary: m.summary })) },
    })
  }

  const rejectionCodes: Record<string, number> = {}
  for (const r of admission.records.filter((x) => x.wouldReject)) {
    for (const code of errorCodes(r)) rejectionCodes[code] = (rejectionCodes[code] ?? 0) + 1
  }
  const summary: ProtocolTrace['summary'] = {
    entries: admission.records.length,
    admitted: admission.admitted.length,
    rejected: admission.rejected.length,
    planOk: plan.ok,
    planCostUsd: plan.totalCostUsd,
    planLatencyMs: plan.criticalPathLatencyMs,
    planHops: plan.maxDepth,
    chainTrust: plan.chainTrust,
    handshakesOk: handshakes.filter((h) => h.ok).length,
    handshakesFailed: handshakes.filter((h) => !h.ok).length,
    spoofedHops: plan.nodes.filter((n) => admission.records.find((r) => r.entryId === n.entryId)?.wouldReject).length,
    rejectionCodes: Object.fromEntries(Object.entries(rejectionCodes).sort(([a], [b]) => cmp(a, b))),
  }
  emit({
    phase: 'summary',
    type: 'trace.summary',
    subject: meta.id,
    status: plan.ok ? 'ok' : 'warn',
    message: `${summary.admitted}/${summary.entries} admitted, ${summary.rejected} rejected; plan ${plan.ok ? 'OK' : 'FAILED'}; ${summary.handshakesOk} handshake(s) verified.`,
  })

  const body = {
    format: 'nandamesh.trace/v1' as const,
    scenario: { id: meta.id, title: meta.title },
    generatedAt: admission.asOf,
    enforce: admission.enforce,
    query: run.input.query,
    goal: run.input.goal,
    constraints: run.input.constraints,
    summary,
    events,
  }
  return { ...body, digest: sha256Hex(canonicalize(body)) }
}

export function traceToJson(trace: ProtocolTrace): string {
  return `${JSON.stringify(trace, null, 2)}\n`
}

const md = (s: string | number): string => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ')
const ICON: Record<TraceStatus, string> = { ok: '✅', warn: '⚠️', reject: '⛔', info: 'ℹ️' }

export function traceToMarkdown(trace: ProtocolTrace, run?: MeshRun): string {
  const s = trace.summary
  const lines: string[] = []
  lines.push(`# NandaMesh Protocol Trace — ${trace.scenario.title}`, '')
  lines.push(`- **Scenario:** \`${trace.scenario.id}\``)
  lines.push(`- **As of:** ${trace.generatedAt}`)
  lines.push(`- **Signature enforcement:** ${trace.enforce ? 'ON' : '**OFF (unsafe trust-on-first-use)**'}`)
  lines.push(`- **Goal capability:** \`${trace.goal}\``)
  lines.push(`- **Discovery query:** ${trace.query.text ? `"${trace.query.text}"` : trace.query.capability ? `\`${trace.query.capability}\`` : '—'}`)
  lines.push(`- **Constraints:** min trust ${trace.constraints.minTrust}, budget $${trace.constraints.maxCostUsd}, latency ≤ ${trace.constraints.maxLatencyMs} ms, ≤ ${trace.constraints.maxHops} hops, demand ${trace.constraints.demandPerMin}/min`)
  lines.push(`- **Trace digest (SHA-256):** \`${trace.digest}\``, '')
  lines.push('## Summary', '')
  lines.push('| Metric | Value |', '| --- | --- |')
  lines.push(`| Registry entries | ${s.entries} |`, `| Admitted / rejected | ${s.admitted} / ${s.rejected} |`)
  lines.push(`| Delegation plan | ${s.planOk ? `OK — ${s.planHops} hop(s), $${s.planCostUsd.toFixed(4)}, ${s.planLatencyMs} ms critical path, chain trust ${s.chainTrust.toFixed(2)}` : 'FAILED'} |`)
  lines.push(`| A2A handshakes | ${s.handshakesOk} verified, ${s.handshakesFailed} failed |`)
  if (!trace.enforce) lines.push(`| ⚠️ Spoofed hops on route | ${s.spoofedHops} |`)
  lines.push(`| Rejection codes | ${Object.keys(s.rejectionCodes).length ? Object.entries(s.rejectionCodes).map(([k, v]) => `\`${k}\`×${v}`).join(', ') : 'none'} |`, '')

  if (run) {
    lines.push('## Admission decisions', '')
    lines.push('| Entry | DID | Decision | Trust | Reasons |', '| --- | --- | --- | --- | --- |')
    for (const r of run.admission.records) {
      const codes = errorCodes(r)
      lines.push(`| ${md(r.entryId)} | \`${md(r.did ?? '—')}\` | ${r.status === 'admitted' ? (r.wouldReject ? '⚠️ admitted (unverified)' : '✅ admitted') : '⛔ rejected'} | ${r.status === 'admitted' ? `${r.trust.score.toFixed(2)} (${r.trust.tier})` : '—'} | ${codes.length ? codes.map((c) => `\`${c}\``).join(', ') : '—'} |`)
    }
    lines.push('')
    if (run.plan.ok) {
      lines.push('## Delegation plan', '')
      for (const n of run.plan.nodes) {
        lines.push(`${'  '.repeat(n.depth)}- **${md(n.name)}** · \`${n.capabilityId}\` · $${n.costUsd} · ${n.latencyMs} ms · trust ${n.trust.toFixed(2)} _(${n.tier})_`)
      }
      lines.push('')
    }
    if (run.handshakes.length) {
      lines.push('## A2A trust handshakes', '')
      lines.push('| Initiator | Responder | Capability | Result | Session |', '| --- | --- | --- | --- | --- |')
      for (const h of run.handshakes) {
        lines.push(`| \`${md(h.initiator)}\` | \`${md(h.responder)}\` | \`${md(h.capability)}\` | ${h.ok ? '✅ verified' : `⛔ ${h.failure}`} | ${h.sessionId ? `\`${h.sessionId}\`` : '—'} |`)
      }
      lines.push('')
    }
  }

  lines.push('## Event log', '')
  lines.push('| # | Phase | Type | Subject | Status | Message |', '| --- | --- | --- | --- | --- | --- |')
  for (const e of trace.events) {
    lines.push(`| ${e.seq} | ${e.phase} | \`${e.type}\` | ${md(e.subject)} | ${ICON[e.status]} ${e.status} | ${md(e.message.trim())} |`)
  }
  lines.push('', '---', '_Generated by NandaMesh — deterministic, offline, zero external APIs._', '')
  return lines.join('\n')
}
