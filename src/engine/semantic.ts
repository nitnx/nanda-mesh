/**
 * Deterministic "semantic" matching for capability discovery.
 *
 * No embeddings API and no network: capability text is reduced to *concepts*
 * through a small built-in ontology (synonym clusters over stemmed tokens), then
 * compared with TF-IDF weighted cosine similarity. Identical inputs always give
 * identical scores, which keeps routing decisions reproducible and testable.
 */

const STOPWORDS = new Set(
  (
    'a an the and or of to for from in on at by with without into onto over under as is are be been being it its ' +
    'this that these those i you we they me my our your their can could should would will shall may might do does ' +
    'did done need needs want wants please get give make use using via per any all some each every more most ' +
    'across between within also then than so such not no yes up out about'
  ).split(' '),
)

/** Cheap, deterministic suffix stemmer. Correctness is irrelevant — consistency is. */
export function stem(word: string): string {
  if (word.length <= 3) return word
  const rules: Array<[RegExp, string]> = [
    [/ations?$/, 'ate'],
    [/ies$/, 'y'],
    [/ied$/, 'y'],
    [/ings?$/, ''],
    [/ers?$/, ''],
    [/ed$/, ''],
    [/es$/, ''],
    [/s$/, ''],
  ]
  for (const [pattern, replacement] of rules) {
    if (pattern.test(word)) {
      const next = word.replace(pattern, replacement)
      if (next.length >= 3) return next
    }
  }
  return word
}

export function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .split(' ')
    .filter((t) => t.length >= 2 && !STOPWORDS.has(t))
}

/** Concept clusters. A word may belong to several clusters. */
const CONCEPT_GROUPS: Record<string, string[]> = {
  flight: ['flight', 'flights', 'airfare', 'airline', 'airlines', 'fly', 'flying', 'plane', 'aircraft', 'airport', 'air', 'fare', 'fares'],
  book: ['book', 'booking', 'bookings', 'reserve', 'reservation', 'reservations', 'purchase', 'buy', 'order', 'ticket', 'tickets', 'ticketing'],
  lodging: ['hotel', 'hotels', 'lodging', 'accommodation', 'stay', 'room', 'rooms', 'resort', 'hostel'],
  visa: ['visa', 'visas', 'immigration', 'entry', 'permit', 'consulate', 'embassy', 'border', 'passport', 'eligibility'],
  payment: ['payment', 'payments', 'pay', 'charge', 'billing', 'checkout', 'settle', 'settlement', 'invoice', 'refund', 'capture', 'wallet'],
  identity: ['identity', 'identify', 'identification', 'kyc', 'passport', 'verify', 'verification', 'authenticate', 'authentication', 'liveness', 'credential'],
  trip: ['trip', 'travel', 'itinerary', 'journey', 'voyage', 'tour', 'plan', 'planning', 'traveller', 'traveler'],
  customs: ['customs', 'duty', 'duties', 'tariff', 'tariffs', 'import', 'imports', 'export', 'clearance', 'clear', 'declaration', 'broker', 'brokerage'],
  classify: ['classify', 'classification', 'classifier', 'hs', 'harmonized', 'harmonised', 'tariff', 'code', 'codes', 'taxonomy'],
  sanctions: ['sanction', 'sanctions', 'screen', 'screening', 'watchlist', 'aml', 'compliance', 'embargo'],
  freight: ['freight', 'shipping', 'shipment', 'cargo', 'container', 'forwarder', 'logistics', 'logistic', 'haulage'],
  port: ['port', 'harbor', 'harbour', 'terminal', 'berth', 'slot', 'dock', 'quay'],
  entity: ['entity', 'entities', 'company', 'companies', 'organization', 'organisation', 'lei', 'counterparty', 'consignee', 'beneficiary'],
  resolve: ['resolve', 'resolution', 'lookup', 'registry', 'disambiguate'],
  weather: ['weather', 'forecast', 'climate', 'temperature', 'rain'],
  currency: ['currency', 'fx', 'exchange', 'convert', 'conversion', 'forex'],
  search: ['search', 'find', 'discover', 'discovery', 'query', 'browse'],
  calculate: ['calculate', 'calculation', 'compute', 'estimate', 'quote', 'pricing', 'price'],
}

const WORD_TO_CONCEPTS: Map<string, string[]> = (() => {
  const map = new Map<string, string[]>()
  for (const [concept, words] of Object.entries(CONCEPT_GROUPS)) {
    for (const word of words) {
      const key = stem(word)
      const list = map.get(key) ?? []
      if (!list.includes(concept)) list.push(concept)
      map.set(key, list)
    }
  }
  return map
})()

/** Map free text to concept ids. Unknown words become their own `~stem` dimension. */
export function conceptsOf(text: string): string[] {
  const out: string[] = []
  for (const token of tokenize(text)) {
    const key = stem(token)
    const concepts = WORD_TO_CONCEPTS.get(key)
    if (concepts) out.push(...concepts)
    else out.push(`~${key}`)
  }
  return out
}

export interface SemanticField {
  text: string
  weight: number
}

export interface SemanticDoc {
  key: string
  fields: SemanticField[]
}

type Vector = Map<string, number>

export class SemanticIndex {
  private readonly tf = new Map<string, Vector>()
  private readonly idf = new Map<string, number>()
  private readonly norm = new Map<string, number>()

  constructor(docs: SemanticDoc[]) {
    const df = new Map<string, number>()
    for (const doc of docs) {
      const vec: Vector = new Map()
      for (const field of doc.fields) {
        for (const concept of conceptsOf(field.text)) vec.set(concept, (vec.get(concept) ?? 0) + field.weight)
      }
      this.tf.set(doc.key, vec)
      for (const concept of vec.keys()) df.set(concept, (df.get(concept) ?? 0) + 1)
    }
    const n = Math.max(1, docs.length)
    for (const [concept, count] of df) this.idf.set(concept, Math.log(1 + n / count))
    for (const [key, vec] of this.tf) {
      let sum = 0
      for (const [concept, weight] of vec) {
        const w = weight * (this.idf.get(concept) as number)
        sum += w * w
      }
      this.norm.set(key, Math.sqrt(sum))
    }
  }

  private queryVector(query: string): Vector {
    const q: Vector = new Map()
    for (const concept of conceptsOf(query)) {
      if (this.idf.has(concept)) q.set(concept, (q.get(concept) ?? 0) + 1)
    }
    return q
  }

  /** Cosine similarity in [0, 1] for every indexed document. Words unknown to the corpus are ignored. */
  score(query: string): Map<string, number> {
    const q = this.queryVector(query)
    let qNorm = 0
    for (const [concept, weight] of q) {
      const w = weight * (this.idf.get(concept) as number)
      qNorm += w * w
    }
    qNorm = Math.sqrt(qNorm)
    const out = new Map<string, number>()
    for (const [key, vec] of this.tf) {
      let dot = 0
      for (const [concept, qWeight] of q) {
        const dWeight = vec.get(concept)
        if (dWeight) {
          const idf = this.idf.get(concept) as number
          dot += qWeight * idf * dWeight * idf
        }
      }
      const denom = qNorm * (this.norm.get(key) as number)
      out.set(key, denom > 0 ? Math.min(1, dot / denom) : 0)
    }
    return out
  }

  /** Human-readable list of the concepts a query shares with a document. */
  sharedConcepts(query: string, key: string): string[] {
    const vec = this.tf.get(key)
    if (!vec) return []
    const shared = new Set<string>()
    for (const concept of conceptsOf(query)) if (vec.has(concept)) shared.add(concept.replace(/^~/, ''))
    return [...shared].sort()
  }
}
