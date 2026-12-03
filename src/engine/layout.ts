/**
 * Deterministic orbital layout for the Open Agentic Web Discovery Topology.
 *
 *   centre      NANDA index / registry hub
 *   inner ring  admitted agents, clustered into angular sectors per organisation
 *   outer ring  quarantined (rejected) cards, pinned next to the identity they claim
 *
 * Pure function of its input: same cards ⇒ same coordinates.
 */

export interface LayoutInput {
  entryId: string
  organization: string
  status: 'admitted' | 'rejected'
  did: string | null
}

export interface LayoutNode {
  entryId: string
  x: number
  y: number
  angle: number
  ring: 'inner' | 'outer'
  orgIndex: number
}

export interface OrgArc {
  organization: string
  index: number
  startAngle: number
  endAngle: number
  midAngle: number
  count: number
}

export interface TopologyLayout {
  width: number
  height: number
  cx: number
  cy: number
  rxInner: number
  ryInner: number
  rxOuter: number
  ryOuter: number
  nodes: Record<string, LayoutNode>
  orgs: OrgArc[]
}

const TAU = Math.PI * 2
const START = -Math.PI / 2 - 0.35
const GROUP_GAP = 0.2
const MIN_OUTER_GAP = 0.36

const norm = (a: number): number => ((a % TAU) + TAU) % TAU

export function layoutTopology(items: LayoutInput[], width = 1000, height = 740): TopologyLayout {
  const cx = width / 2
  const cy = height / 2
  const rxInner = 285
  const ryInner = 205
  const rxOuter = 440
  const ryOuter = 300

  const admitted = items.filter((i) => i.status === 'admitted')
  const rejected = items.filter((i) => i.status === 'rejected')

  // organisations are sectors of the inner ring (alphabetical → stable)
  const orgNames = [...new Set(admitted.map((i) => i.organization))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  const totalWeight = admitted.length || 1
  const usable = TAU - GROUP_GAP * Math.max(1, orgNames.length)
  const orgs: OrgArc[] = []
  const nodes: Record<string, LayoutNode> = {}
  const angleOfEntry = new Map<string, number>()
  const angleOfDid = new Map<string, number>()
  const angleOfOrg = new Map<string, number>()

  let cursor = START
  orgNames.forEach((organization, index) => {
    const members = admitted.filter((i) => i.organization === organization).sort((a, b) => (a.entryId < b.entryId ? -1 : 1))
    const span = (members.length / totalWeight) * usable
    members.forEach((m, k) => {
      const angle = cursor + span * ((k + 0.5) / members.length)
      angleOfEntry.set(m.entryId, angle)
      if (m.did && !angleOfDid.has(m.did)) angleOfDid.set(m.did, angle)
      nodes[m.entryId] = {
        entryId: m.entryId,
        angle,
        ring: 'inner',
        orgIndex: index,
        x: cx + rxInner * Math.cos(angle),
        y: cy + ryInner * Math.sin(angle),
      }
    })
    orgs.push({ organization, index, startAngle: cursor, endAngle: cursor + span, midAngle: cursor + span / 2, count: members.length })
    angleOfOrg.set(organization, cursor + span / 2)
    cursor += span + GROUP_GAP
  })

  // quarantined cards: prefer the angle of the identity / organisation they claim
  const sortedRejected = [...rejected].sort((a, b) => (a.entryId < b.entryId ? -1 : 1))
  const preferred = sortedRejected.map((r, i) => {
    const byDid = r.did ? angleOfDid.get(r.did) : undefined
    const hit = byDid ?? angleOfOrg.get(r.organization)
    return hit !== undefined ? hit : START + TAU * ((i + 0.5) / Math.max(1, sortedRejected.length)) + Math.PI / 5
  })
  const outer = sortedRejected.map((r, i) => ({ r, angle: preferred[i] as number }))
  // circular relaxation so labels never collide
  for (let iter = 0; iter < 200 && outer.length > 1; iter++) {
    outer.sort((a, b) => norm(a.angle) - norm(b.angle) || (a.r.entryId < b.r.entryId ? -1 : 1))
    let moved = false
    for (let i = 0; i < outer.length; i++) {
      const a = outer[i] as (typeof outer)[number]
      const b = outer[(i + 1) % outer.length] as (typeof outer)[number]
      const gap = i === outer.length - 1 ? norm(b.angle) + TAU - norm(a.angle) : norm(b.angle) - norm(a.angle)
      if (gap < MIN_OUTER_GAP - 1e-6) {
        const push = (MIN_OUTER_GAP - gap) / 2
        a.angle -= push
        b.angle += push
        moved = true
      }
    }
    if (!moved) break
  }
  outer.forEach(({ r, angle }) => {
    const a = norm(angle + Math.PI) - Math.PI
    nodes[r.entryId] = {
      entryId: r.entryId,
      angle: a,
      ring: 'outer',
      orgIndex: -1,
      x: cx + rxOuter * Math.cos(a),
      y: cy + ryOuter * Math.sin(a),
    }
  })

  return { width, height, cx, cy, rxInner, ryInner, rxOuter, ryOuter, nodes, orgs }
}
