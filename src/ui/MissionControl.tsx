import type { PlanConstraints } from '../engine/agentWeb'
import type { Preset } from '../data/presets'
import { ms, usd } from '../lib/format'
import { Icon, Panel, Slider, Switch } from './primitives'

interface Props {
  preset: Preset
  enforce: boolean
  onEnforce: (v: boolean) => void
  query: string
  onQuery: (v: string) => void
  goal: string
  onGoal: (v: string) => void
  goals: string[]
  constraints: PlanConstraints
  onConstraints: (c: PlanConstraints) => void
  showPotential: boolean
  onShowPotential: (v: boolean) => void
  customCount: number
  onResetCustom: () => void
  onResetAll: () => void
}

export function MissionControl({ preset, enforce, onEnforce, query, onQuery, goal, onGoal, goals, constraints, onConstraints, showPotential, onShowPotential, customCount, onResetCustom, onResetAll }: Props) {
  const set = <K extends keyof PlanConstraints>(key: K, value: PlanConstraints[K]) => onConstraints({ ...constraints, [key]: value })
  return (
    <div className="col">
      <Panel title={preset.title} kicker="Scenario brief" className="brief">
        <p className="lede">{preset.blurb}</p>
        <div className="threat">
          <span className="threat-ic"><Icon name="shield" size={13} /></span>
          <p>
            <b>Threat model.</b> {preset.threat}
          </p>
        </div>
        <ul className="lookfor">
          {preset.lookFor.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </Panel>

      <Panel
        title="Mission control"
        kicker="Discovery · planning"
        actions={
          <button className="btn ghost sm" onClick={onResetAll} title="Reset query, goal and constraints to the scenario defaults">
            Reset
          </button>
        }
      >
        <Switch
          checked={enforce}
          onChange={onEnforce}
          danger={!enforce}
          label="Signature enforcement"
          hint={enforce ? 'Cards must prove did:web identity, key control and origin.' : 'UNSAFE · registry trusts any schema-valid card (trust-on-first-use).'}
        />

        <label className="field">
          <span className="field-l">Discovery query</span>
          <input type="text" value={query} onChange={(e) => onQuery(e.target.value)} placeholder="e.g. book a flight to Lisbon" spellCheck={false} />
        </label>

        <label className="field">
          <span className="field-l">Delegation goal (root capability)</span>
          <select value={goal} onChange={(e) => onGoal(e.target.value)}>
            {goals.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
            {!goals.includes(goal) ? <option value={goal}>{goal} (unavailable)</option> : null}
          </select>
        </label>

        <div className="sliders">
          <Slider label="Min trust" value={constraints.minTrust} min={0} max={0.95} step={0.05} display={constraints.minTrust.toFixed(2)} onChange={(v) => set('minTrust', v)} />
          <Slider label="Budget" value={constraints.maxCostUsd} min={0.05} max={3} step={0.05} display={usd(constraints.maxCostUsd)} onChange={(v) => set('maxCostUsd', v)} />
          <Slider label="Latency budget" value={constraints.maxLatencyMs} min={1000} max={30000} step={500} display={ms(constraints.maxLatencyMs)} onChange={(v) => set('maxLatencyMs', v)} />
          <Slider label="Max hops" value={constraints.maxHops} min={1} max={6} step={1} display={`${constraints.maxHops}`} onChange={(v) => set('maxHops', v)} />
          <Slider label="Demand" value={constraints.demandPerMin} min={1} max={500} step={1} display={`${constraints.demandPerMin}/min`} onChange={(v) => set('demandPerMin', v)} />
        </div>

        <label className="check-line">
          <input type="checkbox" checked={showPotential} onChange={(e) => onShowPotential(e.target.checked)} />
          <span>Show potential delegation links</span>
        </label>

        {customCount > 0 ? (
          <div className="custom-note">
            <span>
              <b>{customCount}</b> custom card{customCount === 1 ? '' : 's'} submitted
            </span>
            <button className="btn ghost sm" onClick={onResetCustom}>
              Remove
            </button>
          </div>
        ) : null}
      </Panel>
    </div>
  )
}
