import { describe, expect, it } from 'vitest'
import type { IncidentRow } from '../api'
import { kpis, pipeline } from '../lib/derive'

const states = (p: ReturnType<typeof pipeline>) => p.map((s) => `${s.key}:${s.state}`).join(' ')

describe('pipeline', () => {
  it('running with no steps yet: detection is active', () => {
    expect(states(pipeline('running', false, 0))).toBe(
      'detect:active investigate:todo verdict:todo approve:todo closed:todo',
    )
  })
  it('running with steps: investigating', () => {
    expect(states(pipeline('running', false, 3))).toBe(
      'detect:done investigate:active verdict:todo approve:todo closed:todo',
    )
  })
  it('awaiting approval: waiting on the human', () => {
    expect(states(pipeline('awaiting_approval', true, 8))).toBe(
      'detect:done investigate:done verdict:done approve:active closed:todo',
    )
  })
  it('closed: everything done', () => {
    expect(states(pipeline('closed', true, 8))).toBe(
      'detect:done investigate:done verdict:done approve:done closed:done',
    )
  })
  it('failed before a verdict marks investigation failed', () => {
    expect(states(pipeline('failed', false, 2))).toBe(
      'detect:done investigate:failed verdict:todo approve:todo closed:todo',
    )
  })
})

describe('kpis', () => {
  const row = (status: IncidentRow['status'], severity: IncidentRow['severity'] = null): IncidentRow => ({
    id: Math.random().toString(36), dataset_id: 'D', status, alerts: 1, severity, tactic_id: null, created: '',
  })
  it('counts by status and severity', () => {
    const k = kpis([
      row('running'), row('closing'), row('awaiting_approval', 'critical'),
      row('awaiting_approval', 'low'), row('closed', 'high'), row('failed'),
    ])
    expect(k).toEqual({ total: 6, active: 2, awaiting: 2, severe: 2, closed: 1 })
  })
})

describe('timeAgo', () => {
  const now = Date.parse('2026-12-12T12:00:00Z')
  it('formats seconds, minutes, hours, days', async () => {
    const { timeAgo } = await import('../lib/derive')
    expect(timeAgo('2026-12-12T11:59:30Z', now)).toBe('30s ago')
    expect(timeAgo('2026-12-12T11:55:00Z', now)).toBe('5m ago')
    expect(timeAgo('2026-12-12T09:00:00Z', now)).toBe('3h ago')
    expect(timeAgo('2026-12-10T12:00:00Z', now)).toBe('2d ago')
  })
})
