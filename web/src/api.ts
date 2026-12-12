// Typed client for the FastAPI incidents API (src/triage/api/main.py).
// Same-origin in production (FastAPI serves web/dist); Vite proxies in dev.

export type Status = 'running' | 'awaiting_approval' | 'closing' | 'closed' | 'failed'
export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface ProposedAction {
  kind: 'isolate_host' | 'disable_account' | 'kill_process' | 'block_ip' | 'block_hash'
  target: string
  reason: string
}

export interface TechniqueGuess {
  technique_id: string
  confidence: number
}

export interface Verdict {
  tactic_id: string
  techniques: TechniqueGuess[]
  severity: Severity
  summary: string
  evidence: string[]
  actions: ProposedAction[]
}

export interface Alert {
  rule_id: string
  title: string
  level: string
  host: string
  event_refs: string[]
}

export interface Step {
  tool: string
  args: Record<string, unknown>
  summary: string
}

export interface Incident {
  id: string
  dataset_id: string
  alerts: Alert[]
  detection_miss: boolean
  status: Status
  verdict: Verdict | null
  error: string | null
  steps: Step[]
  created: string
}

export interface IncidentRow {
  id: string
  dataset_id: string
  status: Status
  alerts: number
  severity: Severity | null
  tactic_id: string | null
  created: string
}

export interface Dataset {
  dataset_id: string
  title: string
  techniques: string[]
  tactics: string[]
}

export interface Decision {
  approved: boolean
  reason?: string
  channel: 'dashboard' | 'telegram'
}

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init?.headers },
  })
  if (!res.ok) {
    let detail = res.statusText
    try {
      detail = (await res.json()).detail ?? detail
    } catch {
      // body was not JSON; keep statusText
    }
    throw new ApiError(res.status, String(detail))
  }
  return res.json() as Promise<T>
}

export const health = () => request<{ status: string }>('/health')
export const listIncidents = () => request<IncidentRow[]>('/incidents')
export const getIncident = (id: string) => request<Incident>(`/incidents/${encodeURIComponent(id)}`)
export const listDatasets = () => request<Dataset[]>('/datasets')
export const getEvalSummary = () => request<unknown>('/eval/summary')

export const createIncident = (datasetId: string) =>
  request<{ id: string }>('/incidents', { method: 'POST', body: JSON.stringify({ dataset_id: datasetId }) })

export const decide = (id: string, decision: Decision) =>
  request<Incident>(`/incidents/${encodeURIComponent(id)}/decision`, {
    method: 'POST',
    body: JSON.stringify(decision),
  })

export type StreamEvent =
  | { type: 'reset' } // (re)connected: the server is about to replay every step
  | { type: 'step'; step: Step }
  | { type: 'verdict'; verdict: Verdict }
  | { type: 'status'; status: Status }

const STATUSES: Status[] = ['running', 'awaiting_approval', 'closing', 'closed', 'failed']

/** Subscribe to live agent steps. The server replays all steps on connect. Returns an unsubscribe function. */
export function streamIncident(id: string, onEvent: (e: StreamEvent) => void): () => void {
  const source = new EventSource(`/incidents/${encodeURIComponent(id)}/stream`)
  source.onopen = () => onEvent({ type: 'reset' })
  source.addEventListener('step', (e) => onEvent({ type: 'step', step: JSON.parse((e as MessageEvent).data) }))
  source.addEventListener('verdict', (e) =>
    onEvent({ type: 'verdict', verdict: JSON.parse((e as MessageEvent).data) }),
  )
  for (const status of STATUSES) {
    source.addEventListener(status, () => {
      onEvent({ type: 'status', status })
      // The server ends the stream on a terminal status; stop EventSource auto-reconnecting.
      if (status === 'closed' || status === 'failed') source.close()
    })
  }
  return () => source.close()
}
