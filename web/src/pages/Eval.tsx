import { BarChart3 } from 'lucide-react'
import { ApiError, getEvalSummary } from '../api'
import { Skeleton } from '../components/Skeleton'
import { useApi } from '../useApi'

type Row = Record<string, unknown>

/** summary.json is written by Task 12's eval harness; render any {system: {metric: value}} shape as a table. */
function asTable(summary: unknown): { systems: string[]; metrics: string[]; rows: Record<string, Row> } | null {
  if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null
  const rows = summary as Record<string, unknown>
  const systems = Object.keys(rows).filter((k) => rows[k] && typeof rows[k] === 'object' && !Array.isArray(rows[k]))
  if (systems.length === 0) return null
  const metrics = [...new Set(systems.flatMap((s) => Object.keys(rows[s] as Row)))]
  return { systems, metrics, rows: rows as Record<string, Row> }
}

const fmt = (v: unknown) => (typeof v === 'number' ? (Number.isInteger(v) ? String(v) : v.toFixed(3)) : String(v ?? '—'))

export function Eval() {
  const res = useApi(() => getEvalSummary() as Promise<{ run_id: string; summary: unknown }>, 'eval')

  const head = (
    <header className="page-head">
      <div>
        <p className="eyebrow">// benchmark</p>
        <h1 className="glow">
          Eval<span className="caret" aria-hidden="true" />
        </h1>
      </div>
      {res.data && (
        <span className="tag tone-green mono">
          run {res.data.run_id} · test split
        </span>
      )}
    </header>
  )

  if (res.loading) return <div className="page">{head}<Skeleton rows={5} /></div>
  if (res.error instanceof ApiError && res.error.status === 404) {
    return (
      <div className="page">
        {head}
        <div className="empty hud">
          <BarChart3 size={32} aria-hidden="true" />
          <p className="mono">&gt; no eval run found</p>
          <p className="muted">
            Run <code>uv run triage eval --split test</code> to benchmark the agent against the baselines.
          </p>
        </div>
      </div>
    )
  }
  if (res.error || !res.data) {
    return (
      <div className="page">
        {head}
        <p className="error">Could not load eval results: {String(res.error)}</p>
      </div>
    )
  }

  const table = asTable(res.data.summary)
  return (
    <div className="page">
      {head}
      {table ? (
        <div className="table-wrap hud">
          <table className="grid">
            <thead>
              <tr>
                <th scope="col">System</th>
                {table.metrics.map((m) => (
                  <th scope="col" key={m} className="num">
                    {m}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {table.systems.map((s) => (
                <tr key={s} className="row">
                  <th scope="row" className="mono">
                    {s}
                  </th>
                  {table.metrics.map((m) => (
                    <td key={m} className="num mono">
                      {fmt(table.rows[s][m])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <pre className="panel hud">{JSON.stringify(res.data.summary, null, 2)}</pre>
      )}
    </div>
  )
}
