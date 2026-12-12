import { ApiError, getEvalSummary } from '../api'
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

  if (res.loading) return <p className="muted">Loading eval results…</p>
  if (res.error instanceof ApiError && res.error.status === 404) {
    return (
      <div className="empty">
        <h1>Eval</h1>
        <p>No eval run yet.</p>
        <p className="muted">
          Run <code>uv run triage eval --split test</code>; results appear here.
        </p>
      </div>
    )
  }
  if (res.error || !res.data) return <p className="error">Could not load eval results: {String(res.error)}</p>

  const table = asTable(res.data.summary)
  return (
    <>
      <div className="page-head">
        <h1>Eval</h1>
        <p className="muted">
          Run <code>{res.data.run_id}</code> · test split
        </p>
      </div>
      {table ? (
        <table className="incidents">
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
              <tr key={s}>
                <th scope="row">
                  <code>{s}</code>
                </th>
                {table.metrics.map((m) => (
                  <td key={m} className="num">
                    {fmt(table.rows[s][m])}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <pre className="panel">{JSON.stringify(res.data.summary, null, 2)}</pre>
      )}
    </>
  )
}
