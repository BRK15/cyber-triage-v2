import type { Step } from '../api'

function formatArgs(args: Record<string, unknown>): string {
  const text = JSON.stringify(args)
  return text === '{}' ? '' : text.length > 160 ? `${text.slice(0, 157)}…` : text
}

/** The agent's tool calls in order, as they stream in. */
export function Timeline({ steps, live }: { steps: Step[]; live: boolean }) {
  return (
    <section className="panel timeline" aria-label="Agent timeline">
      <h2>
        Agent timeline
        {live && (
          <span className="live" role="status">
            <span className="live-dot" aria-hidden="true" /> live
          </span>
        )}
      </h2>
      {steps.length === 0 ? (
        <p className="muted">{live ? 'Waiting for the first step…' : 'No steps recorded.'}</p>
      ) : (
        <ol>
          {steps.map((s, i) => (
            // Steps are append-only and replayed in order, so the index is a stable key.
            <li key={i}>
              <span className="step-n">{String(i + 1).padStart(2, '0')}</span>
              <div>
                <code className="step-tool">{s.tool}</code>
                {formatArgs(s.args) && <code className="step-args">{formatArgs(s.args)}</code>}
                {s.summary && <p className="step-summary">{s.summary}</p>}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}
