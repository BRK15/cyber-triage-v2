import { useEffect, useRef, useState } from 'react'
import type { LucideIcon } from 'lucide-react'

const reducedMotion = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false

/** Animate a number from its previous value to `target` (instant under reduced motion). */
function useCountUp(target: number, ms = 700) {
  const [value, setValue] = useState(0)
  const from = useRef(0)
  useEffect(() => {
    if (reducedMotion()) {
      from.current = target
      setValue(target)
      return
    }
    const start = performance.now()
    const origin = from.current
    let frame = requestAnimationFrame(function tick(t) {
      const p = Math.min(1, (t - start) / ms)
      const v = Math.round(origin + (target - origin) * (1 - (1 - p) ** 3)) // ease-out cubic
      from.current = v
      setValue(v)
      if (p < 1) frame = requestAnimationFrame(tick)
    })
    return () => cancelAnimationFrame(frame)
  }, [target, ms])
  return value
}

export interface Kpi {
  label: string
  value: number
  icon: LucideIcon
  tone: 'green' | 'cyan' | 'amber' | 'red' | 'muted'
  hint?: string
}

function KpiCard({ label, value, icon: Icon, tone, hint }: Kpi) {
  const shown = useCountUp(value)
  return (
    <div className={`kpi hud tone-${tone}`}>
      <div className="kpi-top">
        <span className="kpi-label">{label}</span>
        <Icon size={18} aria-hidden="true" />
      </div>
      <span className="kpi-value" aria-label={`${label}: ${value}`}>
        {String(shown).padStart(2, '0')}
      </span>
      {hint && <span className="kpi-hint">{hint}</span>}
    </div>
  )
}

export function KpiStrip({ items }: { items: Kpi[] }) {
  return (
    <section className="kpis" aria-label="Incident metrics">
      {items.map((k) => (
        <KpiCard key={k.label} {...k} />
      ))}
    </section>
  )
}
