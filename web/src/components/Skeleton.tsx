/** Shimmering placeholder blocks that reserve layout while data loads. */
export function Skeleton({ rows = 5, height = 44 }: { rows?: number; height?: number }) {
  return (
    <div className="skeleton-list" role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} className="skeleton" style={{ height, animationDelay: `${i * 80}ms` }} />
      ))}
    </div>
  )
}
