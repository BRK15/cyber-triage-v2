import { useCallback, useEffect, useState } from 'react'

export interface ApiState<T> {
  data: T | undefined
  error: unknown
  loading: boolean
  reload: () => void
}

/** Fetch on mount and whenever `key` changes; drops responses that land after unmount or a newer request. */
export function useApi<T>(fetcher: () => Promise<T>, key: string, pollMs?: number): ApiState<T> {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<unknown>(null)
  const [loading, setLoading] = useState(true)
  const [tick, setTick] = useState(0)
  const reload = useCallback(() => setTick((t) => t + 1), [])

  useEffect(() => {
    let current = true
    fetcher()
      .then((d) => {
        if (current) {
          setData(d)
          setError(null)
        }
      })
      .catch((e) => {
        if (current) setError(e)
      })
      .finally(() => {
        if (current) setLoading(false)
      })
    return () => {
      current = false
    }
    // `key` identifies the fetcher; callers pass inline closures.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick])

  useEffect(() => {
    if (!pollMs) return
    const id = setInterval(reload, pollMs)
    return () => clearInterval(id)
  }, [pollMs, reload])

  return { data, error, loading, reload }
}
