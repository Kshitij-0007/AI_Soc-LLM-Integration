import { useEffect, useState, useRef } from 'react'
import * as api from './api.js'

const emptyCatalog = { health: null, lanes: [], active: {} }
const emptyResults = { rows: [], incidents: [], capped: [] }

export function useAnalysis() {
  const [registry, setRegistry] = useState(emptyCatalog)
  const [history, setHistory] = useState([])
  const [id, setId] = useState('')
  const [data, setData] = useState(emptyResults)
  const [pending, setPending] = useState(false)
  const [catalogError, setCatalogError] = useState('')
  const [runError, setRunError] = useState('')
  const [revision, setRevision] = useState(0)
  const submitting = useRef(false)
  const refresh = () => setRevision((n) => n + 1)
  const run = history.find((item) => item.run_id === id)
  const remember = (current) =>
    setHistory((items) => [current, ...items.filter((item) => item.run_id !== current.run_id)])

  useEffect(() => {
    const controller = new AbortController()
    api
      .catalog(controller.signal)
      .then((info) => {
        if (!controller.signal.aborted) {
          setRegistry(info)
          setCatalogError('')
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setRegistry(emptyCatalog)
          setCatalogError(err.message)
        }
      })
    return () => controller.abort()
  }, [revision])

  useEffect(() => {
    if (!id) return
    const controller = new AbortController()
    const { signal } = controller
    let timer
    async function poll() {
      try {
        const current = await api.status(id, signal)
        if (signal.aborted) return
        remember(current)
        setRunError('')
        if (current.status === 'scored' || current.status === 'reported') {
          const result = await api.findings(current, signal)
          if (!signal.aborted) setData({ ...result, id })
        } else if (current.status !== 'failed') {
          timer = setTimeout(poll, 2000)
        }
      } catch (err) {
        if (!signal.aborted) setRunError(err.message)
      }
    }
    poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [id, revision])

  function select(nextId) {
    setRunError('')
    if (id !== nextId) {
      setData(emptyResults)
      setId(nextId)
    } else refresh()
  }
  async function start(files) {
    if (submitting.current) return false
    submitting.current = true
    setPending(true)
    setRunError('')
    try {
      const created = await api.submit(files)
      remember({ ...created, status: 'queued' })
      select(created.run_id)
      return true
    } catch (err) {
      setRunError(err.message)
      return false
    } finally {
      setPending(false)
      submitting.current = false
    }
  }
  return {
    ...registry,
    ...data,
    history,
    run,
    start,
    select,
    refresh,
    pending,
    ready: !!id && data.id === id,
    error: catalogError || runError,
  }
}
