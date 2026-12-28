import { incident, observation } from './soc-data.js'

const limit = 10000

async function request(path, options = {}) {
  const response = await fetch('/api/' + path, {
    ...options,
    cache: 'no-store',
    headers: { Accept: 'application/json' },
  })
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = Array.isArray(data?.detail)
      ? data.detail.map((error) => error.msg).join(', ')
      : data?.detail
    throw new Error(detail || 'Website API request failed (' + response.status + ')')
  }
  if (!data) throw new Error('Unexpected website API response')
  return data
}

export async function catalog(signal) {
  const [health, lanes, active] = await Promise.all(
    ['health', 'lanes', 'models'].map((path) => request(path, { signal })),
  )
  return { health, lanes, active }
}

export function submit(files) {
  const body = new FormData()
  for (const { file, lane } of files) {
    body.append('files[]', file)
    body.append('lanes[]', lane)
  }
  return request('runs', { method: 'POST', body })
}

export function status(id, signal) {
  return request('runs/' + encodeURIComponent(id), { signal })
}

export async function findings(run, signal) {
  const base = 'runs/' + encodeURIComponent(run.run_id)
  const lanes = [...new Set(run.jobs.filter((job) => job.status === 'done').map((job) => job.lane_id))]
  // A results row omits the lane ID. Query once per completed lane, even with multiple files.
  const [events, ...batches] = await Promise.all([
    request(base + '/incidents', { signal }),
    ...lanes.map((lane) =>
      request(base + '/results?' + new URLSearchParams({ lane, limit }), { signal }),
    ),
  ])
  return {
    incidents: events.incidents.map(incident).sort((a, b) => b.risk - a.risk),
    rows: batches.flatMap((batch, i) => batch.rows.map((row) => observation(row, lanes[i]))),
    capped: lanes.filter((_, i) => batches[i].rows.length === limit),
  }
}
