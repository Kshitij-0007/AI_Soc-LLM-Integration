export const statuses = [
  { name: 'No Warning', color: '#1aaa66', strong: '#087944', wash: '#e6f7ee' },
  { name: 'Warning', color: '#f4a524', strong: '#985200', wash: '#fff4df' },
]

export const models = [
  {
    id: 'netflow',
    name: 'NetFlow',
    title: 'NetFlow Intelligence',
    description: 'Network traffic & flow analysis',
    columns: ['timestamp', 'src_ip', 'dst_ip', 'dst_port', 'flow_duration_ms'],
  },
  {
    id: 'siem_edr',
    name: 'SIEM / EDR',
    title: 'SIEM / EDR Intelligence',
    description: 'Windows events by host every five minutes',
    columns: ['timestamp', 'host_name', 'event_id'],
  },
  {
    id: 'cloud_entity',
    name: 'Cloud Entity',
    title: 'Cloud Entity Intelligence',
    description: 'Fifteen-minute principal windows',
    columns: ['timestamp', 'principal_name', 'action'],
  },
]
export const hour = 3600000
export const fmt = (n) => n.toLocaleString('en-US')
export const pct = (n, total = 1) => (total ? ((n / total) * 100).toFixed(1) + '%' : '0.0%')
const dayFormat = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
const timeFormat = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' })
export const date = (n) => (Number.isFinite(n) ? dayFormat.format(n) : 'No date')
export const clock = (n) => (Number.isFinite(n) ? timeFormat.format(n) : '—')
export const sourceName = (id) => models.find((m) => m.id === id)?.name ?? id
export const label = (status) => status.charAt(0).toUpperCase() + status.slice(1)

export function incident(row) {
  const sources = row.lanes ?? []
  const tactic = [...new Set(row.tactics ?? [])].join(', ') || 'Unmapped'
  return {
    id: row.incident_id,
    time: Date.parse(row.created_at),
    entity: row.entity,
    sources,
    source: sources.map(sourceName).join(', ') || 'Unknown',
    model: models.findIndex((m) => sources.includes(m.id)),
    tactic,
    severity: label(row.severity),
    risk: Math.round(Number(row.score) * 100),
    flags: row.flags ?? [],
  }
}

export function observation(row, lane) {
  const warning = row.predicted_class !== 'BENIGN'
  return {
    ...row,
    lane,
    model: models.findIndex((m) => m.id === lane),
    time: Date.parse(row.window),
    warning,
    counts: warning ? [0, 1] : [1, 0],
  }
}
