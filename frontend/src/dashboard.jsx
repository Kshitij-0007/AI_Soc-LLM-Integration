import { useId } from 'react'
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  ArrowUpRight,
  ChartNoAxesCombined,
  CircleAlert,
  Cloud,
  Database,
  Monitor,
  Network,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react'

import { fmt, models, pct, statuses } from './soc-data'
export const panel = 'rounded-xl border border-edge bg-white shadow-[0_1px_3px_#17376508]'
export const control =
  'inline-flex min-h-11 items-center justify-center gap-2 rounded-lg border border-edge bg-white px-3 font-medium text-slate-700 hover:border-blue-200 hover:bg-blue-50 transition-colors'
export const primary =
  'inline-flex min-h-11 items-center justify-center gap-2 rounded-lg bg-brand px-4 font-semibold text-white shadow-[0_2px_4px_#2563eb28] hover:bg-blue-700 disabled:bg-slate-200 disabled:text-muted transition-colors'
export const link =
  'inline-flex min-h-11 items-center gap-2 font-semibold text-blue-700 hover:text-blue-900'
export const modelIcons = [Network, Monitor, Cloud]
export const statusIcons = [ShieldCheck, TriangleAlert, AlertOctagon]
export function summarize(rows) {
  return rows.reduce(
    (a, b) => ({
      logs: a.logs + 1,
      counts: a.counts.map((n, i) => n + b.counts[i]),
    }),
    {
      logs: 0,
      counts: [0, 0],
    },
  )
}
export function Heading({ title, description, action }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-2">
      <div>
        <h2 className="text-[17px] font-bold tracking-[-.025em] sm:text-lg">{title}</h2>
        {description && <p className="mt-1 text-sm leading-5 text-muted">{description}</p>}
      </div>
      {action}
    </div>
  )
}
export function Badge({ text }) {
  const red = ['Critical', 'High', 'Failed'].includes(text)
  const amber = ['Medium', 'Warning', 'Needs review'].includes(text)
  const green = ['Active', 'Healthy', 'No Warning', 'Validated', 'Complete'].includes(text)
  const Icon = red ? AlertOctagon : amber ? TriangleAlert : green ? ShieldCheck : CircleAlert
  return (
    <span
      className={`inline-flex w-fit items-center gap-1 whitespace-nowrap rounded-full px-2 py-1 text-xs font-semibold ${red ? 'bg-red-50 text-red-800' : amber ? 'bg-amber-50 text-amber-900' : green ? 'bg-emerald-50 text-emerald-800' : 'bg-blue-50 text-blue-800'}`}
    >
      <Icon size={12} />
      {text}
    </span>
  )
}
export function Empty({ text = 'No results match these filters.' }) {
  return (
    <div className="grid min-h-36 place-content-center justify-items-center gap-2 p-5 text-center text-muted">
      <Activity size={23} className="text-brand" />
      {text}
    </div>
  )
}
export function Spark({ color, values }) {
  const id = useId()
  const min = Math.min(...values)
  const max = Math.max(...values)
  const pts = values.map((n, i) => [
    (i / (values.length - 1)) * 98 + 1,
    36 - ((n - min) / (max - min || 1)) * 25,
  ])
  if (pts.length < 2) return null
  const path =
    `M${pts[0].join(' ')} ` +
    pts
      .slice(1)
      .map(([x, y], i) => {
        const [px, py] = pts[i]
        const mid = (x + px) / 2
        return `C${mid} ${py} ${mid} ${y} ${x} ${y}`
      })
      .join(' ')
  return (
    <svg viewBox="0 0 100 49" className="h-12 w-[82px] shrink-0" aria-hidden="true">
      <defs>
        <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
          <stop stopColor={color} stopOpacity=".19" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`${path} L99 49 H1Z`} fill={`url(#${id})`} />
      <path d={path} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" />
    </svg>
  )
}
export function Metrics({ rows, onFilter, incidents, onCritical }) {
  const { counts, logs } = summarize(rows)
  const total = counts.reduce((a, b) => a + b, 0)
  const history = new Map()
  rows.forEach((r) => {
    if (Number.isFinite(r.time)) {
      const v = history.get(r.time) ?? [0, 0, 0, 0]
      ;[1, ...r.counts].forEach((n, i) => {
        v[i] += n
      })
      history.set(r.time, v)
    }
  })
  const series = [...history.entries()]
    .sort((a, b) => a[0] - b[0])
    .slice(-9)
    .map(([, v]) => v)
  const cards = [
    {
      title: 'Predictions',
      value: logs,
      icon: Database,
      color: '#2563eb',
      wash: '#edf4ff',
      strong: '#0f172a',
      note: 'Loaded observations',
    },
    ...statuses.map((s, i) => ({
      ...s,
      title: i === 1 ? 'Warnings' : s.name,
      value: counts[i],
      icon: statusIcons[i],
      note: `${pct(counts[i], total)} of observations`,
    })),
    {
      title: 'Critical Alerts',
      value: incidents.filter((x) => x.severity === 'Critical').length,
      icon: AlertOctagon,
      color: '#e74b55',
      strong: '#b42332',
      wash: '#ffedef',
      note: 'Critical incidents in run',
    },
  ]
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((c, i) => (
        <button
          key={c.title}
          onClick={() => (i === 3 ? onCritical() : onFilter(i - 1))}
          className={`${panel} group min-w-0 p-4 text-left hover:border-blue-300 sm:p-[17px]`}
        >
          <div className="flex items-center gap-2.5">
            <span
              className="grid size-9 shrink-0 place-items-center rounded-lg"
              style={{
                backgroundColor: c.wash,
                color: i ? c.strong : c.color,
              }}
            >
              <c.icon size={18} strokeWidth={1.9} />
            </span>
            <span className="font-semibold text-slate-700">{c.title}</span>
          </div>
          <div className="mt-3 flex items-end justify-between gap-1">
            <div className="min-w-0">
              <p
                className="text-[29px] leading-none font-bold tracking-[-.06em] tabular-nums sm:text-[32px]"
                style={{ color: c.strong }}
              >
                {fmt(c.value)}
              </p>
              <p className="mt-2 whitespace-normal text-sm text-muted">{c.note}</p>
            </div>
            <span className="hidden min-[1360px]:inline" title="Observation trend">
              {i < 3 && series.length > 2 && <Spark color={c.color} values={series.map((v) => v[i])} />}
            </span>
          </div>
        </button>
      ))}
    </div>
  )
}
export function RangeSelect({ range, onRange, compact = false }) {
  return (
    <select
      aria-label={compact ? 'Chart time range' : 'Analysis date range'}
      className={`${control} ${compact ? 'min-h-9' : ''}`}
      value={range}
      onChange={(e) => onRange(e.target.value)}
    >
      {['All data', 'Last hour', 'Last 6 hours', 'Last 24 hours', 'Last 7 days'].map((s) => (
        <option key={s}>{s}</option>
      ))}
    </select>
  )
}
export function Distribution({ counts, onFilter }) {
  const total = counts.reduce((a, b) => a + b, 0)
  let sum = 0
  return (
    <section className={`${panel} min-w-0 p-5`}>
      <Heading title="Security Status Distribution" description="Breakdown by prediction status" />
      <div className="relative mx-auto mt-3 mb-2 grid size-[162px] place-items-center">
        <svg
          viewBox="0 0 160 160"
          className="absolute inset-0 size-full -rotate-90"
          aria-label="Donut chart of prediction status"
        >
          <circle cx="80" cy="80" r="65" fill="none" stroke="#edf2f8" strokeWidth="19" />
          {statuses.map((s, i) => {
            const length = total ? (counts[i] / total) * 100 : 0
            const offset = sum
            sum += length
            return length > 0 ? (
              <circle
                key={s.name}
                cx="80"
                cy="80"
                r="65"
                fill="none"
                stroke={s.color}
                strokeWidth="19"
                pathLength="100"
                strokeDasharray={`${Math.max(0, length - 0.65)} 100`}
                strokeDashoffset={-offset}
                className="cursor-pointer hover:stroke-[23]"
                role="button"
                tabIndex={0}
                aria-label={`${s.name}: ${fmt(counts[i])}`}
                onClick={() => onFilter(i)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onFilter(i)
                  }
                }}
              >
                <title>
                  {s.name} · {pct(counts[i], total)}
                </title>
              </circle>
            ) : null
          })}
        </svg>
        <div className="pointer-events-none text-center">
          <p className="text-[24px] font-bold tracking-[-.045em]">{fmt(total)}</p>
          <p className="text-xs font-medium text-muted">Observations</p>
        </div>
      </div>
      <div className="divide-y divide-slate-100">
        {statuses.map((s, i) => (
          <button
            key={s.name}
            onClick={() => onFilter(i)}
            className="grid min-h-9 w-full grid-cols-[1fr_auto_52px] items-center gap-2 rounded text-left hover:bg-blue-50"
          >
            <span className="flex items-center gap-2 text-sm font-medium">
              <i className="size-2 rounded-full" style={{ background: s.color }} />
              {s.name}
            </span>
            <span className="font-semibold tabular-nums">{fmt(counts[i])}</span>
            <span className="text-right text-sm text-muted tabular-nums">{pct(counts[i], total)}</span>
          </button>
        ))}
      </div>
    </section>
  )
}
export function ModelCards({ rows, incidents, onModel, active }) {
  return (
    <section>
      <Heading
        title="AI Detection Models"
        description="Active versions from the model registry"
        action={
          <span className="flex items-center gap-2 self-center rounded-full border border-emerald-100 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800">
            <i className="size-1.5 rounded-full bg-emerald-600" />
            {Object.keys(active).length} models registered
          </span>
        }
      />
      <div className="mt-3 grid gap-4 lg:grid-cols-3">
        {models.map((m, i) => {
          const Icon = modelIcons[i]
          const { counts } = summarize(rows.filter((row) => row.model === i))
          const total = counts.reduce((a, b) => a + b, 0)
          return (
            <article key={m.name} className={`${panel} relative min-w-0 p-4 hover:border-blue-300`}>
              <div className="flex items-start gap-3">
                <span className="grid size-10 shrink-0 place-items-center rounded-lg bg-blue-50 text-brand">
                  <Icon size={20} />
                </span>
                <div className="min-w-0 flex-1">
                  <h3 className="font-bold tracking-tight">{m.title}</h3>
                  <p className="mt-0.5 text-sm text-muted">{m.description}</p>
                </div>
                <Badge text={active[m.id] ? 'Active' : 'Unavailable'} />
              </div>
              <div className="mt-4 flex items-end justify-between gap-2">
                <div>
                  <p className="text-[22px] leading-none font-bold tracking-tight">{fmt(total)}</p>
                  <p className="mt-1 text-sm text-muted">Loaded observations</p>
                </div>
                <span className="rounded bg-slate-100 px-2 py-1 font-mono text-xs text-slate-700">
                  {active[m.id]?.version ?? '—'}
                </span>
              </div>
              <div
                className="mt-3 flex h-1.5 overflow-hidden rounded-full bg-slate-100"
                aria-label="Prediction distribution"
              >
                {counts.map((n, k) => (
                  <div
                    key={k}
                    style={{
                      width: pct(n, total),
                      background: statuses[k].color,
                    }}
                  />
                ))}
              </div>
              <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-700">
                <span title="No-warning predictions">{fmt(counts[0])} no warning</span>
                <span title="Suspicious predictions">{fmt(counts[1])} flagged</span>
                <span title="Correlated critical incidents">
                  {incidents.filter((x) => x.sources.includes(m.id) && x.severity === 'Critical').length}{' '}
                  critical incidents
                </span>
              </div>
              <button
                onClick={() => onModel(i)}
                aria-label={`View details for ${m.title}`}
                className={`${link} mt-1 w-full justify-between after:absolute after:inset-0 after:rounded-xl`}
              >
                View Details <ArrowRight size={15} />
              </button>
            </article>
          )
        })}
      </div>
    </section>
  )
}
export function RiskPanels({ incidents, onIncident, onFamily }) {
  const families = Object.entries(group(incidents, 'tactic'))
    .sort((a, b) => b[1].length - a[1].length)
    .slice(0, 5)
  const entities = Object.entries(group(incidents, 'entity'))
    .sort((a, b) => Math.max(...b[1].map((x) => x.risk)) - Math.max(...a[1].map((x) => x.risk)))
    .slice(0, 5)
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <section className={`${panel} p-5`}>
        <Heading
          title="Top Incident Tactics"
          description="Ranked by associated incidents"
          action={<ChartNoAxesCombined size={19} className="mt-1 text-brand" />}
        />
        <div className="mt-3">
          {families.length ? (
            families.map(([family, items]) => {
              const severe = items.filter((i) => i.risk >= 60).length
              return (
                <button
                  key={family}
                  className="block min-h-12 w-full rounded py-2 text-left hover:bg-blue-50"
                  title={`${severe} high or critical incidents · ${pct(items.length, incidents.length)} of incidents`}
                  onClick={() => onFamily(family)}
                >
                  <span className="mb-1 flex justify-between gap-2">
                    <strong>{family}</strong>
                    <span className="text-muted">
                      {items[0].source} · {items.length} ({pct(items.length, incidents.length)})
                    </span>
                  </span>
                  <span className="flex h-1.5 overflow-hidden rounded-full bg-slate-100">
                    <i className="bg-red-400" style={{ width: pct(severe, families[0][1].length) }} />
                    <i
                      className="bg-amber-400"
                      style={{ width: pct(items.length - severe, families[0][1].length) }}
                    />
                  </span>
                </button>
              )
            })
          ) : (
            <Empty />
          )}
        </div>
      </section>
      <section className={`${panel} p-5`}>
        <Heading title="Most Affected Entities" description="Ranked by highest incident risk" />
        <div className="mt-2 divide-y divide-slate-100">
          {entities.length ? (
            entities.map(([entity, items]) => {
              const top = [...items].sort((a, b) => b.risk - a.risk)[0]
              const Icon = modelIcons[top.model] ?? Activity
              return (
                <button
                  key={entity}
                  className="flex min-h-14 w-full items-center gap-3 rounded text-left hover:bg-blue-50"
                  onClick={() => onIncident(top)}
                >
                  <span className="grid size-8 shrink-0 place-items-center rounded-md bg-blue-50 text-brand">
                    <Icon size={16} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <strong className="block break-all font-mono">{entity}</strong>
                    <span className="text-sm text-muted">
                      {top.source} · {items.length} incidents
                    </span>
                  </span>
                  <span className="hidden w-14 sm:block">
                    <strong>{top.risk}/100</strong>
                    <i className="mt-1 block h-1 rounded bg-slate-100">
                      <i className="block h-1 rounded bg-red-400" style={{ width: `${top.risk}%` }} />
                    </i>
                  </span>
                  <Badge text={top.severity} />
                  <ArrowUpRight size={16} className="text-brand" />
                </button>
              )
            })
          ) : (
            <Empty />
          )}
        </div>
      </section>
    </div>
  )
}
function group(items, key) {
  const groups = Object.create(null)
  items.forEach((item) => (groups[item[key]] ??= []).push(item))
  return groups
}
