import { useId, useState } from 'react'
import { Expand } from 'lucide-react'
import { control, panel, RangeSelect, Heading, Empty } from './dashboard'
import { clock, date, fmt, hour, statuses } from './soc-data'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
export default function Timeline({ rows, range, onRange, onExpand, large = false }) {
  const id = useId()
  const [hidden, setHidden] = useState([])
  const start = rows.reduce(
    (n, row) => (Number.isFinite(row.time) ? Math.min(n, row.time) : n),
    Infinity,
  )
  const end = rows.reduce((n, row) => (Number.isFinite(row.time) ? Math.max(n, row.time) : n), 0)
  const interval = end - start > 48 * hour ? 24 * hour : end - start > 8 * hour ? 2 * hour : hour
  const grouped = new Map()
  for (const row of rows) {
    if (!Number.isFinite(row.time)) continue
    const t = end - Math.floor((end - row.time) / interval) * interval
    const point = grouped.get(t) ?? {
      time: t,
      v0: 0,
      v1: 0,
    }
    point.v0 += row.counts[0]
    point.v1 += row.counts[1]
    grouped.set(t, point)
  }
  const points = [...grouped.values()].sort((a, b) => a.time - b.time)
  return (
    <section className={`${panel} min-w-0 p-5`}>
      <Heading
        title="Security Activity Overview"
        description="Classified observations over time"
        action={
          <div className="flex items-center gap-2">
            <RangeSelect range={range} onRange={onRange} compact />
            {onExpand && (
              <button
                className={`${control} min-h-9 px-2.5`}
                aria-label="Expand activity chart"
                onClick={onExpand}
              >
                <Expand size={15} />
              </button>
            )}
          </div>
        }
      />
      <div
        className={`mt-4 ${large ? 'h-[min(52vh,450px)]' : 'h-[210px]'}`}
        aria-label="Area chart of classified observations"
      >
        {points.length ? (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={points}
              margin={{
                top: 8,
                right: 10,
                left: -12,
                bottom: 0,
              }}
            >
              <defs>
                {statuses.map((s, i) => (
                  <linearGradient key={s.name} id={`${id}-${i}`} x1="0" x2="0" y1="0" y2="1">
                    <stop offset="0%" stopColor={s.color} stopOpacity={0.17} />
                    <stop offset="100%" stopColor={s.color} stopOpacity={0.02} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid vertical={false} stroke="#e7edf5" strokeDasharray="4 4" />
              <XAxis
                dataKey="time"
                tickFormatter={(v) => (interval >= 24 * hour ? date(v) : clock(v))}
                tickLine={false}
                axisLine={{ stroke: '#e2e8f0' }}
                tick={{
                  fill: '#526279',
                  fontSize: 12,
                }}
                minTickGap={19}
                tickMargin={10}
              />
              <YAxis
                width={52}
                tickFormatter={(v) => (v >= 1e3 ? `${Math.round(v / 100) / 10}k` : `${v}`)}
                tickLine={false}
                axisLine={false}
                tick={{
                  fill: '#526279',
                  fontSize: 12,
                }}
              />
              <Tooltip
                labelFormatter={(v) => `${date(Number(v))} · ${clock(Number(v))}`}
                formatter={(v) => fmt(Number(v))}
                contentStyle={{
                  borderRadius: 10,
                  borderColor: '#e2e8f0',
                }}
              />
              {statuses.map((s, i) => (
                <Area
                  key={s.name}
                  type="monotone"
                  dataKey={`v${i}`}
                  name={s.name}
                  stroke={s.color}
                  strokeWidth={2.4}
                  fill={`url(#${id}-${i})`}
                  hide={hidden.includes(i)}
                  dot={points.length === 1}
                  isAnimationActive={false}
                />
              ))}
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <Empty />
        )}
      </div>
      <div className="mt-2 flex flex-wrap justify-center gap-x-5">
        {statuses.map((s, i) => (
          <button
            key={s.name}
            className={`flex min-h-10 items-center gap-2 text-sm font-medium text-slate-700 ${hidden.includes(i) ? 'line-through' : ''}`}
            onClick={() =>
              setHidden(hidden.includes(i) ? hidden.filter((n) => n !== i) : [...hidden, i])
            }
            aria-pressed={!hidden.includes(i)}
          >
            <span className="h-[3px] w-4 rounded" style={{ background: s.color }} />
            {s.name}
          </button>
        ))}
      </div>
    </section>
  )
}
