import { useEffect, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  Search,
  ChevronDown,
  CloudUpload,
  FileText,
  X,
} from 'lucide-react'
import { Badge, control, Empty, Heading, link, panel, primary } from './dashboard'
import { clock, date, fmt, models } from './soc-data'
export function SearchBox({ value, onChange, placeholder = 'Search incidents…' }) {
  return (
    <label className="flex min-h-11 min-w-0 items-center gap-2 rounded-lg border border-edge bg-white px-3 text-muted focus-within:border-blue-400">
      <Search size={16} className="shrink-0" />
      <input
        className="w-full min-w-0 bg-transparent text-ink outline-none! placeholder:text-muted"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={placeholder.replace('…', '')}
      />
    </label>
  )
}
export function Select({ label, value, options, onChange }) {
  return (
    <select
      aria-label={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={`${control} max-w-full`}
    >
      {options.map((s) => (
        <option key={s}>{s}</option>
      ))}
    </select>
  )
}
const searchable = (x) => `${x.id} ${x.entity} ${x.tactic} ${x.source} ${x.severity}`.toLowerCase()
export function IncidentTable({
  items,
  onIncident,
  family = 'All tactics',
  openAll,
  compact = false,
  initialLevel = 'All severities',
}) {
  const [q, setQ] = useState('')
  const [level, setLevel] = useState(initialLevel)
  const [model, setModel] = useState('All models')
  const [attack, setAttack] = useState(family)
  const [day, setDay] = useState('All dates')
  const [sort, setSort] = useState({
    key: 'time',
    desc: true,
  })
  const [expanded, setExpanded] = useState('')
  const [page, setPage] = useState(0)
  const limit = compact ? 5 : 8
  const filtered = items
    .filter(
      (x) =>
        searchable(x).includes(q.toLowerCase()) &&
        (level === 'All severities' || level === x.severity) &&
        (model === 'All models' ||
          x.sources.some((id) => models.find((m) => m.id === id)?.name === model)) &&
        (attack === 'All tactics' || attack === x.tactic) &&
        (day === 'All dates' || day === date(x.time)),
    )
    .sort(
      (a, b) =>
        (typeof a[sort.key] === 'number'
          ? Number(a[sort.key]) - Number(b[sort.key])
          : String(a[sort.key]).localeCompare(String(b[sort.key]))) * (sort.desc ? -1 : 1),
    )
  const p = Math.min(page, Math.max(0, Math.ceil(filtered.length / limit) - 1))
  const apply = (fn) => (s) => {
    setPage(0)
    fn(s)
  }
  const sortButton = (key, text) => (
    <button
      className="flex min-h-11 items-center gap-1.5 text-left"
      onClick={() =>
        setSort({
          key,
          desc: sort.key !== key || !sort.desc,
        })
      }
    >
      {text}
      {sort.key === key && <ArrowDown size={13} className={sort.desc ? '' : 'rotate-180'} />}
    </button>
  )
  return (
    <section className={`${panel} min-w-0 overflow-hidden`}>
      <div className="p-5">
        <Heading
          title={compact ? 'Recent Security Incidents' : 'Security Incident Register'}
          description="Correlated incidents, prioritized by severity and risk."
          action={
            openAll && (
              <button className={link} onClick={openAll}>
                View all incidents <ArrowRight size={15} />
              </button>
            )
          }
        />
        <div className="mt-3 flex flex-wrap gap-2">
          <SearchBox value={q} onChange={apply(setQ)} />
          <Select
            label="Severity"
            value={level}
            onChange={apply(setLevel)}
            options={['All severities', 'Critical', 'High', 'Medium', 'Low']}
          />
          <Select
            label="Detection model"
            value={model}
            onChange={apply(setModel)}
            options={['All models', ...models.map((m) => m.name)]}
          />
          <Select
            label="Tactic"
            value={attack}
            onChange={apply(setAttack)}
            options={[
              'All tactics',
              ...new Set([...items.map((x) => x.tactic), ...(family === 'All tactics' ? [] : [family])]),
            ]}
          />
          <Select
            label="Incident date"
            value={day}
            onChange={apply(setDay)}
            options={['All dates', ...new Set(items.map((x) => date(x.time)))]}
          />
        </div>
      </div>
      <div className="overflow-x-auto" tabIndex={0} aria-label="Scrollable incident table">
        <table className="w-full min-w-[990px] text-left text-sm">
          <thead className="border-y border-edge bg-slate-50 text-slate-700">
            <tr>
              {[
                sortButton('id', 'Incident ID'),
                sortButton('time', 'Timestamp'),
                sortButton('entity', 'Affected entity'),
                'Detection model',
                'MITRE ATT&CK tactic',
                sortButton('risk', 'Risk score'),
                'Severity',
                'Action',
              ].map((h, i) => (
                <th key={i} className="whitespace-nowrap px-3 font-semibold first:pl-5">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filtered.slice(p * limit, p * limit + limit).map((x, i) => {
              const open = expanded === x.id
              return (
                <IncidentRow
                  key={x.id}
                  item={x}
                  open={open}
                  alt={i % 2 === 1}
                  onExpand={() => setExpanded(open ? '' : x.id)}
                  onIncident={onIncident}
                />
              )
            })}
          </tbody>
        </table>
      </div>
      {!filtered.length && <Empty />}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-edge px-5 py-2">
        <p className="text-muted">
          {filtered.length
            ? `${p * limit + 1}–${Math.min(filtered.length, (p + 1) * limit)} of ${filtered.length} incidents`
            : '0 incidents'}
        </p>
        <div className="flex gap-2">
          <button
            className={`${control} disabled:text-slate-400`}
            aria-label="Previous page"
            disabled={!p}
            onClick={() => setPage(p - 1)}
          >
            <ArrowLeft size={16} />
          </button>
          <button
            className={`${control} disabled:text-slate-400`}
            aria-label="Next page"
            disabled={(p + 1) * limit >= filtered.length}
            onClick={() => setPage(p + 1)}
          >
            <ArrowRight size={16} />
          </button>
        </div>
      </div>
    </section>
  )
}
function IncidentRow({ item: x, open, alt, onExpand, onIncident }) {
  const cells = [
    <button
      className="flex min-h-11 items-center gap-1 font-mono font-medium text-blue-700"
      onClick={onExpand}
      aria-expanded={open}
    >
      <ChevronDown size={14} className={open ? '' : '-rotate-90'} />
      {x.id.slice(0, 8)}
    </button>,
    <span className="font-mono">
      {date(x.time)} {clock(x.time)}
    </span>,
    <span className="font-mono">{x.entity}</span>,
    x.source,
    x.tactic,
    <strong>{x.risk}</strong>,
    <Badge text={x.severity} />,
    <button className={link} onClick={() => onIncident(x)}>
      View details
    </button>,
  ]
  return (
    <>
      <tr className={`${alt ? 'bg-slate-50/70' : 'bg-white'} hover:bg-blue-50`}>
        {cells.map((c, i) => (
          <td key={i} className="whitespace-nowrap px-3 first:pl-5">
            {c}
          </td>
        ))}
      </tr>
      {open && (
        <tr>
          <td colSpan={8} className="bg-blue-50 px-6 py-3">
            Correlation: {x.tactic} activity associated with{' '}
            <span className="font-mono">{x.entity}</span>. Incident ID: {x.id}
          </td>
        </tr>
      )}
    </>
  )
}
export function Evidence({ item: x, action }) {
  return (
    <div className="space-y-5">
      <Heading
        title={x.id}
        description={`${date(x.time)} at ${clock(x.time)}`}
        action={<Badge text={x.severity} />}
      />
      <div>
        <div className="flex justify-between">
          <strong>Incident risk</strong>
          <strong>{x.risk}/100</strong>
        </div>
        <div
          className="mt-2 h-2 rounded-full bg-slate-100"
          role="meter"
          aria-label="Incident risk"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={x.risk}
        >
          <div
            className={`h-full rounded-full ${x.risk >= 60 ? 'bg-red-500' : x.risk >= 40 ? 'bg-amber-500' : 'bg-blue-500'}`}
            style={{ width: `${x.risk}%` }}
          />
        </div>
      </div>
      <dl className="grid gap-4 rounded-lg border border-edge bg-slate-50 p-4 sm:grid-cols-2">
        {[
          ['Affected entity', x.entity],
          ['Detection source', x.source],
          ['MITRE ATT&CK tactic', x.tactic],
        ].map(([label, v]) => (
          <div key={label}>
            <dt className="text-muted">{label}</dt>
            <dd
              className={`mt-1 font-semibold break-all ${label === 'Affected entity' ? 'font-mono' : ''}`}
            >
              {v}
            </dd>
          </div>
        ))}
      </dl>
      <div>
        <h3 className="font-bold">Correlation flags</h3>
        <p>{x.flags.join(', ') || 'No additional flags'}</p>
      </div>
      <div>
        <h3 className="font-bold">Review guidance</h3>
        <p className="mt-1 leading-6 text-muted">
          Preserve logs, confirm the affected resource and escalate verified activity under your incident
          response policy.
        </p>
      </div>
      {action}
    </div>
  )
}
const ext = (file) => file.name.split('.').pop().toLowerCase()
export function UploadPage({ onStart, lanes, active, pending }) {
  const input = useRef(null)
  const [files, setFiles] = useState([])
  const [dragging, setDragging] = useState(false)
  const add = (newFiles) =>
    setFiles((prev) => [
      ...prev,
      ...Array.from(newFiles).map((file) => ({
        file,
        id: crypto.randomUUID(),
        model: -1,
      })),
    ])
  const available = models.filter(
    (m) => active[m.id] && lanes.some((l) => l.lane_id === m.id && l.is_enabled),
  )
  const validFormat = ({ file, model }) =>
    available.includes(models[model]) &&
    file.size > 0 &&
    lanes.find((l) => l.lane_id === models[model].id).formats.includes(ext(file))
  return (
    <div className="grid items-start gap-4 xl:grid-cols-[2fr_1fr]">
      <div className="space-y-4">
        <section className={`${panel} p-5`}>
          <div
            onDragOver={(e) => {
              e.preventDefault()
              setDragging(true)
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault()
              setDragging(false)
              add(e.dataTransfer.files)
            }}
            className={`grid justify-items-center rounded-xl border-2 border-dashed border-blue-300 px-4 py-12 text-center ${dragging ? 'bg-blue-100' : 'bg-blue-50/40'}`}
          >
            <span className="grid size-14 place-items-center rounded-xl bg-blue-100 text-brand">
              <CloudUpload size={28} />
            </span>
            <h2 className="mt-4 text-lg font-bold">Drag and drop your security logs</h2>
            <p className="mt-1 text-muted">CSV, JSONL or CloudTrail JSON</p>
            <button className={`${primary} mt-4`} onClick={() => input.current?.click()}>
              Browse Files
            </button>
            <input
              ref={input}
              type="file"
              multiple
              accept=".csv,.jsonl,.json"
              className="hidden"
              onChange={(e) => {
                if (e.target.files) add(e.target.files)
                e.target.value = ''
              }}
            />
          </div>
        </section>
        <section className={`${panel} p-5`}>
          <Heading title="Selected files" description="Assign a detection model to each file." />
          {files.length ? (
            <div className="mt-3 space-y-2">
              {files.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center gap-3 rounded-lg border border-edge p-3"
                >
                  <FileText size={20} className="text-brand" />
                  <div className="min-w-36 flex-1">
                    <strong className="break-all">{item.file.name}</strong>
                    <p className="text-muted">
                      {fmt(Math.ceil(item.file.size / 1024))} KB · {ext(item.file).toUpperCase()}
                    </p>
                  </div>
                  <Select
                    label={`Model for ${item.file.name}`}
                    value={models[item.model]?.name ?? 'Select model'}
                    options={['Select model', ...available.map((m) => m.name)]}
                    onChange={(s) =>
                      setFiles((prev) =>
                        prev.map((x) =>
                          x.id === item.id
                            ? {
                                ...x,
                                model: models.findIndex((m) => m.name === s),
                              }
                            : x,
                        ),
                      )
                    }
                  />
                  <Badge
                    text={
                      item.model < 0
                        ? 'Choose model'
                        : validFormat(item)
                          ? 'Ready to validate'
                          : 'Failed'
                    }
                  />
                  <button
                    className={control}
                    aria-label={`Remove ${item.file.name}`}
                    onClick={() => setFiles((prev) => prev.filter((x) => x.id !== item.id))}
                  >
                    <X size={16} />
                  </button>
                  {item.model >= 0 && !validFormat(item) && (
                    <p className="w-full text-red-800">
                      Check the format for this model and make sure the file is non-empty.
                    </p>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <Empty text="No files selected. Browse or drop files above." />
          )}
        </section>
      </div>
      <div className="space-y-4">
        <section className={`${panel} p-5`}>
          <Heading title="Analysis summary" />
          <dl className="my-4 space-y-3">
            {[
              ['Files selected', files.length],
              ['Detection models', new Set(files.filter((x) => x.model >= 0).map((x) => x.model)).size],
            ].map(([label, v]) => (
              <div key={label} className="flex justify-between">
                <dt>{label}</dt>
                <dd className="font-bold">{v}</dd>
              </div>
            ))}
          </dl>
          <p className="mb-4 rounded-lg bg-blue-50 p-3 leading-6 text-blue-900">
            {available.length
              ? 'Files are sent to the analysis service for validation and scoring.'
              : 'No active models available. Check System Health.'}
          </p>
          <button
            className={`${primary} w-full`}
            disabled={pending || !files.length || !files.every(validFormat)}
            onClick={() =>
              onStart(
                files.map((x) => ({
                  file: x.file,
                  lane: models[x.model].id,
                })),
              )
            }
          >
            {pending ? 'Uploading…' : 'Start Analysis'} <ArrowRight size={17} />
          </button>
        </section>
        <section className={`${panel} p-5`}>
          <Heading title="File requirements" />
          <div className="mt-2 divide-y divide-edge">
            {lanes
              .map((lane) => ({ ...models.find((m) => m.id === lane.lane_id), formats: lane.formats }))
              .filter((m) => m.name)
              .map((m) => (
                <details key={m.name}>
                  <summary className="min-h-11 py-3 font-semibold">{m.name}</summary>
                  <p className="mb-3 leading-6 text-muted">
                    {m.formats.map((f) => f.toUpperCase()).join(', ')} · Required fields:{' '}
                    <span className="font-mono break-words">{m.columns.join(', ')}</span>
                  </p>
                </details>
              ))}
          </div>
        </section>
      </div>
    </div>
  )
}
export function Dialog({ title, children, onClose, wide = false }) {
  const ref = useRef(null)
  useEffect(() => {
    const el = ref.current
    const active = document.activeElement
    el?.showModal()
    return () => {
      el?.close()
      active?.focus()
    }
  }, [])
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose()
      }}
      className={`m-auto max-h-[91dvh] w-[calc(100%-24px)] overflow-auto rounded-2xl border border-edge bg-white text-ink shadow-2xl backdrop:bg-slate-900/35 ${wide ? 'max-w-5xl' : 'max-w-xl'}`}
    >
      <div className="flex items-center justify-between gap-2 border-b border-edge px-5 py-2">
        <h2 className="text-lg font-bold">{title}</h2>
        <button aria-label="Close dialog" className={control} onClick={onClose}>
          <X size={17} />
        </button>
      </div>
      <div className="p-5">{children}</div>
    </dialog>
  )
}
