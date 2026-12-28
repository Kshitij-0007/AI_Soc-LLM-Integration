import { useState } from 'react'
import { ArrowRight, FileText } from 'lucide-react'
import { Badge, Empty, Heading, panel, link, primary, control } from './dashboard'
import { Select, SearchBox, Dialog } from './workflows'
import { sourceName, fmt, clock, date, pct, label } from './soc-data'

export function Processing({ run, ready, open }) {
  if (!run) return <Empty text="Start an analysis to see job status." />
  const finished = run.jobs.filter((job) => ['done', 'failed'].includes(job.status)).length
  return (
    <section className={panel + ' p-5'}>
      <Heading
        title={finished + ' of ' + run.jobs.length + ' files finished'}
        description={run.run_id}
        action={<Badge text={label(run.status)} />}
      />
      <progress className="my-4 w-full accent-blue-600" max={run.jobs.length} value={finished} />
      {run.jobs.map((job) => (
        <article key={job.job_id} className="border-t border-edge py-4">
          <div className="flex items-center gap-3">
            <FileText className="text-brand" />
            <div className="flex-1 break-all">
              <b>{job.filename}</b>
              <p>{sourceName(job.lane_id)}</p>
            </div>
            <Badge text={label(job.status)} />
          </div>
          {job.rows_total != null && (
            <p className="mt-3 text-muted">
              {fmt(job.rows_total)} received · {fmt(job.rows_valid ?? 0)} valid ·{' '}
              {fmt(job.rows_rejected ?? 0)} rejected
            </p>
          )}
          {job.error && (
            <p role="alert" className="break-words text-red-800">
              {job.error}
            </p>
          )}
          {job.validation_report && (
            <details className="mt-2">
              <summary className="text-brand">Validation details</summary>
              <pre className="overflow-auto rounded bg-slate-50 p-2 text-xs">
                {JSON.stringify(job.validation_report, null, 2)}
              </pre>
            </details>
          )}
        </article>
      ))}
      {ready && (
        <button className={primary} onClick={open}>
          View results <ArrowRight size={16} />
        </button>
      )}
    </section>
  )
}

export function History({ history, open }) {
  if (!history.length) return <Empty text="Runs submitted in this tab will appear here." />
  return (
    <div className={panel + ' divide-y divide-edge'}>
      {history.map((run) => (
        <button
          key={run.run_id}
          className="flex w-full items-center gap-3 p-5 text-left hover:bg-blue-50"
          onClick={() => open(run.run_id)}
        >
          <div className="flex-1 break-all">
            <b>{run.jobs.map((j) => j.filename).join(', ')}</b>
            <p className="font-mono text-xs text-muted">{run.run_id}</p>
          </div>
          <Badge text={label(run.status)} />
          <ArrowRight size={16} />
        </button>
      ))}
    </div>
  )
}

export function Predictions({ rows, initial = -1, entity = '' }) {
  const [search, setSearch] = useState(entity)
  const [filter, setFilter] = useState(['All predictions', 'No Warning', 'Warning'][initial + 1])
  const [lane, setLane] = useState('All sources')
  const [min, setMin] = useState(0)
  const [page, setPage] = useState(0)
  const [item, setItem] = useState(null)
  const selected = rows.filter(
    (row) =>
      (filter === 'All predictions' || row.warning === (filter === 'Warning')) &&
      (lane === 'All sources' || lane === sourceName(row.lane)) &&
      row.confidence * 100 >= min &&
      [row.entity, row.tactic, row.predicted_class, row.unified_class]
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  )
  const size = 20
  const apply = (set) => (value) => {
    setPage(0)
    set(value)
  }
  const current = Math.min(page, Math.max(0, Math.ceil(selected.length / size) - 1))
  return (
    <section className={panel + ' min-w-0 p-5'}>
      <Heading title="Predictions" description={fmt(selected.length) + ' matching observations'} />
      <div className="my-4 flex flex-wrap items-center gap-2">
        <SearchBox placeholder="Entity, class or tactic" value={search} onChange={apply(setSearch)} />
        <Select
          label="Prediction status"
          options={['All predictions', 'No Warning', 'Warning']}
          value={filter}
          onChange={apply(setFilter)}
        />
        <Select
          label="Prediction source"
          options={['All sources', ...new Set(rows.map((row) => sourceName(row.lane)))]}
          value={lane}
          onChange={apply(setLane)}
        />
        <label className="flex items-center gap-2">
          Minimum confidence{' '}
          <input
            type="range"
            min="0"
            max="100"
            value={min}
            onChange={(e) => apply(setMin)(Number(e.target.value))}
          />
          {min}%
        </label>
      </div>
      <div className="overflow-auto">
        <table className="w-full min-w-[750px] text-left">
          <thead className="bg-slate-50">
            <tr>
              {['Entity', 'Window', 'Source', 'Class', 'Confidence', 'Tactic'].map((t) => (
                <th className="p-3" key={t}>
                  {t}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {selected.slice(current * size, (current + 1) * size).map((row, i) => (
              <tr className="border-t border-edge" key={i}>
                <td className="max-w-64 break-all px-3">
                  <button className={link + ' text-left'} onClick={() => setItem(row)}>
                    {row.entity}
                  </button>
                </td>
                <td>
                  {date(row.time)} {clock(row.time)}
                </td>
                <td>{sourceName(row.lane)}</td>
                <td className={row.warning ? 'text-amber-800' : 'text-emerald-800'}>
                  {row.predicted_class}
                </td>
                <td>{pct(row.confidence)}</td>
                <td>{row.tactic}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!selected.length && <Empty />}
      <div className="mt-3 flex items-center justify-end gap-3">
        <button className={control} disabled={!current} onClick={() => setPage(current - 1)}>
          Previous
        </button>
        {current + 1}
        <button
          className={control}
          disabled={(current + 1) * size >= selected.length}
          onClick={() => setPage(current + 1)}
        >
          Next
        </button>
      </div>
      {item && (
        <Dialog title="Classification probabilities" onClose={() => setItem(null)}>
          <Heading title={item.unified_class} description={item.entity} />
          {Object.entries(item.class_probabilities)
            .sort((a, b) => b[1] - a[1])
            .map(([k, v]) => (
              <div key={k} className="mt-3">
                <p className="flex justify-between">
                  {k}
                  <b>{pct(v)}</b>
                </p>
                <progress value={v} className="w-full accent-blue-600" />
              </div>
            ))}
          <p className="mt-3 text-muted">
            Confidence describes this prediction. Accuracy requires verified labels.
          </p>
        </Dialog>
      )}
    </section>
  )
}

export function Performance({ active }) {
  if (!Object.keys(active).length) return <Empty text="No model metrics available." />
  return Object.entries(active).map(([id, m]) => {
    const metrics = m.metrics?.holdout ?? m.metrics ?? {}
    const names = metrics.confusion_matrix_class_order ?? m.class_labels
    const percent = (value) => (Number.isFinite(value) ? pct(value) : '—')
    return (
      <section key={id} className={panel + ' overflow-auto p-5'}>
        <Heading
          title={sourceName(id) + ' · ' + m.version}
          description="Registered model evaluation"
          action={<Badge text="Active" />}
        />
        <div className="my-4 flex gap-6 text-base">
          <span>
            Accuracy <b>{percent(metrics.accuracy)}</b>
          </span>
          <span>
            Macro-F1 <b>{percent(metrics.macro_f1)}</b>
          </span>
        </div>
        <table className="w-full text-left">
          <thead>
            <tr>
              {['Class', 'Precision', 'Recall', 'F1', 'Support'].map((t) => (
                <th key={t} className="p-2">
                  {t}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {Object.entries(metrics.per_class ?? {}).map(([name, stats]) => (
              <tr key={name} className="border-t border-edge">
                {[
                  name,
                  percent(stats.precision),
                  percent(stats.recall),
                  percent(stats.f1),
                  stats.support,
                ].map((v, i) => (
                  <td key={i} className="p-2">
                    {v}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {Array.isArray(metrics.confusion_matrix) && (
          <details className="mt-4">
            <summary className="font-semibold text-brand">Confusion matrix</summary>
            <table className="mt-3 w-full text-center">
              <thead>
                <tr>
                  <th>Actual / predicted</th>
                  {names.map((k) => (
                    <th className="p-2" key={k}>
                      {k}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {metrics.confusion_matrix.map((r, i) => (
                  <tr key={i}>
                    <th>{names[i]}</th>
                    {r.map((n, j) => (
                      <td
                        className={'p-2 ' + (i === j ? 'bg-green-50' : n ? 'bg-amber-50' : '')}
                        key={j}
                      >
                        {n}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        )}
      </section>
    )
  })
}
