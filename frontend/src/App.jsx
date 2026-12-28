import { ArrowRight, CircleHelp, Shield, Upload } from 'lucide-react'
import { Workspace, entries, headers } from './Workspace'
import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import {
  Badge,
  control,
  Distribution,
  Empty,
  Heading,
  Metrics,
  ModelCards,
  panel,
  primary,
  RangeSelect,
  RiskPanels,
  summarize,
} from './dashboard'
import { hour, models, sourceName, fmt } from './soc-data'
import { useAnalysis } from './useAnalysis'
import { Dialog, Evidence, IncidentTable, SearchBox, UploadPage } from './workflows'
import { Processing, History, Predictions, Performance } from './AnalysisViews'
const ActivityChart = lazy(() => import('./Timeline'))
function Timeline(props) {
  return (
    <Suspense fallback={<div className={panel + ' min-h-64'} aria-label="Loading chart" />}>
      <ActivityChart {...props} />
    </Suspense>
  )
}

const getPage = () => {
  const page = window.location.hash.slice(1)
  return Object.hasOwn(headers, page) ? page : 'dashboard'
}
export default function App() {
  const [page, setPage] = useState(getPage)
  const {
    health,
    active,
    lanes,
    run,
    rows: allRows,
    incidents,
    history,
    error,
    refresh,
    start,
    select,
    pending,
    ready,
    capped,
  } = useAnalysis()
  const [range, setRange] = useState('All data')
  const [modal, setModal] = useState('')
  const [detail, setDetail] = useState(null)
  const [q, setQ] = useState('')
  const [pred, setPred] = useState(-1)
  const [level, setLevel] = useState('All severities')
  const [family, setFamily] = useState('All tactics')
  const [seen, setSeen] = useState(false)
  const [showHints, setShowHints] = useState(true)
  useEffect(() => {
    const sync = () => setPage(getPage())
    window.addEventListener('hashchange', sync)
    return () => window.removeEventListener('hashchange', sync)
  }, [])
  useEffect(() => {
    const shortcut = (e) => {
      if (
        e.key === '/' &&
        !modal &&
        !(
          e.target instanceof HTMLElement &&
          e.target.matches('input, textarea, select, [contenteditable]')
        )
      ) {
        e.preventDefault()
        setModal('search')
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [modal])
  const go = (next) => {
    setPage(next)
    window.location.hash = next

    setModal('')
    setQ('')
    window.scrollTo({
      top: 0,
      behavior: 'instant',
    })
  }
  const openIncident = (x) => {
    setDetail(x)
    setModal('incident')
  }
  const openPred = (i) => {
    setPred(i)
    go('predictions')
  }
  const openIncidents = (tactic = 'All tactics', severity = 'All severities') => {
    setFamily(tactic)
    setLevel(severity)
    go('incidents')
  }
  const modelId = page.startsWith('model-') ? Number(page.split('-')[1]) : -1
  const laneIncidents =
    modelId < 0 ? incidents : incidents.filter((x) => x.sources.includes(models[modelId].id))
  const rows = useMemo(() => {
    const scoped = modelId < 0 ? allRows : allRows.filter((row) => row.model === modelId)
    const span = {
      'Last hour': 1,
      'Last 6 hours': 6,
      'Last 24 hours': 24,
      'Last 7 days': 168,
    }[range]
    if (!span) return scoped
    const end = scoped.reduce((n, row) => (Number.isFinite(row.time) ? Math.max(n, row.time) : n), 0)
    return scoped.filter((row) => row.time >= end - span * hour)
  }, [range, allRows, modelId])
  const totals = summarize(rows)
  const filterPredictions = (index) => {
    if (modelId < 0) return openPred(index)
    setPred(index)
    setModal('lane-predictions')
  }
  const reset = () => {
    setRange('All data')
    setSeen(false)
    setDetail(null)
    setPred(-1)
    setFamily('All tactics')
    setLevel('All severities')
  }
  const analyze = async (files) => {
    if (await start(files)) {
      reset()
      go('processing')
    }
  }
  const activeIssue = run?.jobs.some((job) => job.status === 'failed')
  const chart = (
    <Timeline rows={rows} range={range} onRange={setRange} onExpand={() => setModal('chart')} />
  )
  const query = q.trim().toLowerCase()
  const foundPages = entries.filter((x) => x[1].toLowerCase().includes(query)).slice(0, 5)
  const foundIncidents = incidents
    .filter((x) => `${x.id} ${x.entity} ${x.tactic}`.toLowerCase().includes(query))
    .slice(0, 5)
  const unread = incidents.filter((x) => x.severity === 'Critical')
  return (
    <Workspace
      page={page}
      go={go}
      openIncidents={openIncidents}
      openPred={openPred}
      health={health}
      modelCount={Object.keys(active).length}
      refresh={refresh}
      setModal={setModal}
      seen={seen}
      alertCount={unread.length}
    >
      <main className="mx-auto max-w-[1720px] space-y-5 px-4 pt-6 pb-8 sm:px-6 xl:px-7">
        <div className="flex flex-wrap items-end justify-between gap-x-5 gap-y-3">
          <div className="min-w-0">
            <div className="mb-2 flex flex-wrap items-center gap-2 text-xs font-bold tracking-[.11em] text-blue-800 uppercase">
              <Shield size={13} /> Security Operations{' '}
              <span className="ml-1 rounded-full border border-blue-100 bg-blue-50 px-2 py-0.5 text-[11px] tracking-normal normal-case text-blue-800">
                {run ? run.run_id.slice(0, 8) : 'Local workspace'}
              </span>
            </div>
            <h1 className="text-[29px] leading-tight font-extrabold tracking-[-.047em] text-ink lg:text-[32px]">
              {headers[page][0]}
            </h1>
            <p className="mt-1.5 max-w-3xl leading-6 text-muted">{headers[page][1]}</p>
          </div>
          {run && (
            <button className={control} onClick={() => go('processing')}>
              Run {run.run_id.slice(0, 8)} <Badge text={run.status} />
            </button>
          )}
        </div>
        {error && (
          <div
            role="alert"
            className="flex items-center justify-between rounded-xl border border-red-200 bg-red-50 px-4 text-red-800"
          >
            {error}
            <button className={control} onClick={refresh}>
              Retry
            </button>
          </div>
        )}
        {activeIssue && page !== 'processing' && (
          <button className="text-amber-800 underline" onClick={() => go('processing')}>
            One or more files failed. Review jobs
          </button>
        )}
        {capped.length > 0 && (
          <p className="rounded-lg bg-amber-50 p-3 text-amber-900">
            Showing up to 10,000 predictions per source. Limit reached for{' '}
            {capped.map(sourceName).join(', ')}.
          </p>
        )}
        {(page === 'dashboard' || modelId >= 0) && (
          <>
            {!run ? (
              <div className={panel + ' flex flex-wrap items-center justify-between gap-4 p-5'}>
                <Heading
                  title="Analyze your first log file"
                  description="Choose a model for each file to see results from the analysis service."
                />
                <button className={primary} onClick={() => go('new')}>
                  Add files <Upload size={16} />
                </button>
              </div>
            ) : !ready ? (
              <Processing run={run} ready={false} />
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2 text-muted">
                <span>
                  {fmt(
                    run.jobs
                      .filter(
                        (j) => j.status === 'done' && (modelId < 0 || models[modelId].id === j.lane_id),
                      )
                      .reduce((n, j) => n + j.rows_valid, 0),
                  )}{' '}
                  valid input rows · Range filters loaded predictions only. Incidents cover the whole
                  run.
                </span>
                <RangeSelect range={range} onRange={setRange} />
              </div>
            )}
            {ready && (
              <Metrics
                rows={rows}
                incidents={laneIncidents}
                onFilter={filterPredictions}
                onCritical={() => openIncidents('All tactics', 'Critical')}
              />
            )}
            {modelId < 0 && (
              <ModelCards
                rows={rows}
                incidents={incidents}
                active={active}
                onModel={(i) => go('model-' + i)}
              />
            )}
            {modelId >= 0 && (
              <section className={panel + ' p-5'}>
                <Heading
                  title={models[modelId].title}
                  description={
                    active[models[modelId].id]?.class_labels?.join(' · ') || 'No active model'
                  }
                />
              </section>
            )}
            {ready && (
              <>
                <div className="grid gap-4 lg:grid-cols-[minmax(0,1.95fr)_minmax(0,1fr)]">
                  {chart}
                  <Distribution counts={totals.counts} onFilter={filterPredictions} />
                </div>
                {modelId >= 0 ? (
                  <Predictions key={modelId} rows={rows} />
                ) : (
                  <>
                    <RiskPanels
                      incidents={incidents}
                      onIncident={openIncident}
                      onFamily={openIncidents}
                    />
                    <IncidentTable
                      items={incidents}
                      onIncident={openIncident}
                      openAll={() => openIncidents()}
                      compact
                    />
                  </>
                )}
                {showHints && (
                  <p className="flex items-center gap-2 text-sm text-muted">
                    <CircleHelp size={16} className="shrink-0 text-brand" />
                    No Warning means the model did not flag an observation. It is not a guarantee of
                    safety.
                  </p>
                )}
              </>
            )}
          </>
        )}
        {page === 'new' && (
          <UploadPage onStart={analyze} lanes={lanes} active={active} pending={pending} />
        )}
        {page === 'processing' && <Processing run={run} ready={ready} open={() => go('dashboard')} />}
        {page === 'history' && (
          <History
            history={history}
            open={(id) => {
              reset()
              select(id)
              go('processing')
            }}
          />
        )}
        {page === 'incidents' && (
          <IncidentTable
            key={family + level}
            initialLevel={level}
            family={family}
            items={incidents}
            onIncident={openIncident}
          />
        )}
        {page === 'predictions' && (
          <>
            <RangeSelect range={range} onRange={setRange} />
            <Predictions key={pred} rows={rows} initial={pred} />
          </>
        )}
        {page === 'performance' && <Performance active={active} />}
        {page === 'mitre' && (
          <RiskPanels incidents={incidents} onIncident={openIncident} onFamily={openIncidents} />
        )}
        {page === 'health' && (
          <section className={panel + ' space-y-4 p-5'}>
            <Heading
              title="Analysis service"
              description={health ? 'Database connected' : 'Connection unavailable'}
              action={
                <button className={control} onClick={refresh}>
                  Refresh
                </button>
              }
            />
            {lanes.map((l) => (
              <div key={l.lane_id} className="flex justify-between border-t border-edge pt-4">
                {l.display_name}
                <Badge text={l.is_enabled && active[l.lane_id] ? 'Active' : 'Unavailable'} />
              </div>
            ))}
          </section>
        )}
        {page === 'settings' && (
          <label className={panel + ' flex items-center gap-3 p-5'}>
            <input
              type="checkbox"
              checked={showHints}
              onChange={(e) => setShowHints(e.target.checked)}
            />
            Show dashboard guidance
          </label>
        )}
        {['knowledge', 'recommendations', 'reports'].includes(page) && (
          <div className={panel}>
            <Empty text="This feature is not configured for the current service." />
          </div>
        )}
        <footer className="border-t border-edge py-4 text-xs text-muted">
          AI-SOC · Local workspace
        </footer>
      </main>
      {modal === 'search' && (
        <Dialog
          title="Search workspace"
          onClose={() => {
            setModal('')
            setQ('')
          }}
        >
          <SearchBox value={q} onChange={setQ} placeholder="Search screens, incident IDs or entities…" />
          <div className="mt-3 space-y-1">
            {foundPages.map(([Icon, text, id]) => (
              <button
                className="flex min-h-11 w-full items-center gap-3 rounded-lg px-2 text-left hover:bg-blue-50"
                key={id}
                onClick={() => go(id)}
              >
                <Icon size={17} className="text-brand" />
                <strong className="flex-1">{text}</strong>
                <ArrowRight size={15} className="text-muted" />
              </button>
            ))}
            {query &&
              foundIncidents.map((x) => (
                <button
                  key={x.id}
                  className="flex min-h-11 w-full items-center justify-between gap-2 rounded-lg px-2 text-left hover:bg-blue-50"
                  onClick={() => {
                    setQ('')
                    openIncident(x)
                  }}
                >
                  <span>
                    <strong className="font-mono">{x.id}</strong> · {x.tactic}
                  </span>
                  <Badge text={x.severity} />
                </button>
              ))}
            {query && !foundPages.length && !foundIncidents.length && (
              <Empty text="No matching screens or incidents." />
            )}
          </div>
        </Dialog>
      )}
      {modal === 'notifications' && (
        <Dialog title="Critical incidents" onClose={() => setModal('')}>
          <button className={control} onClick={() => setSeen(true)}>
            Mark as read
          </button>
          {unread.length ? (
            unread.map((x) => (
              <button key={x.id} className="block py-3" onClick={() => openIncident(x)}>
                {x.entity} · {x.tactic}
              </button>
            ))
          ) : (
            <Empty text="No critical incidents loaded." />
          )}
        </Dialog>
      )}
      {modal === 'incident' && detail && (
        <Dialog title="Incident details" onClose={() => setModal('')}>
          <Evidence item={detail} action={<Predictions rows={allRows} entity={detail.entity} />} />
        </Dialog>
      )}
      {modal === 'chart' && (
        <Dialog title="Activity" wide onClose={() => setModal('')}>
          <Timeline rows={rows} range={range} onRange={setRange} large />
        </Dialog>
      )}
      {modal === 'lane-predictions' && (
        <Dialog title="Filtered predictions" wide onClose={() => setModal('')}>
          <Predictions rows={rows} initial={pred} />
        </Dialog>
      )}
    </Workspace>
  )
}
