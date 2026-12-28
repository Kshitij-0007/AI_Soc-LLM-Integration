import {
  Activity,
  Bell,
  BookOpen,
  ChartNoAxesCombined,
  ChevronRight,
  Cloud,
  FileBarChart,
  FileClock,
  LayoutDashboard,
  Menu,
  Monitor,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  Sparkles,
  Target,
  Upload,
  X,
} from 'lucide-react'
import { useState, useEffect } from 'react'
import { primary, control } from './dashboard'
const groups = [
  {
    title: 'Main menu',
    entries: [
      [LayoutDashboard, 'Dashboard', 'dashboard'],
      [Upload, 'New Analysis', 'new'],
      [FileClock, 'Analysis History', 'history'],
      [ShieldAlert, 'Security Incidents', 'incidents'],
      [Search, 'Prediction Explorer', 'predictions'],
    ],
  },
  {
    title: 'Detection models',
    entries: [
      [Network, 'NetFlow', 'model-0'],
      [Monitor, 'SIEM / EDR', 'model-1'],
      [Cloud, 'Cloud Entity', 'model-2'],
    ],
  },
  {
    title: 'Intelligence',
    entries: [
      [Target, 'MITRE ATT&CK', 'mitre'],
      [ChartNoAxesCombined, 'Model Performance', 'performance'],
      [BookOpen, 'Knowledge Base', 'knowledge'],
      [Sparkles, 'AI Recommendations', 'recommendations'],
    ],
  },
  {
    title: 'Management',
    entries: [
      [FileBarChart, 'Reports', 'reports'],
      [Activity, 'System Health', 'health'],
      [Settings, 'Settings', 'settings'],
    ],
  },
]
export const entries = groups.flatMap((g) => [...g.entries])
export const headers = {
  dashboard: [
    'Security Overview',
    'Monitor threats, investigate incidents and analyze security activity across your infrastructure.',
  ],
  new: [
    'Analyze Security Logs',
    'Upload security logs and validate their structure against a detection model.',
  ],
  incidents: ['Security Incidents', 'Review correlated activity for the selected analysis.'],
  history: ['Analysis History', 'Last known job states from this tab. Select a run to refresh it.'],
  predictions: ['Prediction Explorer', 'Explore classified observations across your detection lanes.'],
  'model-0': [
    'NetFlow Intelligence',
    'Explore network traffic, flow observations and related security incidents.',
  ],
  'model-1': [
    'SIEM / EDR Intelligence',
    'Explore Windows events, host activity windows and endpoint risk.',
  ],
  'model-2': [
    'Cloud Entity Intelligence',
    'Explore CloudTrail events, principal activity and AWS security findings.',
  ],
  mitre: ['MITRE ATT&CK', 'Explore tactic mappings for the current set of correlated incidents.'],
  performance: [
    'Model Performance',
    'Inspect evaluation metrics, classification errors and model targets.',
  ],
  knowledge: ['Knowledge Base', 'Explore the planned analyst feedback and model approval workflow.'],
  recommendations: ['AI Recommendations', 'Guidance from the reporting service.'],
  reports: ['Security Reports', 'Report generation is not configured.'],
  health: ['System Health', 'Website connection to the analysis service and database.'],
  settings: ['Workspace Settings', 'Display preferences for this session.'],
  processing: ['Analysis Processing', 'Track file validation and scoring.'],
}
function Logo() {
  return (
    <span className="grid size-10 shrink-0 place-items-center rounded-[11px] bg-brand text-white shadow-[0_3px_8px_#2563eb38]">
      <svg width="26" height="26" viewBox="0 0 28 28" fill="none" aria-hidden="true">
        <path
          d="M14 3.7 22.5 7v6.4c0 5-3.4 8.2-8.5 10.8-5.1-2.6-8.5-5.8-8.5-10.8V7L14 3.7Z"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
        <path d="m10.5 14 3.5-3.1 3.5 3.1m-3.5-3.1v6.2" stroke="currentColor" strokeWidth="1.25" />
        <circle cx="14" cy="10.5" r="1.35" fill="white" />
        <circle cx="10.4" cy="14" r="1.2" fill="white" />
        <circle cx="17.6" cy="14" r="1.2" fill="white" />
        <circle cx="14" cy="17.2" r="1.2" fill="white" />
      </svg>
    </span>
  )
}
const iconControl = `${control} size-11 shrink-0 px-0`

export function Workspace({
  page,
  go: navigate,
  openIncidents,
  openPred,
  health,
  modelCount,
  refresh,
  setModal,
  seen,
  alertCount,
  children,
}) {
  const [collapsed, setCollapsed] = useState(false)
  const [mobile, setMobile] = useState(false)
  const label = entries.find((e) => e[2] === page)?.[1] ?? headers[page][0]

  const go = (id) => {
    setMobile(false)
    navigate(id)
  }
  useEffect(() => {
    const close = (e) => {
      if (e.key === 'Escape') setMobile(false)
    }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [])
  return (
    <div className="min-h-screen">
      {mobile && (
        <button
          aria-label="Close navigation overlay"
          className="fixed inset-0 z-30 bg-slate-900/35 lg:hidden"
          onClick={() => setMobile(false)}
        />
      )}
      <aside
        aria-label="Main navigation"
        className={`fixed inset-y-0 left-0 z-40 flex w-[232px] flex-col border-r border-edge bg-white transition-[width,transform] ${mobile ? 'translate-x-0' : 'invisible -translate-x-full lg:visible lg:translate-x-0'} ${collapsed ? 'lg:w-[74px]' : 'lg:w-[232px]'}`}
      >
        <div
          className={`flex h-[73px] shrink-0 items-center gap-3 border-b border-edge px-4 ${collapsed ? 'lg:justify-center lg:px-0' : ''}`}
        >
          <button
            aria-label="AI-SOC dashboard"
            onClick={() => go('dashboard')}
            className="flex min-h-11 min-w-0 items-center gap-3 text-left"
          >
            <Logo />
            <span className={collapsed ? 'lg:hidden' : ''}>
              <strong className="block text-[21px] leading-6 font-extrabold tracking-[-.06em] text-navy">
                AI-SOC
              </strong>
              <span className="block whitespace-nowrap text-xs font-medium text-muted">
                Security Operations Center
              </span>
            </span>
          </button>
          <button
            aria-label="Close navigation"
            className="ml-auto grid size-11 shrink-0 place-items-center lg:hidden"
            onClick={() => setMobile(false)}
          >
            <X size={18} />
          </button>
        </div>
        <nav className="flex-1 overflow-y-auto px-3 pt-4 pb-2">
          {groups.map((g) => (
            <div className="mb-3 last:mb-0" key={g.title}>
              <p
                className={`h-6 px-2 text-[11px] font-bold tracking-[.095em] text-slate-500 uppercase ${collapsed ? 'lg:invisible lg:h-2' : ''}`}
              >
                {g.title}
              </p>
              {g.entries.map(([Icon, text, id]) => {
                const active = page === id || (id === 'new' && page === 'processing')
                return (
                  <button
                    title={text}
                    aria-label={text}
                    aria-current={active ? 'page' : undefined}
                    onClick={() => {
                      setMobile(false)
                      if (id === 'incidents') openIncidents()
                      else if (id === 'predictions') openPred(-1)
                      else {
                        go(id)
                      }
                    }}
                    key={id}
                    className={`relative flex min-h-[39px] w-full items-center gap-2.5 rounded-lg px-2.5 text-left text-sm font-medium transition-colors ${active ? 'bg-[#eaf2ff] font-semibold text-blue-800' : 'text-slate-700 hover:bg-blue-50'} ${collapsed ? 'lg:justify-center lg:px-0' : ''}`}
                  >
                    <Icon size={17} strokeWidth={1.85} className="shrink-0 text-brand" />
                    <span className={collapsed ? 'lg:hidden' : ''}>{text}</span>
                    {active && (
                      <span
                        className={`absolute right-2 size-1.5 rounded-full bg-brand ${collapsed ? 'lg:right-1' : ''}`}
                      />
                    )}
                  </button>
                )
              })}
            </div>
          ))}
        </nav>
        <div className="shrink-0 border-t border-edge p-3">
          <button
            title="View system health"
            aria-label="View system health"
            onClick={() => go('health')}
            className={`mb-3 w-full rounded-lg border border-edge bg-slate-50 px-3 py-2.5 text-left hover:border-blue-200 ${collapsed ? 'lg:grid lg:place-items-center lg:px-0' : ''}`}
          >
            <span className="flex items-center gap-2 font-semibold text-slate-700">
              <i className="size-2 shrink-0 rounded-full bg-brand" />
              <span className={collapsed ? 'lg:hidden' : ''}>
                {health ? 'Connected' : 'Service unavailable'}
              </span>
            </span>
            <span className={`mt-1 block text-xs leading-5 text-muted ${collapsed ? 'lg:hidden' : ''}`}>
              {modelCount} registered models
            </span>
          </button>
        </div>
      </aside>
      <div className={`min-w-0 transition-[margin] ${collapsed ? 'lg:ml-[74px]' : 'lg:ml-[232px]'}`}>
        <header className="sticky top-0 z-20 flex h-[65px] items-center justify-between gap-3 border-b border-edge bg-white px-3 sm:px-5 xl:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <button
              className={`${iconControl} lg:hidden`}
              aria-label="Open navigation"
              onClick={() => setMobile(true)}
            >
              <Menu size={18} />
            </button>
            <button
              className="hidden size-10 shrink-0 place-items-center rounded-lg text-muted hover:bg-blue-50 lg:grid"
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              aria-expanded={!collapsed}
              onClick={() => setCollapsed(!collapsed)}
            >
              {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
            </button>
            <div className="hidden min-w-0 items-center gap-2 md:flex">
              <span className="hidden whitespace-nowrap text-muted xl:inline">Workspace</span>
              <ChevronRight size={14} className="hidden shrink-0 text-slate-400 xl:inline" />
              <span className="truncate font-semibold">{label}</span>
            </div>
          </div>
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <button
              className="hidden h-10 w-64 items-center gap-2 rounded-lg border border-edge bg-slate-50 px-3 text-left text-muted hover:bg-blue-50 lg:flex 2xl:w-80"
              onClick={() => setModal('search')}
            >
              <Search size={16} /> <span className="flex-1">Search workspace…</span>
              <span className="rounded border border-edge bg-white px-1.5 py-0.5 font-mono text-xs">
                /
              </span>
            </button>
            <button
              aria-label="Search workspace"
              className={`${iconControl} lg:hidden`}
              onClick={() => setModal('search')}
            >
              <Search size={17} />
            </button>
            <button
              className={control + ' max-sm:hidden'}
              title="System health"
              onClick={() => go('health')}
            >
              <Activity size={16} />
              <span className="hidden md:block">{health ? 'Online' : 'Unavailable'}</span>
            </button>
            <button
              aria-label={`Notifications${seen ? '' : `, ${alertCount} unread`}`}
              className="relative grid size-11 shrink-0 place-items-center rounded-lg text-slate-600 hover:bg-blue-50"
              onClick={() => setModal('notifications')}
            >
              <Bell size={19} />
              {!seen && alertCount > 0 && (
                <span className="absolute top-1 right-1 grid min-w-4 place-items-center rounded-full border border-white bg-red-600 px-0.5 text-[11px] leading-[14px] font-semibold text-white">
                  {alertCount}
                </span>
              )}
            </button>
            <button aria-label="Refresh" className={iconControl} onClick={refresh}>
              <RefreshCw size={16} />
            </button>
            <button
              aria-label="Start new analysis"
              className={`${primary} whitespace-nowrap`}
              onClick={() => go('new')}
            >
              <Upload size={16} />
              <span className="hidden sm:inline">New Analysis</span>
            </button>
          </div>
        </header>

        {children}
      </div>
    </div>
  )
}
