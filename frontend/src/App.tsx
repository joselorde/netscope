import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Gauge,
  GitCompare,
  Globe,
  HeartPulse,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  Play,
  Power,
  Radar,
  Search,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Sun,
  Terminal,
  Wifi,
  X,
  XCircle,
} from 'lucide-react';
import { api, Device, NetworkInterface, ScanStatus } from './api';
import { AiAdvisorView } from './components/AiAdvisorView';
import { BeforeAfterView } from './components/BeforeAfterView';
import { DiagnosticsView, DiagTab } from './components/DiagnosticsView';
import { ExportsHistoryView, InfraView, LocalPcView } from './components/InfraPcView';
import { LookupView } from './components/LookupView';
import { MonitoringView } from './components/MonitoringView';
import { OptionsModal } from './components/OptionsModal';
import { ResilienceView } from './components/ResilienceView';
import { DeviceIcon, ScannerView } from './components/ScannerView';
import { SecurityView } from './components/SecurityView';
import { SpeedtestView } from './components/SpeedtestView';
import { VlanConfigAuditView } from './components/VlanConfigAuditView';
import { WolView } from './components/WolView';
import { ZenmapView } from './components/ZenmapView';
import { Lang, translations } from './i18n';

class ViewErrorBoundary extends React.Component<
  { children: React.ReactNode; resetKey: string },
  { error: Error | null }
> {
  constructor(props: any) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }
  render() {
    if (this.state.error) {
      return (
        <div className="panel p-6 border-rose-300 dark:border-rose-800 space-y-2">
          <div className="font-bold text-rose-600">Erro ao renderizar esta vista</div>
          <pre className="text-xs font-mono text-slate-600 dark:text-slate-300 whitespace-pre-wrap">
            {String(this.state.error.message || this.state.error)}
          </pre>
          <button onClick={() => this.setState({ error: null })} className="btn-secondary text-xs">
            Tentar novamente
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

type NavPage =
  | 'overview'
  | 'scanner'
  | 'wol'
  | 'zenmap'
  | 'diagnostics'
  | 'speedtest'
  | 'lookup'
  | 'traffic'
  | 'infra'
  | 'security'
  | 'beforeafter'
  | 'vlanconfig'
  | 'resilience'
  | 'ai'
  | 'pc'
  | 'exports';

export default function App() {
  const [lang, setLang] = useState<Lang>('pt');
  const [dark, setDark] = useState(false); // Default: Azul & Branco
  const [page, setPage] = useState<NavPage>('overview');
  const [diagTab, setDiagTab] = useState<DiagTab>('dns');
  const [diagHost, setDiagHost] = useState('');
  const [lookupHost, setLookupHost] = useState('');
  const [optionsOpen, setOptionsOpen] = useState(false);
  const [zebraStriping, setZebraStriping] = useState(true);
  // Off-canvas sidebar state (only used below md)
  const [navOpen, setNavOpen] = useState(false);

  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [audit, setAudit] = useState<any>(null);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [scanStatus, setScanStatus] = useState<ScanStatus>({
    running: false,
    phase: 'idle',
    completed: 0,
    total: 0,
    found: 0,
    target: '',
    error: '',
  });
  const [slowness, setSlowness] = useState<any>(null);
  const [slownessLoading, setSlownessLoading] = useState(false);

  const [latestTraffic, setLatestTraffic] = useState<any>(null);
  const [trafficHistory, setTrafficHistory] = useState<{ timestamp: string; rx: number; tx: number }[]>([]);
  const [toast, setToast] = useState<string>('');

  const t = translations[lang];

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(''), 4000);
  };

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
  }, [dark]);

  // Drawer: Escape to close, lock body scroll while open
  useEffect(() => {
    if (!navOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setNavOpen(false);
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [navOpen]);

  // Drawer is irrelevant at md+; close it if the viewport grows (rotation, resize)
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 768px)');
    const onChange = () => {
      if (mq.matches) setNavOpen(false);
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const refreshAll = async () => {
    const [ifaces, devs, sec, cfg] = await Promise.all([
      api.getInterfaces().catch(() => []),
      api.getDevices().catch(() => []),
      api.getSecurityAudit().catch(() => null),
      api.getSettings().catch(() => ({} as Record<string, any>)),
    ]);
    setInterfaces(ifaces);
    setDevices(devs);
    setAudit(sec);
    if (cfg && typeof cfg.zebra_striping === 'boolean') setZebraStriping(cfg.zebra_striping);
    if (!selectedTarget) {
      const active = ifaces.find((i) => i.is_up && i.subnet);
      if (active) setSelectedTarget(active.subnet);
    }
  };

  useEffect(() => {
    refreshAll();
  }, []);

  // Poll scan status while scanning
  useEffect(() => {
    if (!scanStatus.running) return;
    const id = setInterval(async () => {
      try {
        const st = await api.getScanStatus();
        setScanStatus(st);
        if (!st.running) {
          refreshAll();
          showToast(
            lang === 'pt'
              ? `Scan concluído: ${st.found} dispositivos encontrados.`
              : `Scan finished: ${st.found} devices found.`
          );
        }
      } catch {
        // ignore
      }
    }, 900);
    return () => clearInterval(id);
  }, [scanStatus.running, lang]);

  // Live traffic WebSocket (authenticated via short-lived single-use ticket)
  useEffect(() => {
    let ws: WebSocket | null = null;
    let cancelled = false;
    (async () => {
      try {
        const { ticket } = await api.getWsTicket();
        if (cancelled) return;
        const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
        ws = new WebSocket(`${proto}://${window.location.host}/ws/traffic?ticket=${encodeURIComponent(ticket)}`);
        ws.onmessage = (ev) => {
          try {
            const data = JSON.parse(ev.data);
            const rx = Number(data.total_rx_kbps ?? data.rx_kbps ?? 0);
            const tx = Number(data.total_tx_kbps ?? data.tx_kbps ?? 0);
            setLatestTraffic({ ...data, rx_kbps: rx, tx_kbps: tx });
            setTrafficHistory((prev) => [
              ...prev.slice(-29),
              {
                timestamp: data.timestamp || new Date().toLocaleTimeString([], { hour12: false }),
                rx,
                tx,
              },
            ]);
          } catch {
            // ignore
          }
        };
      } catch {
        // ignore ticket/ws failure
      }
    })();
    return () => {
      cancelled = true;
      ws?.close();
    };
  }, []);

  const handleStartScan = async (opts: { target: string; ports: number[] | null; scan_shares: boolean; grab_banners: boolean }) => {
    try {
      await api.startScan(opts);
      const st = await api.getScanStatus();
      setScanStatus(st);
      setPage('scanner');
    } catch (e: any) {
      showToast(String(e.message || e));
    }
  };

  const handleQuickScan = () => {
    const target = selectedTarget || interfaces.find((i) => i.is_up && i.subnet)?.subnet || '192.168.1.0/24';
    handleStartScan({ target, ports: null, scan_shares: true, grab_banners: true });
  };

  const handleSlowness = async () => {
    setSlownessLoading(true);
    try {
      setSlowness(await api.runSlowness());
    } catch (e: any) {
      showToast(String(e.message || e));
    } finally {
      setSlownessLoading(false);
    }
  };

  const handleJumpDiag = (tab: 'ping' | 'traceroute' | 'testport' | 'dns', host: string) => {
    setDiagTab(tab);
    setDiagHost(host);
    setPage('diagnostics');
  };

  const handleJumpLookup = (host: string) => {
    setLookupHost(host);
    setPage('lookup');
  };

  const navGroups: { title: string; items: { id: NavPage; label: string; icon: any }[] }[] = [
    {
      title: lang === 'pt' ? 'REDE' : 'NETWORK',
      items: [
        { id: 'overview', label: t.navOverview, icon: LayoutDashboard },
        { id: 'scanner', label: t.navScanner, icon: Radar },
        { id: 'wol', label: 'Wake-on-LAN', icon: Power },
        { id: 'zenmap', label: lang === 'pt' ? 'Topologia & Nmap' : 'Topology & Nmap', icon: Network },
      ],
    },
    {
      title: lang === 'pt' ? 'FERRAMENTAS' : 'TOOLS',
      items: [
        { id: 'diagnostics', label: t.navDiagnostics, icon: Terminal },
        { id: 'speedtest', label: lang === 'pt' ? 'Speedtest Net' : 'Speedtest', icon: Gauge },
        { id: 'lookup', label: lang === 'pt' ? 'Lookup & Remoto' : 'Lookup & Remote', icon: Search },
        { id: 'traffic', label: t.navTraffic, icon: Wifi },
        { id: 'infra', label: t.navInfra, icon: Server },
      ],
    },
    {
      title: lang === 'pt' ? 'AUDITORIA & IA' : 'AUDIT & AI',
      items: [
        { id: 'security', label: t.navSecurity, icon: Shield },
        { id: 'beforeafter', label: lang === 'pt' ? 'Antes vs. Depois' : 'Before vs. After', icon: GitCompare },
        { id: 'vlanconfig', label: lang === 'pt' ? 'VLAN & Config' : 'VLAN & Config', icon: ShieldCheck },
        { id: 'resilience', label: lang === 'pt' ? 'Resiliência SLA' : 'Resilience SLA', icon: HeartPulse },
        { id: 'ai', label: lang === 'pt' ? 'Assistente IA' : 'AI Advisor', icon: Sparkles },
      ],
    },
    {
      title: lang === 'pt' ? 'SISTEMA' : 'SYSTEM',
      items: [
        { id: 'pc', label: t.navLocalPc, icon: Cpu },
        { id: 'exports', label: t.navExports, icon: Download },
      ],
    },
  ];

  const allNavItems = navGroups.flatMap((g) => g.items);
  const currentTitle = allNavItems.find((i) => i.id === page)?.label || 'NetScope';
  const onlineCount = devices.filter((d) => d.status === 'online').length;
  const criticalCount = devices.filter((d) => d.criticality === 'critical').length;
  const score = audit?.score ?? 100;

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Drawer overlay (phones only) */}
      {navOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-950/50 backdrop-blur-sm md:hidden"
          onClick={() => setNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar: off-canvas drawer below md, static column at md+ */}
      <aside
        id="app-sidebar"
        aria-label={lang === 'pt' ? 'Navegação principal' : 'Main navigation'}
        className={`w-60 shrink-0 border-r border-slate-200/90 dark:border-slate-800/90 bg-white dark:bg-slate-900/95 flex flex-col max-md:fixed max-md:inset-y-0 max-md:left-0 max-md:z-50 max-md:w-[min(17rem,85vw)] max-md:bg-white max-md:dark:bg-slate-900 max-md:shadow-2xl max-md:transition-[translate,visibility] max-md:duration-200 ${
          navOpen ? '' : 'max-md:-translate-x-full max-md:invisible'
        }`}
      >
        <div className="p-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-600 to-sky-500 text-white flex items-center justify-center shadow-md shadow-blue-500/20 shrink-0">
            <Radar size={22} />
          </div>
          <div className="min-w-0">
            <div className="font-extrabold text-base tracking-tight text-slate-900 dark:text-white leading-tight">
              NetScope <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-blue-100 dark:bg-blue-900/60 text-blue-700 dark:text-blue-300 align-middle">v2.0</span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">{t.appTagline}</div>
          </div>
          <button
            type="button"
            onClick={() => setNavOpen(false)}
            className="md:hidden ml-auto shrink-0 w-10 h-10 inline-flex items-center justify-center rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            aria-label={lang === 'pt' ? 'Fechar menu' : 'Close menu'}
            title={lang === 'pt' ? 'Fechar menu' : 'Close menu'}
          >
            <X size={20} />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-4">
          {navGroups.map((group) => (
            <div key={group.title} className="space-y-0.5">
              <div className="px-2.5 pb-1 text-[10px] font-bold tracking-wider uppercase text-slate-400 dark:text-slate-500">
                {group.title}
              </div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = page === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      setPage(item.id);
                      setNavOpen(false);
                    }}
                    aria-current={active ? 'page' : undefined}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 max-md:py-2.5 max-md:text-sm rounded-xl text-[13px] font-medium text-left whitespace-nowrap transition cursor-pointer ${
                      active
                        ? 'bg-blue-600 text-white shadow-sm shadow-blue-600/25'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-blue-50/80 dark:hover:bg-slate-800/80 hover:text-blue-700 dark:hover:text-white'
                    }`}
                  >
                    <Icon size={16} className="shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-slate-200/80 dark:border-slate-800 text-[11px] text-slate-400 flex items-center justify-between">
          <span>100% Local • Win11</span>
          <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" /> Ready
          </span>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-14 px-6 max-md:px-3 max-md:gap-2 border-b border-slate-200/80 dark:border-slate-800 bg-white/90 dark:bg-slate-900/90 backdrop-blur-md flex items-center justify-between gap-3 sticky top-0 z-30">
          <div className="flex items-center gap-3 max-md:gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setNavOpen(true)}
              className="md:hidden shrink-0 -ml-1 w-10 h-10 inline-flex items-center justify-center rounded-xl text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label={lang === 'pt' ? 'Abrir menu' : 'Open menu'}
              title={lang === 'pt' ? 'Abrir menu' : 'Open menu'}
              aria-expanded={navOpen}
              aria-controls="app-sidebar"
            >
              <Menu size={22} />
            </button>
            <h1 className="font-bold text-base text-slate-900 dark:text-white truncate">{currentTitle}</h1>
            {selectedTarget && (
              <span className="hidden sm:inline-flex max-md:hidden items-center px-2.5 py-0.5 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-300 font-mono text-xs font-medium">
                {selectedTarget}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 max-sm:gap-1.5 shrink-0">
            <button
              onClick={handleQuickScan}
              disabled={scanStatus.running}
              className="btn-primary text-xs py-1.5 px-3 max-sm:w-10 max-sm:h-10 max-sm:p-0 max-sm:justify-center"
              aria-label={scanStatus.running ? t.scanning : t.quickScan}
              title={scanStatus.running ? t.scanning : t.quickScan}
            >
              <Play size={13} className="max-sm:w-4 max-sm:h-4" />
              <span className="max-sm:hidden">{scanStatus.running ? t.scanning : t.quickScan}</span>
            </button>
            <button
              onClick={() => setOptionsOpen(true)}
              className="btn-secondary text-xs py-1.5 px-2.5 max-sm:w-10 max-sm:h-10 max-sm:p-0 max-sm:justify-center"
              aria-label={lang === 'pt' ? 'Opções' : 'Options'}
              title={lang === 'pt' ? 'Opções' : 'Options'}
            >
              <Settings size={13} className="max-sm:w-4 max-sm:h-4" />
              <span className="max-sm:hidden">{lang === 'pt' ? 'Opções' : 'Options'}</span>
            </button>
            <button
              onClick={() => setLang(lang === 'pt' ? 'en' : 'pt')}
              className="btn-secondary text-xs py-1.5 px-2.5 uppercase max-sm:h-10 max-sm:px-2 max-sm:justify-center"
              aria-label={lang === 'pt' ? 'Mudar idioma para inglês' : 'Switch language to Portuguese'}
              title={lang === 'pt' ? 'Mudar idioma para inglês' : 'Switch language to Portuguese'}
            >
              <Globe size={13} className="max-sm:hidden" /> {lang}
            </button>
            <button
              onClick={() => setDark(!dark)}
              className="btn-secondary text-xs py-1.5 px-2.5 max-sm:w-10 max-sm:h-10 max-sm:p-0 max-sm:justify-center"
              title={dark ? 'Mudar para Azul & Branco' : 'Mudar para Azul & Preto'}
              aria-label={dark ? 'Mudar para Azul & Branco' : 'Mudar para Azul & Preto'}
            >
              {dark ? <Sun size={13} className="text-amber-400 max-sm:w-4 max-sm:h-4" /> : <Moon size={13} className="text-blue-600 max-sm:w-4 max-sm:h-4" />}
              <span className="hidden md:inline">{dark ? 'Azul/Branco' : 'Azul/Preto'}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-md:p-4 max-sm:p-3 overflow-y-auto">
          <ViewErrorBoundary resetKey={page}>
          {page === 'overview' && (
            <div className="space-y-6">
              {/* KPI Row */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="panel p-5 max-sm:p-4 cursor-pointer hover:border-blue-400 transition" onClick={() => setPage('scanner')}>
                  <div className="text-xs font-medium text-slate-500">{t.onlineDevices}</div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-3xl font-extrabold text-blue-600 dark:text-blue-400">{onlineCount}</span>
                    <span className="text-xs text-slate-400">/ {devices.length} {t.totalKnown}</span>
                  </div>
                  {criticalCount > 0 && (
                    <div className="mt-2 text-[11px] font-semibold text-rose-600 dark:text-rose-400">
                      🔴 {criticalCount} {lang === 'pt' ? 'ativos Críticos / Lab' : 'Critical / Lab assets'}
                    </div>
                  )}
                </div>

                <div className="panel p-5 max-sm:p-4 cursor-pointer hover:border-blue-400 transition" onClick={() => setPage('security')}>
                  <div className="text-xs font-medium text-slate-500">{t.securityScore}</div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className={`text-3xl font-extrabold ${score >= 85 ? 'text-emerald-600' : score >= 65 ? 'text-amber-500' : 'text-rose-600'}`}>
                      {score}
                    </span>
                    <span className="badge badge-blue">{audit?.grade || 'A'}</span>
                  </div>
                  <div className="mt-2 text-[11px] text-slate-500">
                    {(audit?.findings || []).length} {lang === 'pt' ? 'alertas ativos' : 'active alerts'}
                  </div>
                </div>

                <div className="panel p-5 max-sm:p-4 cursor-pointer hover:border-blue-400 transition" onClick={() => setPage('traffic')}>
                  <div className="text-xs font-medium text-slate-500">{t.liveBandwidth}</div>
                  <div className="mt-2 flex items-baseline gap-3 font-mono">
                    <span className="text-xl font-bold text-emerald-600">↓ {Number(latestTraffic?.total_rx_kbps ?? latestTraffic?.rx_kbps ?? 0).toFixed(1)}</span>
                    <span className="text-xl font-bold text-blue-600">↑ {Number(latestTraffic?.total_tx_kbps ?? latestTraffic?.tx_kbps ?? 0).toFixed(1)}</span>
                  </div>
                  <div className="mt-2 text-[11px] text-slate-500">KB/s (tempo real)</div>
                </div>

                <div className="panel p-5 max-sm:p-4 cursor-pointer hover:border-blue-400 transition" onClick={() => setPage('beforeafter')}>
                  <div className="text-xs font-medium text-slate-500">{lang === 'pt' ? 'Suite Auditoria v2.0' : 'Audit Suite v2.0'}</div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    <span className="badge badge-blue">Antes/Depois</span>
                    <span className="badge badge-green">VLAN/TLS/DNS</span>
                    <span className="badge badge-amber">Watchdog SLA</span>
                  </div>
                  <div className="mt-2 text-[11px] text-blue-600 dark:text-blue-400 font-medium">
                    {lang === 'pt' ? 'Abrir Snapshots & Prova de Resolução →' : 'Open Snapshots & Proof of Resolution →'}
                  </div>
                </div>
              </div>

              {/* Active Interfaces + Slowness Diagnostic */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <div className="panel p-5 max-sm:p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="font-bold text-sm flex items-center gap-2">
                      <Activity size={16} className="text-blue-600" /> {t.activeInterfaces}
                    </h3>
                  </div>
                  <div className="space-y-2">
                    {interfaces.filter((i) => i.is_up && i.ipv4).map((i) => (
                      <div key={i.name} className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-3 text-xs">
                        <div className="max-sm:min-w-0">
                          <div className="font-semibold text-slate-900 dark:text-white max-sm:[overflow-wrap:anywhere]">{i.name}</div>
                          <div className="font-mono text-slate-500 max-sm:[overflow-wrap:anywhere]">{i.ipv4} • {i.subnet} {i.gateway ? `• GW ${i.gateway}` : ''}</div>
                        </div>
                        <button
                          onClick={() => handleStartScan({ target: i.subnet, ports: null, scan_shares: true, grab_banners: true })}
                          className="btn-secondary text-xs py-1 px-2.5 max-sm:shrink-0 max-sm:px-3"
                        >
                          Scan
                        </button>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="panel p-5 max-sm:p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2 max-sm:flex-wrap">
                    <div className="max-sm:min-w-0">
                      <h3 className="font-bold text-sm flex items-center gap-2">
                        <Gauge size={16} className="text-blue-600" /> {t.slownessTitle}
                      </h3>
                      <p className="text-xs text-slate-500 mt-0.5">{t.slownessDesc}</p>
                    </div>
                    <button onClick={handleSlowness} disabled={slownessLoading} className="btn-primary text-xs py-1.5 px-3 shrink-0">
                      {slownessLoading ? t.running : t.runSlowness}
                    </button>
                  </div>

                  {slowness?.checks && (
                    <div className="space-y-2 pt-1">
                      {slowness.checks.map((c: any, idx: number) => (
                        <div key={idx} className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800 flex items-center justify-between text-xs max-sm:flex-wrap max-sm:gap-x-2 max-sm:gap-y-1">
                          <div className="flex items-center gap-2 max-sm:min-w-0">
                            {c.status === 'ok' ? <CheckCircle2 size={15} className="text-emerald-500 max-sm:shrink-0" /> : c.status === 'warn' ? <AlertTriangle size={15} className="text-amber-500 max-sm:shrink-0" /> : <XCircle size={15} className="text-rose-500 max-sm:shrink-0" />}
                            <span className="font-semibold">{c.name}</span>
                          </div>
                          <span className="text-slate-500 font-mono max-sm:min-w-0 max-sm:[overflow-wrap:anywhere]">{c.detail}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Recent Devices Preview */}
              {devices.length > 0 && (
                <div className="panel p-5 max-sm:p-4 space-y-3">
                  <div className="flex items-center justify-between max-sm:flex-wrap max-sm:gap-x-3">
                    <h3 className="font-bold text-sm">{lang === 'pt' ? 'Dispositivos Recentes na Rede' : 'Recent Network Devices'}</h3>
                    <button onClick={() => setPage('scanner')} className="text-xs font-semibold text-blue-600 hover:underline max-sm:min-h-10 max-sm:cursor-pointer">
                      {lang === 'pt' ? 'Ver todos no Scanner →' : 'View all in Scanner →'}
                    </button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                    {devices.slice(0, 9).map((d) => (
                      <div key={d.id} className="p-3 rounded-xl border border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className={`w-2 h-2 rounded-full shrink-0 ${d.status === 'online' ? 'bg-emerald-500' : 'bg-slate-300'}`} />
                          <DeviceIcon type={d.device_type} className="w-4 h-4 text-blue-600 shrink-0" />
                          <div className="min-w-0">
                            <div className="font-semibold truncate">{d.alias || d.hostname || d.ip}</div>
                            <div className="font-mono text-[11px] text-slate-500">{d.ip}</div>
                          </div>
                        </div>
                        {d.criticality === 'critical' && <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold">CRÍTICO</span>}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {page === 'scanner' && (
            <ScannerView
              lang={lang}
              devices={devices}
              interfaces={interfaces}
              scanStatus={scanStatus}
              selectedTarget={selectedTarget}
              setSelectedTarget={setSelectedTarget}
              onStartScan={handleStartScan}
              onRefreshDevices={refreshAll}
              onJumpDiag={handleJumpDiag}
              onJumpLookup={handleJumpLookup}
              zebraStriping={zebraStriping}
              onToast={showToast}
            />
          )}

          {page === 'wol' && <WolView lang={lang} onToast={showToast} />}
          {page === 'zenmap' && <ZenmapView lang={lang} defaultSubnet={selectedTarget} />}

          {page === 'diagnostics' && (
            <DiagnosticsView
              lang={lang}
              interfaces={interfaces}
              initialTab={diagTab}
              initialHost={diagHost}
              onToast={showToast}
            />
          )}

          {page === 'speedtest' && <SpeedtestView lang={lang} onToast={showToast} />}

          {page === 'lookup' && <LookupView lang={lang} initialHost={lookupHost} />}

          {page === 'security' && (
            <SecurityView
              lang={lang}
              audit={audit}
              onRefresh={refreshAll}
              onAuditUpdated={(fresh) => setAudit(fresh)}
              onToast={showToast}
            />
          )}

          {page === 'beforeafter' && <BeforeAfterView lang={lang} onToast={showToast} />}
          {page === 'vlanconfig' && <VlanConfigAuditView lang={lang} onToast={showToast} />}
          {page === 'resilience' && <ResilienceView lang={lang} onToast={showToast} />}
          {page === 'ai' && <AiAdvisorView lang={lang} onToast={showToast} />}

          {page === 'traffic' && (
            <MonitoringView lang={lang} trafficHistory={trafficHistory} latestTraffic={latestTraffic} />
          )}

          {page === 'infra' && <InfraView lang={lang} />}
          {page === 'pc' && <LocalPcView lang={lang} />}
          {page === 'exports' && <ExportsHistoryView lang={lang} />}
          </ViewErrorBoundary>
        </main>
      </div>

      {/* Options Modal */}
      <OptionsModal
        open={optionsOpen}
        onClose={() => setOptionsOpen(false)}
        lang={lang}
        onSaved={(s) => {
          if (typeof s.zebra_striping === 'boolean') setZebraStriping(s.zebra_striping);
          refreshAll();
        }}
        onToast={showToast}
      />

      {/* Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 max-sm:bottom-3 max-sm:left-3 max-sm:right-3 z-50 px-4 py-2.5 rounded-xl bg-slate-900 dark:bg-blue-600 text-white text-xs font-medium shadow-xl border border-white/10 max-w-md max-sm:max-w-none">
          {toast}
        </div>
      )}
    </div>
  );
}
