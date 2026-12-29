import React, { useMemo, useState } from 'react';
import {
  Camera,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Download,
  Edit3,
  ExternalLink,
  FolderOpen,
  Gamepad2,
  HardDrive,
  Laptop,
  Loader2,
  Network,
  Play,
  Power,
  Printer,
  Radar,
  Router,
  Search,
  Server,
  ShieldAlert,
  Smartphone,
  Star,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { api, Device, NetworkInterface, ScanStatus, triggerDownload } from '../api';
import { Lang, translations } from '../i18n';

interface Props {
  lang: Lang;
  devices: Device[];
  interfaces: NetworkInterface[];
  scanStatus: ScanStatus;
  selectedTarget: string;
  setSelectedTarget: (v: string) => void;
  onStartScan: (opts: { target: string; ports: number[] | null; scan_shares: boolean; grab_banners: boolean }) => void;
  onRefreshDevices: () => void;
  onJumpDiag: (tab: 'ping' | 'traceroute' | 'testport' | 'dns', host: string) => void;
  onJumpLookup?: (host: string) => void;
  zebraStriping?: boolean;
  onToast: (msg: string) => void;
}

export function DeviceIcon({ type, className = 'w-4 h-4' }: { type: string; className?: string }) {
  switch (type) {
    case 'router': return <Router className={className} />;
    case 'printer': return <Printer className={className} />;
    case 'nas': return <HardDrive className={className} />;
    case 'camera': return <Camera className={className} />;
    case 'server': return <Server className={className} />;
    case 'mobile': return <Smartphone className={className} />;
    case 'console': return <Gamepad2 className={className} />;
    case 'iot': return <Cpu className={className} />;
    case 'vm': return <Network className={className} />;
    default: return <Laptop className={className} />;
  }
}

export const ScannerView: React.FC<Props> = ({
  lang,
  devices,
  interfaces,
  scanStatus,
  selectedTarget,
  setSelectedTarget,
  onStartScan,
  onRefreshDevices,
  onJumpDiag,
  onJumpLookup,
  zebraStriping = true,
  onToast,
}) => {
  const t = translations[lang];
  const [customPorts, setCustomPorts] = useState('');
  const [scanShares, setScanShares] = useState(true);
  const [grabBanners, setGrabBanners] = useState(true);
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<'all' | 'online' | 'new' | 'favorites' | 'critical'>('all');
  const [expandedId, setExpandedId] = useState<number | null>(null);

  // Edit Device modal
  const [editing, setEditing] = useState<Device | null>(null);
  const [editAlias, setEditAlias] = useState('');
  const [editComment, setEditComment] = useState('');
  const [editType, setEditType] = useState('unknown');
  const [editCrit, setEditCrit] = useState<'critical' | 'normal' | 'guest'>('normal');

  // Context Menu on IP click / right-click
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; device: Device } | null>(null);

  // Deep 65-Port Vulnerability Explorer Modal
  const [inspectingIp, setInspectingIp] = useState<string>('');
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectResult, setInspectResult] = useState<any>(null);

  // Remote Shutdown Modal
  const [shutdownDev, setShutdownDev] = useState<Device | null>(null);
  const [shutdownAction, setShutdownAction] = useState<'shutdown' | 'reboot' | 'abort'>('reboot');
  const [shutdownDelay, setShutdownDelay] = useState(30);
  const [shutdownForce, setShutdownForce] = useState(false);
  const [shutdownComment, setShutdownComment] = useState('');

  const subnets = useMemo(() => {
    const set = new Set<string>();
    interfaces.forEach((i) => {
      if (i.subnet && i.is_up) set.add(i.subnet);
    });
    return Array.from(set);
  }, [interfaces]);

  const filtered = useMemo(() => {
    return devices.filter((d) => {
      if (filterMode === 'online' && d.status !== 'online') return false;
      if (filterMode === 'new' && !d.is_new) return false;
      if (filterMode === 'favorites' && !d.favorite) return false;
      if (filterMode === 'critical' && d.criticality !== 'critical') return false;
      if (!search.trim()) return true;
      const q = search.toLowerCase();
      return (
        d.ip.toLowerCase().includes(q) ||
        (d.mac || '').toLowerCase().includes(q) ||
        (d.hostname || '').toLowerCase().includes(q) ||
        (d.vendor || '').toLowerCase().includes(q) ||
        (d.alias || '').toLowerCase().includes(q) ||
        (d.comment || '').toLowerCase().includes(q)
      );
    });
  }, [devices, filterMode, search]);

  const handleRunScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTarget.trim()) return;
    let ports: number[] | null = null;
    if (customPorts.trim()) {
      ports = customPorts
        .split(/[,\s]+/)
        .map((p) => parseInt(p, 10))
        .filter((n) => !isNaN(n) && n > 0 && n <= 65535);
    }
    onStartScan({
      target: selectedTarget.trim(),
      ports: ports && ports.length > 0 ? ports : null,
      scan_shares: scanShares,
      grab_banners: grabBanners,
    });
  };

  const handleToggleFav = async (d: Device) => {
    await api.updateDevice(d.id, { favorite: !d.favorite });
    onRefreshDevices();
  };

  const handleOpenEdit = (d: Device) => {
    setEditing(d);
    setEditAlias(d.alias || '');
    setEditComment(d.comment || '');
    setEditType(d.device_type || 'unknown');
    setEditCrit((d.criticality as any) || 'normal');
  };

  const handleSaveEdit = async () => {
    if (!editing) return;
    await api.updateDevice(editing.id, {
      alias: editAlias,
      comment: editComment,
      device_type: editType,
      criticality: editCrit,
    });
    setEditing(null);
    onRefreshDevices();
    onToast(lang === 'pt' ? 'Dispositivo atualizado.' : 'Device updated.');
  };

  const handleDelete = async (d: Device) => {
    await api.deleteDevice(d.id);
    onRefreshDevices();
  };

  const handleWol = async (d: Device) => {
    if (!d.mac) {
      onToast(lang === 'pt' ? 'MAC desconhecido para este dispositivo.' : 'Unknown MAC for this device.');
      return;
    }
    await api.sendWol(d.mac);
    onToast(`${t.wolSent} ${d.mac}`);
  };

  const handleAddToWol = async (d: Device) => {
    if (!d.mac) {
      onToast(lang === 'pt' ? 'Este dispositivo não tem MAC registado.' : 'Device has no MAC address.');
      return;
    }
    try {
      await api.addWolTarget({ name: d.alias || d.hostname || d.ip, ip: d.ip, mac: d.mac, notes: d.vendor || '' });
      onToast(lang === 'pt' ? `${d.ip} adicionado ao menu Wake-on-LAN!` : `${d.ip} added to Wake-on-LAN tab!`);
    } catch (e: any) {
      onToast(String(e.message || e));
    }
  };

  const handleDeepInspect = async (ip: string) => {
    setInspectingIp(ip);
    setInspectLoading(true);
    setInspectResult(null);
    try {
      const res = await api.inspectHost(ip);
      setInspectResult(res);
    } catch (e: any) {
      setInspectResult({ error: String(e.message || e) });
    } finally {
      setInspectLoading(false);
    }
  };

  const handleLaunchTool = async (tool: string, ip: string) => {
    try {
      if (tool === 'http' || tool === 'https') {
        const cleanIp = ip.trim();
        if (!/^[0-9a-fA-F.:]+$/.test(cleanIp)) {
          throw new Error('Endereço IP inválido.');
        }
        window.open(`${tool}://${cleanIp}`, '_blank', 'noopener,noreferrer');
        return;
      }
      const res = await api.launchTool({ tool, ip });
      if (res.url) window.open(res.url, '_blank', 'noopener,noreferrer');
      else onToast(res.message || res.command || `${tool} -> ${ip}`);
    } catch (e: any) {
      onToast(String(e.message || e));
    }
  };

  const handleRemoteShutdown = async () => {
    if (!shutdownDev) return;
    try {
      const res = await api.remoteShutdown({
        ip: shutdownDev.ip,
        action: shutdownAction,
        timeout_sec: shutdownDelay,
        force: shutdownForce,
        comment: shutdownComment,
      });
      onToast(res.stdout || res.stderr || 'Command sent.');
      setShutdownDev(null);
    } catch (e: any) {
      onToast(String(e.message || e));
    }
  };

  const openCtx = (e: React.MouseEvent, device: Device) => {
    e.preventDefault();
    e.stopPropagation();
    const x = Math.max(8, Math.min(e.clientX, window.innerWidth - 250));
    // Below md the menu has taller items and is capped at 70vh; clamp to its real height.
    const yLimit = window.innerWidth < 768
      ? window.innerHeight - Math.min(470, window.innerHeight * 0.7) - 8
      : window.innerHeight - 380;
    const y = Math.max(8, Math.min(e.clientY, yLimit));
    setCtxMenu({ x, y, device });
  };

  const copyText = (txt: string, label: string) => {
    navigator.clipboard.writeText(txt);
    onToast(`${lang === 'pt' ? 'Copiado' : 'Copied'}: ${label}`);
  };

  const pct = scanStatus.total > 0 ? Math.round((scanStatus.completed / scanStatus.total) * 100) : 0;

  return (
    <div className="space-y-4" onClick={() => setCtxMenu(null)}>
      {/* Scan Controls */}
      <form onSubmit={handleRunScan} className="panel p-5 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-5">
            <label className="block text-xs font-medium text-slate-500 mb-1">{t.scanTarget}</label>
            <div className="flex gap-2">
              <input
                value={selectedTarget}
                onChange={(e) => setSelectedTarget(e.target.value)}
                placeholder="192.168.1.0/24 or 192.168.1.1-192.168.1.254"
                className="input max-md:text-base font-mono flex-1 max-md:min-w-0"
              />
              {subnets.length > 0 && (
                <select
                  onChange={(e) => e.target.value && setSelectedTarget(e.target.value)}
                  value=""
                  className="input max-md:text-base w-auto text-xs max-md:max-w-[40%]"
                >
                  <option value="">Sub-redes</option>
                  {subnets.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              )}
            </div>
          </div>

          <div className="md:col-span-4">
            <label className="block text-xs font-medium text-slate-500 mb-1">{t.customPorts}</label>
            <input
              value={customPorts}
              onChange={(e) => setCustomPorts(e.target.value)}
              placeholder="22, 80, 443, 445, 3389..."
              className="input max-md:text-base font-mono"
            />
          </div>

          <div className="md:col-span-3">
            <button type="submit" disabled={scanStatus.running} className="btn-primary w-full justify-center">
              {scanStatus.running ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
              {scanStatus.running ? `${t.scanning} ${pct}%` : t.startScan}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
            <label className="flex items-center gap-1.5 cursor-pointer max-sm:py-1">
              <input type="checkbox" checked={scanShares} onChange={(e) => setScanShares(e.target.checked)} className="rounded accent-blue-600 max-sm:w-5 max-sm:h-5 max-sm:shrink-0" />
              {t.scanShares}
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer max-sm:py-1">
              <input type="checkbox" checked={grabBanners} onChange={(e) => setGrabBanners(e.target.checked)} className="rounded accent-blue-600 max-sm:w-5 max-sm:h-5 max-sm:shrink-0" />
              {t.grabBanners}
            </label>
            <span className="text-[11px] text-blue-600 dark:text-blue-400">
              {lang === 'pt' ? '💡 Clique ou botão direito em qualquer IP para menu de ações & auditoria 65 portas.' : '💡 Click or right-click any IP for quick actions & 65-port deep audit.'}
            </span>
          </div>

          <div className="flex items-center gap-1.5 max-md:flex-wrap">
            <span className="text-xs text-slate-400">{t.exportAs}:</span>
            {(['csv', 'json', 'html'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => triggerDownload(`/api/export/devices?fmt=${fmt}`)}
                className="btn-secondary text-xs py-1 px-2.5 uppercase max-md:py-2.5"
              >
                <Download size={12} /> {fmt}
              </button>
            ))}
          </div>
        </div>

        {scanStatus.running && (
          <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
            <div className="h-full bg-blue-600 transition-all duration-300" style={{ width: `${Math.max(5, pct)}%` }} />
          </div>
        )}
      </form>

      {/* Search & Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[240px] max-sm:min-w-0 max-sm:basis-full">
          <Search size={15} className="absolute left-3 top-2.5 text-slate-400" />
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t.searchPlaceholder} className="input max-md:text-base pl-9" />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {[
            { id: 'all', label: `${t.all} (${devices.length})` },
            { id: 'online', label: `${t.online} (${devices.filter((d) => d.status === 'online').length})` },
            { id: 'critical', label: `${lang === 'pt' ? 'Críticos / Lab' : 'Critical / Lab'} (${devices.filter((d) => d.criticality === 'critical').length})` },
            { id: 'new', label: `${t.newOnly} (${devices.filter((d) => d.is_new).length})` },
            { id: 'favorites', label: `${t.favorites} (${devices.filter((d) => d.favorite).length})` },
          ].map((f) => (
            <button
              key={f.id}
              onClick={() => setFilterMode(f.id as any)}
              className={`px-3 py-1.5 max-md:py-2.5 rounded-xl text-xs font-medium transition ${
                filterMode === f.id
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-blue-50 dark:hover:bg-slate-800'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Devices Table */}
      <div className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-50 dark:bg-slate-900/70 border-b border-slate-200 dark:border-slate-800 text-xs uppercase text-slate-500">
              <tr>
                <th className="py-3 px-3 w-8"></th>
                <th className="py-3 px-3">{t.device}</th>
                <th className="py-3 px-3">{t.ipAddress}</th>
                <th className="py-3 px-3">{t.macVendor}</th>
                <th className="py-3 px-3">{t.openPorts}</th>
                <th className="py-3 px-3">{t.latency}</th>
                <th className="py-3 px-4 text-right">{t.actions}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500">
                    <Radar className="w-8 h-8 mx-auto mb-2 opacity-30" />
                    {t.noDevices}
                  </td>
                </tr>
              ) : (
                filtered.map((d, rowIdx) => {
                  const expanded = expandedId === d.id;
                  const zebra = zebraStriping && rowIdx % 2 === 1 ? 'bg-slate-50/60 dark:bg-slate-900/35' : '';
                  return (
                    <React.Fragment key={d.id}>
                      <tr className={`${zebra} hover:bg-blue-50/50 dark:hover:bg-slate-800/50 transition`} onContextMenu={(e) => openCtx(e, d)}>
                        <td className="py-3 px-3">
                          <button onClick={() => setExpandedId(expanded ? null : d.id)} className="text-slate-400 hover:text-blue-600 max-md:p-2 max-md:-m-2">
                            {expanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                          </button>
                        </td>
                        <td className="py-3 px-3">
                          <div className="flex items-center gap-2.5">
                            <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${d.status === 'online' ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-700'}`} />
                            <div className="p-1.5 max-md:p-2.5 rounded-lg bg-blue-50 dark:bg-slate-800 text-blue-600 dark:text-blue-400">
                              <DeviceIcon type={d.device_type} />
                            </div>
                            <div className="min-w-0">
                              <div className="font-semibold text-slate-900 dark:text-white flex flex-wrap items-center gap-1.5">
                                <span className="truncate max-w-[180px]">{d.alias || d.hostname || d.ip}</span>
                                {d.criticality === 'critical' && (
                                  <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold uppercase">CRÍTICO</span>
                                )}
                                {d.criticality === 'guest' && (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-700 dark:text-amber-300 text-[10px] font-semibold uppercase">GUEST</span>
                                )}
                                {d.is_new && (
                                  <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 text-[10px] font-bold">NEW</span>
                                )}
                              </div>
                              <div className="text-[11px] text-slate-500 truncate max-w-[200px]">
                                {d.hostname && d.alias ? d.hostname : d.os_hint || d.device_type}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <button
                            onClick={(e) => openCtx(e, d)}
                            className="font-mono text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline text-left max-md:py-2"
                            title={lang === 'pt' ? 'Clique para ações rápidas' : 'Click for quick actions'}
                          >
                            {d.ip}
                          </button>
                        </td>
                        <td className="py-3 px-3">
                          <div className="font-mono text-xs">{d.mac || '—'}</div>
                          <div className="text-xs text-slate-500 truncate max-w-[190px]">{d.vendor || '—'}</div>
                        </td>
                        <td className="py-3 px-3">
                          <div className="flex flex-wrap gap-1 max-w-[220px]">
                            {(d.open_ports || []).slice(0, 6).map((p) => {
                              const isWeb = p === 80 || p === 443 || p === 8080 || p === 8443;
                              const url = `${p === 443 || p === 8443 ? 'https' : 'http'}://${d.ip}:${p}`;
                              return isWeb ? (
                                <a key={p} href={url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-600 dark:text-blue-400 text-[11px] font-mono">
                                  {p}<ExternalLink className="w-2.5 h-2.5" />
                                </a>
                              ) : (
                                <span key={p} className={`px-1.5 py-0.5 rounded text-[11px] font-mono ${[21, 23, 445, 3389, 5900].includes(p) ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400 font-semibold' : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'}`}>
                                  {p}
                                </span>
                              );
                            })}
                            {(d.open_ports || []).length > 6 && <span className="text-[11px] text-slate-400">+{d.open_ports.length - 6}</span>}
                          </div>
                        </td>
                        <td className="py-3 px-3 font-mono text-xs text-slate-500">
                          {d.response_ms !== null && d.response_ms !== undefined ? `${d.response_ms} ms` : '—'}
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex items-center justify-end gap-1">
                            <button onClick={() => handleDeepInspect(d.ip)} className="p-1.5 max-md:p-2.5 rounded-lg text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/40" title={lang === 'pt' ? 'Auditoria 65 Portas' : '65-Port Deep Audit'}>
                              <ShieldAlert size={15} />
                            </button>
                            <button onClick={() => handleToggleFav(d)} className={`p-1.5 max-md:p-2.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 ${d.favorite ? 'text-amber-400' : 'text-slate-400'}`} title="Favorite">
                              <Star size={15} fill={d.favorite ? 'currentColor' : 'none'} />
                            </button>
                            <button onClick={() => handleWol(d)} className="p-1.5 max-md:p-2.5 rounded-lg text-slate-400 hover:text-emerald-500 hover:bg-slate-100 dark:hover:bg-slate-800" title="Wake-on-LAN">
                              <Power size={15} />
                            </button>
                            <button onClick={() => handleOpenEdit(d)} className="p-1.5 max-md:p-2.5 rounded-lg text-slate-400 hover:text-blue-600 hover:bg-slate-100 dark:hover:bg-slate-800" title={t.editDevice}>
                              <Edit3 size={15} />
                            </button>
                            <button onClick={() => handleDelete(d)} className="p-1.5 max-md:p-2.5 rounded-lg text-slate-400 hover:text-rose-500 hover:bg-slate-100 dark:hover:bg-slate-800" title="Delete">
                              <Trash2 size={15} />
                            </button>
                          </div>
                        </td>
                      </tr>

                      {expanded && (
                        <tr className="bg-slate-50/80 dark:bg-slate-950/60">
                          <td colSpan={7} className="p-4">
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                              <div className="space-y-1.5">
                                <div className="font-semibold text-slate-500 uppercase tracking-wider">{lang === 'pt' ? 'Serviços & Banners' : 'Services & Banners'}</div>
                                {d.services?.length ? (
                                  <div className="space-y-1">
                                    {d.services.map((s) => (
                                      <div key={s.port} className="flex items-start justify-between gap-2 p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                                        <span className="font-mono text-blue-600 dark:text-blue-400 font-semibold">{s.port}/{s.name}</span>
                                        <span className="text-slate-500 truncate">{s.banner || 'open'}</span>
                                      </div>
                                    ))}
                                  </div>
                                ) : <div className="text-slate-400">—</div>}
                              </div>

                              <div className="space-y-1.5">
                                <div className="font-semibold text-slate-500 uppercase tracking-wider">{lang === 'pt' ? 'Partilhas SMB & Notas' : 'SMB Shares & Notes'}</div>
                                {d.shares?.length ? (
                                  <div className="flex flex-wrap gap-1.5">
                                    {d.shares.map((sh) => (
                                      <span key={sh} className="px-2 py-1 rounded-lg bg-amber-500/15 text-amber-700 dark:text-amber-300 font-mono max-md:[overflow-wrap:anywhere]">\\{d.ip}\{sh}</span>
                                    ))}
                                  </div>
                                ) : <div className="text-slate-400">{lang === 'pt' ? 'Sem partilhas detetadas' : 'No shares detected'}</div>}
                                {d.comment && <div className="mt-2 p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">{d.comment}</div>}
                              </div>

                              <div className="space-y-2">
                                <div className="font-semibold text-slate-500 uppercase tracking-wider">{lang === 'pt' ? 'Diagnósticos Rápidos' : 'Quick Diagnostics'}</div>
                                <div className="flex flex-wrap gap-1.5">
                                  <button onClick={() => onJumpDiag('ping', d.ip)} className="btn-secondary text-xs py-1 px-2.5 max-md:py-2.5">Ping</button>
                                  <button onClick={() => onJumpDiag('traceroute', d.ip)} className="btn-secondary text-xs py-1 px-2.5 max-md:py-2.5">Traceroute</button>
                                  <button onClick={() => onJumpDiag('testport', d.ip)} className="btn-secondary text-xs py-1 px-2.5 max-md:py-2.5">Test Port</button>
                                  <button onClick={() => onJumpDiag('dns', d.ip)} className="btn-secondary text-xs py-1 px-2.5 max-md:py-2.5">DNS PTR</button>
                                  <button onClick={() => handleDeepInspect(d.ip)} className="btn-primary text-xs py-1 px-2.5 max-md:py-2.5">
                                    <ShieldAlert size={12} /> 65 Portas
                                  </button>
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* IP Click / Right-Click Context Menu */}
      {ctxMenu && (
        <div
          className="fixed z-50 w-60 max-md:max-h-[70vh] max-md:overflow-y-auto rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl py-1.5 text-xs"
          style={{ left: ctxMenu.x, top: ctxMenu.y }}
          onClick={(e) => e.stopPropagation()}
        >
          <div className="px-3 py-1.5 border-b border-slate-100 dark:border-slate-800 font-mono font-bold text-blue-600 dark:text-blue-400">
            {ctxMenu.device.ip} {ctxMenu.device.alias ? `(${ctxMenu.device.alias})` : ''}
          </div>
          <button onClick={() => { handleDeepInspect(ctxMenu.device.ip); setCtxMenu(null); }} className="w-full px-3 py-2 max-md:py-2.5 text-left hover:bg-rose-50 dark:hover:bg-rose-950/40 text-rose-600 dark:text-rose-400 font-semibold flex items-center gap-2">
            <ShieldAlert size={14} /> {lang === 'pt' ? 'Explorar 65 Portas & Riscos' : 'Explore 65 Ports & Risks'}
          </button>
          <button onClick={() => { handleAddToWol(ctxMenu.device); setCtxMenu(null); }} className="w-full px-3 py-2 max-md:py-2.5 text-left hover:bg-blue-50 dark:hover:bg-slate-800 flex items-center gap-2">
            <Power size={14} className="text-emerald-600" /> {lang === 'pt' ? 'Adicionar ao Wake-on-LAN' : 'Add to Wake-on-LAN'}
          </button>
          <button onClick={() => { handleLaunchTool('explorer', ctxMenu.device.ip); setCtxMenu(null); }} className="w-full px-3 py-2 max-md:py-2.5 text-left hover:bg-blue-50 dark:hover:bg-slate-800 flex items-center gap-2">
            <FolderOpen size={14} className="text-amber-500" /> Windows Explorer (\\{ctxMenu.device.ip})
          </button>
          {onJumpLookup && (
            <button onClick={() => { onJumpLookup(ctxMenu.device.ip); setCtxMenu(null); }} className="w-full px-3 py-2 max-md:py-2.5 text-left hover:bg-blue-50 dark:hover:bg-slate-800 flex items-center gap-2">
              <Search size={14} className="text-blue-600" /> Lookup (WMI / SNMP / Shares)
            </button>
          )}
          <div className="my-1 border-t border-slate-100 dark:border-slate-800" />
          <div className="px-3 py-1 text-[10px] uppercase font-semibold text-slate-400">{lang === 'pt' ? 'Ferramentas' : 'Tools'}</div>
          <div className="grid grid-cols-2 gap-1 px-2 pb-1">
            <button onClick={() => { onJumpDiag('ping', ctxMenu.device.ip); setCtxMenu(null); }} className="px-2 py-1 max-md:py-2.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-left">Ping</button>
            <button onClick={() => { onJumpDiag('traceroute', ctxMenu.device.ip); setCtxMenu(null); }} className="px-2 py-1 max-md:py-2.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-left">Tracert</button>
            <button onClick={() => { handleLaunchTool('rdp', ctxMenu.device.ip); setCtxMenu(null); }} className="px-2 py-1 max-md:py-2.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-left">RDP</button>
            <button onClick={() => { handleLaunchTool('ssh', ctxMenu.device.ip); setCtxMenu(null); }} className="px-2 py-1 max-md:py-2.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-left">SSH</button>
            <button onClick={() => { handleLaunchTool('http', ctxMenu.device.ip); setCtxMenu(null); }} className="px-2 py-1 max-md:py-2.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-left">HTTP</button>
            <button onClick={() => { handleLaunchTool('https', ctxMenu.device.ip); setCtxMenu(null); }} className="px-2 py-1 max-md:py-2.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-left">HTTPS</button>
          </div>
          <div className="my-1 border-t border-slate-100 dark:border-slate-800" />
          <button onClick={() => { copyText(ctxMenu.device.ip, 'IP'); setCtxMenu(null); }} className="w-full px-3 py-1.5 max-md:py-2.5 text-left hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-2">
            <Copy size={13} /> {lang === 'pt' ? 'Copiar IP' : 'Copy IP'}
          </button>
          {ctxMenu.device.mac && (
            <button onClick={() => { copyText(ctxMenu.device.mac, 'MAC'); setCtxMenu(null); }} className="w-full px-3 py-1.5 max-md:py-2.5 text-left hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-2">
              <Copy size={13} /> {lang === 'pt' ? 'Copiar MAC' : 'Copy MAC'}
            </button>
          )}
          <button onClick={() => { setShutdownDev(ctxMenu.device); setCtxMenu(null); }} className="w-full px-3 py-1.5 max-md:py-2.5 text-left hover:bg-rose-50 dark:hover:bg-rose-950/40 text-rose-600 flex items-center gap-2">
            <Terminal size={13} /> {lang === 'pt' ? 'Desligar / Reiniciar Remoto' : 'Remote Shutdown / Reboot'}
          </button>
        </div>
      )}

      {/* Deep 65-Port Vulnerability Explorer Modal */}
      {inspectingIp && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="panel w-full max-w-2xl max-h-[85vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2 font-bold text-slate-900 dark:text-white min-w-0 max-md:text-sm">
                <ShieldAlert className="text-rose-500 shrink-0" size={18} />
                {lang === 'pt' ? `Auditoria Profunda (65 Portas) — ${inspectingIp}` : `Deep Audit (65 Ports) — ${inspectingIp}`}
              </div>
              <button onClick={() => setInspectingIp('')} className="p-1 max-md:p-2 shrink-0 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"><X size={18} /></button>
            </div>
            <div className="p-5 overflow-y-auto space-y-4">
              {inspectLoading ? (
                <div className="py-12 text-center text-slate-500 space-y-2">
                  <Loader2 className="w-8 h-8 animate-spin mx-auto text-blue-600" />
                  <div className="text-sm">{lang === 'pt' ? 'A testar 65 portas críticas, banners e partilhas SMB...' : 'Probing 65 critical ports, banners and SMB shares...'}</div>
                </div>
              ) : inspectResult?.error ? (
                <div className="text-sm text-rose-600">{inspectResult.error}</div>
              ) : inspectResult && (
                <>
                  <div className="grid grid-cols-3 gap-3 max-sm:gap-2 text-center">
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                      <div className="text-xs text-slate-500">{lang === 'pt' ? 'Portas Abertas' : 'Open Ports'}</div>
                      <div className="text-xl font-bold text-blue-600">{(inspectResult.open_ports || []).length}</div>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                      <div className="text-xs text-slate-500">{lang === 'pt' ? 'Alertas / Riscos' : 'Findings'}</div>
                      <div className="text-xl font-bold text-rose-600">{(inspectResult.findings || []).length}</div>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                      <div className="text-xs text-slate-500">{lang === 'pt' ? 'Partilhas SMB' : 'SMB Shares'}</div>
                      <div className="text-xl font-bold text-amber-600">{(inspectResult.shares || []).length}</div>
                    </div>
                  </div>
                  {(inspectResult.findings || []).length > 0 && (
                    <div className="space-y-2">
                      <h4 className="text-xs font-bold uppercase text-slate-500">{lang === 'pt' ? 'Exposições & Recomendações' : 'Exposures & Recommendations'}</h4>
                      {inspectResult.findings.map((f: any, i: number) => (
                        <div key={i} className="p-3 rounded-xl border border-rose-200 dark:border-rose-900/50 bg-rose-50/50 dark:bg-rose-950/20 text-xs space-y-1">
                          <div className="font-bold text-rose-700 dark:text-rose-300">[{f.severity?.toUpperCase()}] {lang === 'pt' ? f.title : (f.title_en || f.title)}</div>
                          <div className="text-slate-600 dark:text-slate-300">{lang === 'pt' ? f.recommendation : (f.recommendation_en || f.recommendation)}</div>
                        </div>
                      ))}
                    </div>
                  )}
                  {(inspectResult.services || []).length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="text-xs font-bold uppercase text-slate-500">{lang === 'pt' ? 'Serviços Detetados' : 'Detected Services'}</h4>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {inspectResult.services.map((s: any, i: number) => (
                          <div key={i} className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-mono">
                            <span className="font-bold text-blue-600">{s.port}/{s.name}</span>
                            {s.banner && <div className="text-[11px] text-slate-500 truncate mt-0.5">{s.banner}</div>}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Remote Shutdown Modal */}
      {shutdownDev && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="panel w-full max-w-md p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-base">{lang === 'pt' ? 'Controlo Remoto' : 'Remote Shutdown'} — {shutdownDev.ip}</h3>
              <button onClick={() => setShutdownDev(null)} className="max-md:p-2 shrink-0"><X size={18} /></button>
            </div>
            <div className="space-y-3 text-sm">
              <select className="input max-md:text-base" value={shutdownAction} onChange={(e) => setShutdownAction(e.target.value as any)}>
                <option value="reboot">{lang === 'pt' ? 'Reiniciar (Reboot)' : 'Reboot'}</option>
                <option value="shutdown">{lang === 'pt' ? 'Desligar (Shutdown)' : 'Shutdown'}</option>
                <option value="abort">{lang === 'pt' ? 'Cancelar Shutdown Pendente (Abort)' : 'Abort Pending Shutdown'}</option>
              </select>
              <input type="number" className="input max-md:text-base" value={shutdownDelay} onChange={(e) => setShutdownDelay(Number(e.target.value))} placeholder="Delay (s)" />
              <input className="input max-md:text-base" value={shutdownComment} onChange={(e) => setShutdownComment(e.target.value)} placeholder={lang === 'pt' ? 'Motivo (opcional)' : 'Reason (optional)'} />
              <label className="flex items-center gap-2 text-xs max-sm:py-1">
                <input type="checkbox" checked={shutdownForce} onChange={(e) => setShutdownForce(e.target.checked)} className="max-sm:w-5 max-sm:h-5 max-sm:shrink-0" />
                {lang === 'pt' ? 'Forçar encerramento de aplicações' : 'Force close applications'}
              </label>
            </div>
            <div className="flex justify-end gap-2">
              <button onClick={() => setShutdownDev(null)} className="btn-secondary">{t.cancel}</button>
              <button onClick={handleRemoteShutdown} className="btn-primary bg-rose-600 hover:bg-rose-700">{lang === 'pt' ? 'Executar' : 'Execute'}</button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Device Modal (with Asset Criticality) */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="panel w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-base">{t.editDevice} — {editing.ip}</h3>
              <button onClick={() => setEditing(null)} className="text-slate-400 hover:text-slate-600 max-md:p-2 shrink-0"><X size={18} /></button>
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-slate-500 mb-1">{t.alias}</label>
                <input value={editAlias} onChange={(e) => setEditAlias(e.target.value)} className="input max-md:text-base" />
              </div>
              <div className="grid grid-cols-2 max-sm:grid-cols-1 gap-3">
                <div>
                  <label className="block text-xs text-slate-500 mb-1">{t.deviceType}</label>
                  <select value={editType} onChange={(e) => setEditType(e.target.value)} className="input max-md:text-base">
                    {['unknown', 'desktop', 'router', 'server', 'nas', 'printer', 'camera', 'mobile', 'iot', 'vm', 'console'].map((tp) => (
                      <option key={tp} value={tp}>{tp}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-500 mb-1">{lang === 'pt' ? 'Criticidade do Ativo' : 'Asset Criticality'}</label>
                  <select value={editCrit} onChange={(e) => setEditCrit(e.target.value as any)} className="input max-md:text-base font-semibold">
                    <option value="critical">🔴 {lang === 'pt' ? 'Crítico (Lab / Projetos)' : 'Critical (Lab / Core)'}</option>
                    <option value="normal">🔵 {lang === 'pt' ? 'Normal (Escritório)' : 'Normal (Office)'}</option>
                    <option value="guest">🟡 {lang === 'pt' ? 'Convidado / Semipúblico' : 'Guest / Semipublic'}</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">{t.comment}</label>
                <textarea rows={3} value={editComment} onChange={(e) => setEditComment(e.target.value)} className="input max-md:text-base" />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button onClick={() => setEditing(null)} className="btn-secondary">{t.cancel}</button>
              <button onClick={handleSaveEdit} className="btn-primary">{t.save}</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
