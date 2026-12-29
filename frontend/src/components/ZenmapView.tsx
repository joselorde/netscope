import React, { useEffect, useState } from 'react';
import { Play, Loader2, GitCompare, Network, Terminal, List, Info, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  defaultSubnet: string;
}

export const ZenmapView: React.FC<Props> = ({ lang, defaultSubnet }) => {
  const [info, setInfo] = useState<any>(null);
  const [target, setTarget] = useState(defaultSubnet || '192.168.1.0/24');
  const [profile, setProfile] = useState('quick');
  const [customArgs, setCustomArgs] = useState('-T4 -F');
  const [running, setRunning] = useState(false);
  const [scan, setScan] = useState<any>(null);
  const [scans, setScans] = useState<any[]>([]);
  const [selectedHost, setSelectedHost] = useState<string>('');
  const [leftTab, setLeftTab] = useState<'hosts' | 'services'>('hosts');
  const [rightTab, setRightTab] = useState<'output' | 'ports' | 'topology' | 'details' | 'scans'>('topology');
  const [cmpA, setCmpA] = useState<number>(0);
  const [cmpB, setCmpB] = useState<number>(0);
  const [diff, setDiff] = useState<any>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (defaultSubnet) setTarget(defaultSubnet);
  }, [defaultSubnet]);

  const loadMeta = async () => {
    try {
      const [i, s] = await Promise.all([api.getZenmapInfo(), api.getZenmapScans()]);
      setInfo(i);
      setScans(s);
      if (s.length > 0 && !scan) {
        const d = await api.getZenmapScanDetail(s[0].id);
        setScan(d);
        if (d.hosts?.length) setSelectedHost(d.hosts[0].ip);
      }
    } catch { /* ignore */ }
  };

  useEffect(() => { loadMeta(); }, []);

  const startScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    setRunning(true);
    setError('');
    try {
      const res = await api.runZenmapScan({ target: target.trim(), profile, custom_args: profile === 'custom' ? customArgs : '' });
      setScan(res);
      if (res.hosts?.length) setSelectedHost(res.hosts[0].ip);
      const list = await api.getZenmapScans();
      setScans(list);
    } catch (err: any) {
      setError(String(err.message || err));
    } finally {
      setRunning(false);
    }
  };

  const openSaved = async (id: number) => {
    const d = await api.getZenmapScanDetail(id);
    setScan(d);
    if (d.hosts?.length) setSelectedHost(d.hosts[0].ip);
  };

  const runCompare = async () => {
    if (!cmpA || !cmpB) return;
    const r = await api.compareZenmapScans(cmpA, cmpB);
    setDiff(r);
  };

  const hosts: any[] = scan?.hosts || [];
  const activeHost = hosts.find((h) => h.ip === selectedHost) || hosts[0] || null;
  const allServices: Record<string, string[]> = {};
  hosts.forEach((h) => {
    (h.ports || []).forEach((p: any) => {
      const k = `${p.port}/${p.protocol || 'tcp'} (${p.service || 'unknown'})`;
      if (!allServices[k]) allServices[k] = [];
      allServices[k].push(h.ip);
    });
  });

  const rawProfiles = info?.profiles;
  const profiles: { id: string; label: string; args: string }[] = Array.isArray(rawProfiles)
    ? rawProfiles
    : rawProfiles && typeof rawProfiles === 'object'
      ? [
          ...Object.entries(rawProfiles).map(([id, v]: [string, any]) => ({
            id,
            label: v?.label || id,
            args: v?.args || '',
          })),
          { id: 'custom', label: 'Custom', args: '' },
        ]
      : [
          { id: 'quick', label: 'Quick scan', args: '-T4 -F' },
          { id: 'intense', label: 'Intense scan', args: '-T4 -A -v' },
          { id: 'ping', label: 'Ping scan', args: '-sn' },
          { id: 'vuln', label: 'Security / Vuln Ports', args: '-sV --top-ports 100' },
          { id: 'custom', label: 'Custom', args: '' },
        ];

  const cmdPreview = `nmap ${profile === 'custom' ? customArgs : (profiles.find((p: any) => p.id === profile)?.args || '')} ${target}`;

  return (
    <div className="space-y-4">
      <form onSubmit={startScan} className="panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network size={18} className="text-blue-600" />
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              {lang === 'pt' ? 'Topologia & Nmap (Zenmap Engine)' : 'Topology & Nmap (Zenmap Engine)'}
            </h2>
          </div>
          <span className={`badge ${info?.nmap_installed ? 'badge-green' : 'badge-amber'}`}>
            {info?.nmap_installed
              ? `Nmap CLI Ativo (${info.nmap_version || 'detected'})`
              : (lang === 'pt' ? 'Motor Nativo NetScope (Nmap opcional)' : 'Built-in NetScope Engine (Nmap optional)')}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <div className="md:col-span-4">
            <label className="text-xs text-slate-500 block mb-1">{lang === 'pt' ? 'Alvo (IP, CIDR ou Hostname)' : 'Target (IP, CIDR or Hostname)'}</label>
            <input className="input font-mono max-md:text-base" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.0/24" />
          </div>
          <div className="md:col-span-3">
            <label className="text-xs text-slate-500 block mb-1">{lang === 'pt' ? 'Perfil' : 'Profile'}</label>
            <select className="input max-md:text-base" value={profile} onChange={(e) => setProfile(e.target.value)}>
              {profiles.map((p: any) => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select>
          </div>
          <div className="md:col-span-3">
            <label className="text-xs text-slate-500 block mb-1">{lang === 'pt' ? 'Comando' : 'Command'}</label>
            {profile === 'custom' ? (
              <input className="input font-mono text-xs max-md:text-base" value={customArgs} onChange={(e) => setCustomArgs(e.target.value)} />
            ) : (
              <input className="input font-mono text-xs max-md:text-base bg-slate-50 dark:bg-slate-900/60" readOnly value={cmdPreview} />
            )}
          </div>
          <div className="md:col-span-2 flex items-end">
            <button type="submit" disabled={running} className="btn-primary w-full justify-center">
              {running ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
              {running ? (lang === 'pt' ? 'A correr...' : 'Scanning...') : 'Scan'}
            </button>
          </div>
        </div>
        {error && <div className="text-xs text-rose-600">{error}</div>}
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left Hosts / Services pane */}
        <div className="lg:col-span-3 panel p-3 flex flex-col max-h-[580px] max-md:max-h-[360px]">
          <div className="flex gap-1 mb-2 border-b border-slate-200 dark:border-slate-800 pb-2">
            <button onClick={() => setLeftTab('hosts')} className={`flex-1 py-1.5 max-md:py-2.5 text-xs font-medium rounded-lg ${leftTab === 'hosts' ? 'bg-blue-600 text-white' : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'}`}>
              Hosts ({hosts.length})
            </button>
            <button onClick={() => setLeftTab('services')} className={`flex-1 py-1.5 max-md:py-2.5 text-xs font-medium rounded-lg ${leftTab === 'services' ? 'bg-blue-600 text-white' : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'}`}>
              Services ({Object.keys(allServices).length})
            </button>
          </div>

          <div className="overflow-y-auto space-y-1 flex-1">
            {leftTab === 'hosts' ? (
              hosts.length === 0 ? (
                <div className="text-xs text-slate-400 p-3 text-center">{lang === 'pt' ? 'Execute um scan acima.' : 'Run a scan above.'}</div>
              ) : hosts.map((h) => (
                <button
                  key={h.ip}
                  onClick={() => setSelectedHost(h.ip)}
                  className={`w-full text-left px-2.5 py-2 rounded-lg text-xs transition ${
                    selectedHost === h.ip ? 'bg-blue-600 text-white' : 'hover:bg-blue-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300'
                  }`}
                >
                  <div className="font-mono font-semibold">{h.ip}</div>
                  <div className={`text-[11px] truncate ${selectedHost === h.ip ? 'text-blue-100' : 'text-slate-500'}`}>
                    {h.hostname || h.os || 'Host'} • {(h.ports || []).length} portas
                  </div>
                </button>
              ))
            ) : (
              Object.entries(allServices).map(([svc, ips]) => (
                <div key={svc} className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-900/50 text-xs">
                  <div className="font-mono font-semibold text-blue-700 dark:text-blue-400">{svc}</div>
                  <div className="text-[11px] text-slate-500 max-md:[overflow-wrap:anywhere]">{ips.join(', ')}</div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Right Tabs pane */}
        <div className="lg:col-span-9 panel p-4 max-sm:p-3 flex flex-col min-h-[580px] max-md:min-h-0">
          <div className="flex flex-wrap gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-3 mb-3">
            {[
              { id: 'topology', label: lang === 'pt' ? 'Topologia Radial' : 'Topology', icon: Network },
              { id: 'ports', label: lang === 'pt' ? 'Portas & Hosts' : 'Ports / Hosts', icon: List },
              { id: 'output', label: 'Nmap Output', icon: Terminal },
              { id: 'details', label: lang === 'pt' ? 'Detalhes do Host' : 'Host Details', icon: Info },
              { id: 'scans', label: lang === 'pt' ? 'Scans & Comparar' : 'Scans & Compare', icon: GitCompare },
            ].map((t) => {
              const Icon = t.icon;
              return (
                <button
                  key={t.id}
                  onClick={() => setRightTab(t.id as any)}
                  className={`px-3 py-1.5 max-md:py-2.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
                    rightTab === t.id ? 'bg-blue-600 text-white' : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
                  }`}
                >
                  <Icon size={13} /> {t.label}
                </button>
              );
            })}
          </div>

          {rightTab === 'topology' && (
            <div className="flex-1 flex flex-col items-center justify-center bg-slate-50/70 dark:bg-slate-950/40 rounded-xl border border-slate-200/70 dark:border-slate-800 p-3">
              {hosts.length === 0 ? (
                <div className="text-sm text-slate-500">{lang === 'pt' ? 'Sem nós para desenhar topologia.' : 'No hosts to render topology.'}</div>
              ) : (
                // Phones: keep labels legible; the graph scrolls horizontally inside its box.
                <div className="w-full max-w-[640px] max-md:overflow-x-auto">
                <svg viewBox="0 0 640 420" className="w-full max-w-[640px] h-[420px] max-md:min-w-[520px] max-md:h-auto max-md:aspect-[640/420]">
                  <circle cx="320" cy="210" r="155" fill="none" stroke="#93c5fd" strokeDasharray="4 4" strokeWidth="1" opacity="0.5" />
                  {hosts.slice(0, 28).map((h, i) => {
                    const angle = (2 * Math.PI * i) / Math.min(hosts.length, 28) - Math.PI / 2;
                    const x = 320 + Math.cos(angle) * 155;
                    const y = 210 + Math.sin(angle) * 155;
                    const risky = (h.ports || []).some((p: any) => [21, 23, 445, 3389, 5900].includes(Number(p.port)));
                    const isSel = h.ip === selectedHost;
                    return (
                      <g key={h.ip} onClick={() => setSelectedHost(h.ip)} style={{ cursor: 'pointer' }}>
                        <line x1="320" y1="210" x2={x} y2={y} stroke={risky ? '#f43f5e' : '#3b82f6'} strokeWidth={isSel ? 2.5 : 1.2} opacity="0.6" />
                        <circle cx={x} cy={y} r={isSel ? 15 : 11} fill={risky ? '#e11d48' : '#2563eb'} stroke="#fff" strokeWidth="2" />
                        <text x={x} y={y + 24} textAnchor="middle" fontSize="10" fontWeight="600" fill="currentColor" className="fill-slate-700 dark:fill-slate-200">
                          {h.ip}
                        </text>
                      </g>
                    );
                  })}
                  <circle cx="320" cy="210" r="24" fill="#0f172a" stroke="#3b82f6" strokeWidth="3" />
                  <text x="320" y="214" textAnchor="middle" fontSize="10" fontWeight="700" fill="#fff">NetScope</text>
                </svg>
                </div>
              )}
            </div>
          )}

          {rightTab === 'ports' && (
            <div className="overflow-auto flex-1">
              {!activeHost ? (
                <div className="text-sm text-slate-500 p-4">{lang === 'pt' ? 'Selecione um host à esquerda.' : 'Select a host on the left.'}</div>
              ) : (
                <table className="w-full max-md:min-w-[480px] text-xs text-left">
                  <thead className="bg-slate-50 dark:bg-slate-900/60 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="px-3 py-2">Port</th>
                      <th className="px-3 py-2">Protocol</th>
                      <th className="px-3 py-2">State</th>
                      <th className="px-3 py-2">Service</th>
                      <th className="px-3 py-2">Version / Banner</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {(activeHost.ports || []).map((p: any, idx: number) => (
                      <tr key={idx}>
                        <td className="px-3 py-2 font-mono font-bold text-blue-600">{p.port}</td>
                        <td className="px-3 py-2 font-mono">{p.protocol || 'tcp'}</td>
                        <td className="px-3 py-2"><span className="badge badge-green">{p.state || 'open'}</span></td>
                        <td className="px-3 py-2">{p.service || '—'}</td>
                        <td className="px-3 py-2 font-mono text-slate-500">{p.version || p.product || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {rightTab === 'output' && (
            <pre className="flex-1 p-3.5 rounded-xl bg-slate-950 text-emerald-300 font-mono text-xs overflow-auto max-h-[480px] whitespace-pre-wrap max-md:[overflow-wrap:anywhere]">
              {scan?.raw_output || (lang === 'pt' ? 'Sem output ainda. Inicie um scan.' : 'No output yet. Start a scan.')}
            </pre>
          )}

          {rightTab === 'details' && (
            <div className="text-sm space-y-2">
              {activeHost ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900/50"><span className="text-xs text-slate-500 block">IP</span><span className="font-mono font-bold">{activeHost.ip}</span></div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900/50"><span className="text-xs text-slate-500 block">Hostname</span><span className="font-medium max-md:[overflow-wrap:anywhere]">{activeHost.hostname || '—'}</span></div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900/50"><span className="text-xs text-slate-500 block">MAC / Vendor</span><span className="font-mono max-md:[overflow-wrap:anywhere]">{activeHost.mac || '—'} {activeHost.vendor ? `(${activeHost.vendor})` : ''}</span></div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-900/50"><span className="text-xs text-slate-500 block">OS Guess</span><span>{activeHost.os || '—'}</span></div>
                </div>
              ) : <div className="text-slate-500 text-xs">—</div>}
            </div>
          )}

          {rightTab === 'scans' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <select className="input w-auto max-sm:w-full text-xs max-md:text-base" value={cmpA} onChange={(e) => setCmpA(Number(e.target.value))}>
                  <option value={0}>Scan A...</option>
                  {scans.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.target} ({s.profile})</option>)}
                </select>
                <select className="input w-auto max-sm:w-full text-xs max-md:text-base" value={cmpB} onChange={(e) => setCmpB(Number(e.target.value))}>
                  <option value={0}>Scan B...</option>
                  {scans.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.target} ({s.profile})</option>)}
                </select>
                <button onClick={runCompare} className="btn-primary text-xs max-md:py-2.5"><GitCompare size={14} /> {lang === 'pt' ? 'Comparar Diff' : 'Compare Diff'}</button>
                <button onClick={loadMeta} className="btn-secondary text-xs max-md:py-2.5"><RefreshCw size={14} /></button>
              </div>

              {diff && (
                <pre className="p-3 rounded-xl bg-slate-950 text-sky-300 font-mono text-xs overflow-auto max-h-56 whitespace-pre-wrap max-md:[overflow-wrap:anywhere]">
                  {JSON.stringify(diff, null, 2)}
                </pre>
              )}

              <div className="space-y-1.5">
                {scans.map((s) => (
                  <div key={s.id} className="flex items-center justify-between max-md:gap-2 p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 text-xs">
                    <div className="max-md:min-w-0 max-md:[overflow-wrap:anywhere]">
                      <span className="font-bold text-blue-600">#{s.id}</span> <span className="font-mono">{s.target}</span> ({s.profile}) — {s.hosts_up} hosts
                    </div>
                    <button onClick={() => openSaved(s.id)} className="btn-secondary text-xs py-1 px-2.5 max-md:py-2.5 max-md:shrink-0">{lang === 'pt' ? 'Abrir' : 'Open'}</button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
