import React, { useEffect, useState } from 'react';
import {
  Activity,
  Download,
  Globe,
  Network,
  Play,
  Plug,
  Power,
  RefreshCw,
  Route,
  Search,
  Square,
  Trash2,
  Wifi,
} from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, NetworkInterface, triggerDownload } from '../api';
import { Lang, translations } from '../i18n';

export type DiagTab = 'dns' | 'arp' | 'capture' | 'ping' | 'traceroute' | 'testport';

interface Props {
  lang: Lang;
  interfaces: NetworkInterface[];
  initialTab?: DiagTab;
  initialHost?: string;
  onToast: (msg: string) => void;
}

export const DiagnosticsView: React.FC<Props> = ({ lang, interfaces, initialTab = 'dns', initialHost = '', onToast }) => {
  const t = translations[lang];
  const [tab, setTab] = useState<DiagTab>(initialTab);

  // DNS state
  const [dnsHost, setDnsHost] = useState(initialHost || 'cloudflare.com');
  const [dnsRes, setDnsRes] = useState<any>(null);
  const [dnsLoading, setDnsLoading] = useState(false);

  // ARP state
  const [arpSearch, setArpSearch] = useState('');
  const [arpField, setArpField] = useState('all');
  const [arpRows, setArpRows] = useState<any[]>([]);
  const [arpLoading, setArpLoading] = useState(false);

  // Packet Capture state
  const [capIfaces, setCapIfaces] = useState<any[]>([]);
  const [capForm, setCapForm] = useState({
    interface: '',
    filter_preset: 'everything',
    packet_count: 1000,
    packet_length: 0,
    promiscuous: true,
    name_lookup: false,
    host_ip: '',
    host_mac: '',
    protocol: '',
    port: '',
    ethertype: '',
    tagged_mode: 'exclude_all',
    vlan_tag: '',
  });
  const [capStatus, setCapStatus] = useState<any>({ running: false, packets: [], captured_count: 0, error: '' });

  // Ping state
  const [pingForm, setPingForm] = useState({
    hostname: initialHost || '1.1.1.1',
    ip_protocol: 'IPv4',
    source_address: '',
    count: 4,
    interval: 1,
  });
  const [pingRes, setPingRes] = useState<any>(null);
  const [pingLoading, setPingLoading] = useState(false);

  // Traceroute state
  const [traceForm, setTraceForm] = useState({
    hostname: initialHost || '1.1.1.1',
    ip_protocol: 'IPv4',
    source_address: '',
    max_hops: 18,
    reverse_lookup: false,
  });
  const [traceRes, setTraceRes] = useState<any>(null);
  const [traceLoading, setTraceLoading] = useState(false);

  // Test Port state
  const [portForm, setPortForm] = useState({
    hostname: initialHost || 'google.com',
    port: 443,
    source_port: '',
    show_remote_text: true,
    source_address: '',
    ip_protocol: 'IPv4',
  });
  const [portRes, setPortRes] = useState<any>(null);
  const [portLoading, setPortLoading] = useState(false);

  useEffect(() => {
    setTab(initialTab);
    if (initialHost) {
      setDnsHost(initialHost);
      setPingForm((p) => ({ ...p, hostname: initialHost }));
      setTraceForm((p) => ({ ...p, hostname: initialHost }));
      setPortForm((p) => ({ ...p, hostname: initialHost }));
    }
  }, [initialTab, initialHost]);

  const loadArp = async (s = arpSearch, f = arpField) => {
    setArpLoading(true);
    try {
      setArpRows(await api.getArpTable(s, f));
    } finally {
      setArpLoading(false);
    }
  };

  useEffect(() => {
    if (tab === 'arp') loadArp();
    if (tab === 'capture') {
      api.getCaptureInterfaces().then((list) => {
        setCapIfaces(list);
        if (list.length > 0 && !capForm.interface) {
          setCapForm((prev) => ({ ...prev, interface: list[0].id }));
        }
      });
      api.getCaptureStatus().then(setCapStatus).catch(() => {});
    }
  }, [tab]);

  useEffect(() => {
    if (tab !== 'capture' || !capStatus.running) return;
    const id = setInterval(() => {
      api.getCaptureStatus().then(setCapStatus).catch(() => {});
    }, 1200);
    return () => clearInterval(id);
  }, [tab, capStatus.running]);

  const sourceAddresses = interfaces.filter((i) => i.ipv4).map((i) => ({ label: `${i.name} (${i.ipv4})`, value: i.ipv4 }));

  const tabs: { id: DiagTab; label: string; icon: React.ReactNode }[] = [
    { id: 'dns', label: t.diagDns, icon: <Globe className="w-4 h-4" /> },
    { id: 'arp', label: t.diagArp, icon: <Network className="w-4 h-4" /> },
    { id: 'capture', label: t.diagCapture, icon: <Activity className="w-4 h-4" /> },
    { id: 'ping', label: t.diagPing, icon: <Wifi className="w-4 h-4" /> },
    { id: 'traceroute', label: t.diagTraceroute, icon: <Route className="w-4 h-4" /> },
    { id: 'testport', label: t.diagTestPort, icon: <Plug className="w-4 h-4" /> },
  ];

  const handleDns = async (e: React.FormEvent) => {
    e.preventDefault();
    setDnsLoading(true);
    try {
      setDnsRes(await api.dnsLookup(dnsHost));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setDnsLoading(false);
    }
  };

  const handlePing = async (e: React.FormEvent) => {
    e.preventDefault();
    setPingLoading(true);
    try {
      setPingRes(await api.runPing(pingForm));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setPingLoading(false);
    }
  };

  const handleTrace = async (e: React.FormEvent) => {
    e.preventDefault();
    setTraceLoading(true);
    try {
      setTraceRes(await api.runTraceroute(traceForm));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setTraceLoading(false);
    }
  };

  const handleTestPort = async (e: React.FormEvent) => {
    e.preventDefault();
    setPortLoading(true);
    try {
      setPortRes(
        await api.testPort({
          ...portForm,
          source_port: portForm.source_port ? Number(portForm.source_port) : null,
        })
      );
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setPortLoading(false);
    }
  };

  const handleStartCap = async () => {
    const res = await api.startCapture(capForm);
    setCapStatus(res);
    if (res.error) onToast(res.error);
  };

  const handleStopCap = async () => {
    const res = await api.stopCapture();
    setCapStatus(res);
  };

  return (
    <div className="space-y-5">
      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap gap-2 p-1.5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80">
        {tabs.map((tb) => (
          <button
            key={tb.id}
            onClick={() => setTab(tb.id)}
            className={`inline-flex items-center gap-2 px-4 py-2 max-md:px-3 max-md:py-2.5 rounded-xl text-sm font-medium transition cursor-pointer ${
              tab === tb.id
                ? 'bg-sky-600 text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {tb.icon}
            {tb.label}
          </button>
        ))}
      </div>

      {/* 1. DNS LOOKUP */}
      {tab === 'dns' && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-5">
          <form onSubmit={handleDns} className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[260px] max-sm:min-w-0 max-sm:basis-full">
              <label className="block text-xs font-medium text-slate-400 mb-1.5">{t.hostname}</label>
              <input
                value={dnsHost}
                onChange={(e) => setDnsHost(e.target.value)}
                placeholder="ex: google.com ou 8.8.8.8"
                className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
            </div>
            <button
              type="submit"
              disabled={dnsLoading}
              className="inline-flex items-center gap-2 px-5 py-2.5 max-sm:w-full max-sm:justify-center rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
            >
              <Search className="w-4 h-4" />
              {dnsLoading ? t.running : t.lookup}
            </button>
          </form>

          {dnsRes && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
              <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden max-md:overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className="bg-slate-50 dark:bg-slate-950 text-xs uppercase text-slate-400">
                    <tr>
                      <th className="py-2.5 px-4">Type</th>
                      <th className="py-2.5 px-4">Result</th>
                      <th className="py-2.5 px-4">TTL</th>
                      <th className="py-2.5 px-4">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {dnsRes.records?.length ? (
                      dnsRes.records.map((r: any, idx: number) => (
                        <tr key={idx}>
                          <td className="py-2.5 px-4 font-mono font-semibold text-sky-400">{r.type}</td>
                          <td className="py-2.5 px-4 font-mono text-xs break-all">{r.value}</td>
                          <td className="py-2.5 px-4 text-xs text-slate-400">{r.ttl}s</td>
                          <td className="py-2.5 px-4 text-xs text-slate-400">{r.ms} ms</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4} className="py-6 text-center text-slate-500">
                          No DNS records returned.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-2">
                <div className="text-xs font-semibold uppercase text-slate-400">DNS Server Timings</div>
                {dnsRes.servers?.map((s: any, i: number) => (
                  <div key={i} className="flex items-center justify-between text-sm py-1.5 border-b border-slate-100 dark:border-slate-800 last:border-0">
                    <span className="font-mono max-md:min-w-0 max-md:[overflow-wrap:anywhere]">{s.server}</span>
                    <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400">{s.ms} ms</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 2. ARP TABLE */}
      {tab === 'arp' && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 flex-1">
              <input
                value={arpSearch}
                onChange={(e) => setArpSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadArp()}
                placeholder={t.searchArp}
                className="flex-1 min-w-[220px] max-sm:min-w-0 max-sm:basis-full px-3.5 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
              <select
                value={arpField}
                onChange={(e) => setArpField(e.target.value)}
                className="px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              >
                <option value="all">{t.all}</option>
                <option value="ip">IP</option>
                <option value="mac">MAC</option>
                <option value="interface">Interface</option>
                <option value="vendor">Vendor</option>
              </select>
              <button
                onClick={() => loadArp()}
                className="inline-flex items-center gap-1.5 px-4 py-2 max-md:py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
              >
                <RefreshCw className={`w-4 h-4 ${arpLoading ? 'animate-spin' : ''}`} />
                {t.refresh}
              </button>
              <button
                onClick={() => {
                  setArpSearch('');
                  setArpField('all');
                  loadArp('', 'all');
                }}
                className="px-3 py-2 max-md:py-2.5 rounded-xl border border-slate-300 dark:border-slate-700 text-sm cursor-pointer"
              >
                {t.clear}
              </button>
            </div>
            <div className="flex gap-1.5 max-md:flex-wrap">
              {(['csv', 'json', 'html'] as const).map((fmt) => (
                <button
                  key={fmt}
                  onClick={() => triggerDownload(`/api/export/arp?fmt=${fmt}`)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 max-md:py-2.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs uppercase cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-sky-500" />
                  {fmt}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 dark:bg-slate-950 text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2.5 px-4">Interface</th>
                  <th className="py-2.5 px-4">IP Address</th>
                  <th className="py-2.5 px-4">MAC Address</th>
                  <th className="py-2.5 px-4">Vendor</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {arpRows.map((r, i) => (
                  <tr key={i} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-4 text-xs font-medium">{r.interface}</td>
                    <td className="py-2.5 px-4 font-mono text-xs">{r.ip}</td>
                    <td className="py-2.5 px-4 font-mono text-xs text-sky-400">{r.mac}</td>
                    <td className="py-2.5 px-4 text-xs text-slate-400">{r.vendor || '—'}</td>
                    <td className="py-2.5 px-4 text-xs">{r.status}</td>
                    <td className="py-2.5 px-4 text-right">
                      <div className="inline-flex gap-1">
                        <button
                          onClick={async () => {
                            await api.sendWol(r.mac);
                            onToast(`${t.wolSent} ${r.mac}`);
                          }}
                          className="p-1.5 max-md:p-2.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-emerald-400 cursor-pointer"
                          title="Wake-on-LAN"
                        >
                          <Power className="w-4 h-4" />
                        </button>
                        <button
                          onClick={async () => {
                            const res = await api.deleteArp(r.ip);
                            onToast(res.ok ? `ARP ${r.ip} removido` : res.stderr || 'Requer privilégios de Administrador');
                            loadArp();
                          }}
                          className="p-1.5 max-md:p-2.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-rose-400 cursor-pointer"
                          title="Delete ARP entry"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 3. PACKET CAPTURE */}
      {tab === 'capture' && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Interface</label>
                <select
                  value={capForm.interface}
                  onChange={(e) => setCapForm({ ...capForm, interface: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
                >
                  {capIfaces.map((i) => (
                    <option key={i.id} value={i.id}>{i.label}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">{t.filterPreset}</label>
                <select
                  value={capForm.filter_preset}
                  onChange={(e) => setCapForm({ ...capForm, filter_preset: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
                >
                  <option value="everything">Everything</option>
                  <option value="custom">Custom Filter</option>
                  <option value="only_untagged">Only Untagged</option>
                  <option value="only_tagged">Only Tagged (VLAN)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">{t.packetCount}</label>
                <input
                  type="number"
                  value={capForm.packet_count}
                  onChange={(e) => setCapForm({ ...capForm, packet_count: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
                />
              </div>
              <div className="flex items-end gap-4 pb-2 text-xs">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={capForm.promiscuous}
                    onChange={(e) => setCapForm({ ...capForm, promiscuous: e.target.checked })}
                    className="accent-sky-500"
                  />
                  {t.promiscuousMode}
                </label>
              </div>
            </div>

            {capForm.filter_preset === 'custom' && (
              <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-6 gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Host IP / Subnet</label>
                  <input
                    value={capForm.host_ip}
                    onChange={(e) => setCapForm({ ...capForm, host_ip: e.target.value })}
                    placeholder="192.168.1.1"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:py-2"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Host MAC</label>
                  <input
                    value={capForm.host_mac}
                    onChange={(e) => setCapForm({ ...capForm, host_mac: e.target.value })}
                    placeholder="aa:bb:cc:dd:ee:ff"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:py-2"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Protocol</label>
                  <input
                    value={capForm.protocol}
                    onChange={(e) => setCapForm({ ...capForm, protocol: e.target.value })}
                    placeholder="tcp udp icmp"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:py-2"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Port Number</label>
                  <input
                    value={capForm.port}
                    onChange={(e) => setCapForm({ ...capForm, port: e.target.value })}
                    placeholder="80 443 53"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:py-2"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Ethertype</label>
                  <input
                    value={capForm.ethertype}
                    onChange={(e) => setCapForm({ ...capForm, ethertype: e.target.value })}
                    placeholder="arp ip ip6"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:py-2"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">VLAN Tag</label>
                  <input
                    value={capForm.vlan_tag}
                    onChange={(e) => setCapForm({ ...capForm, vlan_tag: e.target.value, tagged_mode: e.target.value ? 'include_any' : 'exclude_all' })}
                    placeholder="100 200"
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:py-2"
                  />
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <div className="flex items-center gap-2 max-md:flex-wrap max-md:min-w-0">
                {!capStatus.running ? (
                  <button
                    onClick={handleStartCap}
                    className="inline-flex items-center gap-2 px-4 py-2 max-md:py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium cursor-pointer"
                  >
                    <Play className="w-4 h-4" />
                    {t.startCapture}
                  </button>
                ) : (
                  <button
                    onClick={handleStopCap}
                    className="inline-flex items-center gap-2 px-4 py-2 max-md:py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-sm font-medium cursor-pointer"
                  >
                    <Square className="w-4 h-4" />
                    {t.stopCapture}
                  </button>
                )}
                <span className="text-xs text-slate-400 font-mono max-md:[overflow-wrap:anywhere]">
                  {capStatus.captured_count || 0} packets {capStatus.bpf_filter ? `• BPF: ${capStatus.bpf_filter}` : ''}
                </span>
              </div>

              <div className="flex items-center gap-2 max-md:flex-wrap">
                <button
                  disabled={!capStatus.captured_count}
                  onClick={() => triggerDownload('/api/diagnostics/capture/download?fmt=pcap')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 max-md:py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 disabled:opacity-40 text-xs font-medium cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-sky-500" />
                  {t.downloadPcap}
                </button>
                <button
                  disabled={!capStatus.captured_count}
                  onClick={() => triggerDownload('/api/diagnostics/capture/download?fmt=csv')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 max-md:py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 disabled:opacity-40 text-xs font-medium cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-sky-500" />
                  {t.downloadCsv}
                </button>
              </div>
            </div>

            {capStatus.error && (
              <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 text-xs">
                {capStatus.error}
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-hidden">
            <div className="max-h-[420px] overflow-y-auto max-md:overflow-x-auto">
              <table className="w-full max-md:min-w-[640px] text-left text-xs font-mono">
                <thead className="sticky top-0 bg-slate-100 dark:bg-slate-950 text-slate-400 uppercase">
                  <tr>
                    <th className="py-2 px-3">#</th>
                    <th className="py-2 px-3">Time</th>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 px-3">Destination</th>
                    <th className="py-2 px-3">Proto</th>
                    <th className="py-2 px-3">Len</th>
                    <th className="py-2 px-3">Info</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {(capStatus.packets || []).slice().reverse().map((p: any) => (
                    <tr key={p.no} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-1.5 px-3 text-slate-500">{p.no}</td>
                      <td className="py-1.5 px-3 text-slate-400">{p.time}</td>
                      <td className="py-1.5 px-3">{p.src}{p.sport ? `:${p.sport}` : ''}</td>
                      <td className="py-1.5 px-3">{p.dst}{p.dport ? `:${p.dport}` : ''}</td>
                      <td className="py-1.5 px-3 text-sky-400 font-semibold">{p.protocol}</td>
                      <td className="py-1.5 px-3">{p.length}</td>
                      <td className="py-1.5 px-3 text-slate-400 truncate max-w-[380px]">{p.info}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 4. PING */}
      {tab === 'ping' && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-5">
          <form onSubmit={handlePing} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">{t.hostname}</label>
              <input
                value={pingForm.hostname}
                onChange={(e) => setPingForm({ ...pingForm, hostname: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">{t.ipProtocol}</label>
              <select
                value={pingForm.ip_protocol}
                onChange={(e) => setPingForm({ ...pingForm, ip_protocol: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              >
                <option value="IPv4">IPv4</option>
                <option value="IPv6">IPv6</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">{t.sourceAddress}</label>
              <select
                value={pingForm.source_address}
                onChange={(e) => setPingForm({ ...pingForm, source_address: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              >
                <option value="">Auto (default)</option>
                {sourceAddresses.map((s) => (
                  <option key={s.value} value={s.value}>{s.label}</option>
                ))}
              </select>
            </div>
            <div className="flex gap-2">
              <div className="w-20">
                <label className="block text-xs text-slate-400 mb-1">Count</label>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={pingForm.count}
                  onChange={(e) => setPingForm({ ...pingForm, count: Number(e.target.value) })}
                  className="w-full px-2.5 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
                />
              </div>
              <button
                type="submit"
                disabled={pingLoading}
                className="flex-1 mt-auto py-2 max-md:py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
              >
                {pingLoading ? '...' : 'Ping'}
              </button>
            </div>
          </form>

          {pingRes && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs text-slate-400">Packet Loss</div>
                  <div className={`text-lg font-bold ${pingRes.loss_pct > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                    {pingRes.loss_pct}%
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs text-slate-400">Min RTT</div>
                  <div className="text-lg font-bold">{pingRes.min_ms ?? '—'} ms</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs text-slate-400">Avg RTT</div>
                  <div className="text-lg font-bold text-sky-400">{pingRes.avg_ms ?? '—'} ms</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs text-slate-400">Max RTT</div>
                  <div className="text-lg font-bold">{pingRes.max_ms ?? '—'} ms</div>
                </div>
              </div>

              <div className="h-44 max-sm:h-40 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={pingRes.replies}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                    <XAxis dataKey="seq" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} unit="ms" />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: 10 }} />
                    <Area type="monotone" dataKey="rtt_ms" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>

              <pre className="p-4 max-sm:p-3 rounded-xl bg-slate-950 text-emerald-400 font-mono text-xs overflow-x-auto max-md:whitespace-pre-wrap max-md:[overflow-wrap:anywhere]">
                {pingRes.raw_output}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* 5. TRACEROUTE */}
      {tab === 'traceroute' && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-5">
          <form onSubmit={handleTrace} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">{t.hostname}</label>
              <input
                value={traceForm.hostname}
                onChange={(e) => setTraceForm({ ...traceForm, hostname: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">{t.maxHops}</label>
              <input
                type="number"
                min={1}
                max={40}
                value={traceForm.max_hops}
                onChange={(e) => setTraceForm({ ...traceForm, max_hops: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
            </div>
            <label className="inline-flex items-center gap-2 text-xs pb-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={traceForm.reverse_lookup}
                onChange={(e) => setTraceForm({ ...traceForm, reverse_lookup: e.target.checked })}
                className="accent-sky-500"
              />
              {t.reverseLookup}
            </label>
            <button
              type="submit"
              disabled={traceLoading}
              className="py-2 max-md:py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
            >
              {traceLoading ? t.running : 'Traceroute'}
            </button>
          </form>

          {traceRes && (
            <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-50 dark:bg-slate-950 text-slate-400 uppercase">
                  <tr>
                    <th className="py-2.5 px-4">Hop</th>
                    <th className="py-2.5 px-4">IP / Hostname</th>
                    <th className="py-2.5 px-4">RTT (ms)</th>
                    <th className="py-2.5 px-4">Avg</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {traceRes.hops?.map((h: any) => (
                    <tr key={h.hop}>
                      <td className="py-2 px-4 font-bold text-sky-400">{h.hop}</td>
                      <td className="py-2 px-4">
                        {h.timeout ? <span className="text-slate-500">* * * (timeout)</span> : `${h.ip} ${h.hostname ? `(${h.hostname})` : ''}`}
                      </td>
                      <td className="py-2 px-4 text-slate-400">{h.rtts?.join(' / ') || '—'}</td>
                      <td className="py-2 px-4">{h.avg_ms !== null ? `${h.avg_ms} ms` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* 6. TEST PORT */}
      {tab === 'testport' && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-5">
          <form onSubmit={handleTestPort} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">{t.hostname}</label>
              <input
                value={portForm.hostname}
                onChange={(e) => setPortForm({ ...portForm, hostname: e.target.value })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">{t.port}</label>
              <input
                type="number"
                min={1}
                max={65535}
                value={portForm.port}
                onChange={(e) => setPortForm({ ...portForm, port: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
              />
            </div>
            <label className="inline-flex items-center gap-2 text-xs pb-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={portForm.show_remote_text}
                onChange={(e) => setPortForm({ ...portForm, show_remote_text: e.target.checked })}
                className="accent-sky-500"
              />
              {t.showRemoteText}
            </label>
            <button
              type="submit"
              disabled={portLoading}
              className="py-2 max-md:py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
            >
              {portLoading ? t.running : t.testBtn}
            </button>
          </form>

          {portRes && (
            <div className="space-y-3">
              <div
                className={`p-4 rounded-xl border text-sm font-medium ${
                  portRes.open
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                    : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
                }`}
              >
                {portRes.message}
              </div>
              {portRes.remote_text && (
                <pre className="p-4 rounded-xl bg-slate-950 text-sky-300 font-mono text-xs overflow-x-auto whitespace-pre-wrap max-md:[overflow-wrap:anywhere]">
                  {portRes.remote_text}
                </pre>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
