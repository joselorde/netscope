import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Cpu, Download, HardDrive, Radio, RefreshCw, Server } from 'lucide-react';
import { api, triggerDownload } from '../api';
import { Lang, translations } from '../i18n';

export const InfraView: React.FC<{ lang: Lang }> = ({ lang }) => {
  const t = translations[lang];
  const [host, setHost] = useState('192.168.1.1');
  const [community, setCommunity] = useState('public');
  const [port, setPort] = useState(161);
  const [snmpRes, setSnmpRes] = useState<any>(null);
  const [snmpLoading, setSnmpLoading] = useState(false);

  const [dhcpRes, setDhcpRes] = useState<any>(null);
  const [dhcpLoading, setDhcpLoading] = useState(false);

  const runSnmp = async (e: React.FormEvent) => {
    e.preventDefault();
    setSnmpLoading(true);
    try {
      setSnmpRes(await api.querySnmp({ host, community, port }));
    } finally {
      setSnmpLoading(false);
    }
  };

  const runDhcp = async () => {
    setDhcpLoading(true);
    try {
      setDhcpRes(await api.checkDhcp());
    } finally {
      setDhcpLoading(false);
    }
  };

  useEffect(() => {
    runDhcp();
  }, []);

  return (
    <div className="space-y-5">
      {/* SNMP Query */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4">
        <div className="flex items-center gap-2">
          <Server className="w-5 h-5 text-sky-400" />
          <h3 className="font-semibold text-base">{t.snmpTitle}</h3>
        </div>

        <form onSubmit={runSnmp} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Host / IP</label>
            <input
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Community (SNMPv2c)</label>
            <input
              value={community}
              onChange={(e) => setCommunity(e.target.value)}
              className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">UDP Port</label>
            <input
              type="number"
              value={port}
              onChange={(e) => setPort(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base"
            />
          </div>
          <button
            type="submit"
            disabled={snmpLoading}
            className="py-2 max-md:py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
          >
            {snmpLoading ? t.running : t.querySnmp}
          </button>
        </form>

        {snmpRes && (
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-sm">
            {snmpRes.reachable ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                {Object.entries(snmpRes.data || {}).map(([k, v]) => (
                  <div key={k} className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-slate-400 font-mono max-md:[overflow-wrap:anywhere]">{k}</div>
                    <div className="font-medium mt-0.5 break-all">{String(v ?? '—')}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-rose-400 text-xs">
                SNMP unreachable on {snmpRes.host}: {snmpRes.error}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Rogue DHCP */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4">
        <div className="flex items-center justify-between max-sm:flex-wrap max-sm:gap-2">
          <div className="flex items-center gap-2">
            <Radio className="w-5 h-5 text-sky-400" />
            <h3 className="font-semibold text-base">{t.dhcpTitle}</h3>
          </div>
          <button
            onClick={runDhcp}
            disabled={dhcpLoading}
            className="inline-flex items-center gap-1.5 px-4 py-2 max-md:py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${dhcpLoading ? 'animate-spin' : ''}`} />
            {t.checkDhcp}
          </button>
        </div>

        {dhcpRes && (
          <div className="space-y-3">
            <div
              className={`p-3.5 rounded-xl border flex items-center gap-2.5 text-sm ${
                dhcpRes.rogue_suspected
                  ? 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
              }`}
            >
              {dhcpRes.rogue_suspected ? <AlertTriangle className="w-5 h-5" /> : <CheckCircle2 className="w-5 h-5" />}
              <span>{lang === 'pt' ? dhcpRes.message : dhcpRes.message_en}</span>
            </div>

            {dhcpRes.servers?.length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {dhcpRes.servers.map((s: any, i: number) => (
                  <div key={i} className="p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs">
                    <div className="font-mono font-bold text-sky-400 text-sm">{s.ip}</div>
                    <div className="text-slate-400 mt-0.5 max-md:[overflow-wrap:anywhere]">{s.adapter}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export const LocalPcView: React.FC<{ lang: Lang }> = ({ lang }) => {
  const t = translations[lang];
  const [pc, setPc] = useState<any>(null);

  const load = () => api.getLocalPc().then(setPc).catch(() => {});
  useEffect(() => {
    load();
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, []);

  if (!pc) return <div className="text-sm text-slate-400 p-6">Loading...</div>;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5">
          <div className="text-xs text-slate-400">Host & OS</div>
          <div className="font-semibold text-base mt-1 max-md:[overflow-wrap:anywhere]">{pc.hostname}</div>
          <div className="text-xs text-slate-500 mt-0.5">{pc.os} ({pc.architecture})</div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5">
          <div className="text-xs text-slate-400 flex items-center gap-1.5"><Cpu className="w-3.5 h-3.5 text-sky-400" /> CPU</div>
          <div className="text-2xl font-bold mt-1 text-sky-400">{pc.cpu_percent}%</div>
          <div className="text-xs text-slate-500">{pc.cpu_cores_physical}C / {pc.cpu_cores_logical}T</div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5">
          <div className="text-xs text-slate-400">RAM</div>
          <div className="text-2xl font-bold mt-1 text-emerald-400">{pc.memory.percent}%</div>
          <div className="text-xs text-slate-500">{pc.memory.used_gb} / {pc.memory.total_gb} GB</div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5">
          <div className="text-xs text-slate-400">Uptime</div>
          <div className="text-2xl font-bold mt-1">{pc.uptime_hours} h</div>
          <div className="text-xs text-slate-500">Boot: {pc.boot_time}</div>
        </div>
      </div>

      {/* Disks */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 space-y-3">
        <div className="flex items-center gap-2">
          <HardDrive className="w-4 h-4 text-sky-400" />
          <h3 className="font-semibold text-sm">{t.disks}</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {pc.disks.map((d: any) => (
            <div key={d.mountpoint} className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 space-y-2">
              <div className="flex justify-between text-sm font-medium max-md:gap-2 max-md:min-w-0">
                <span>{d.device} ({d.fstype})</span>
                <span>{d.percent}%</span>
              </div>
              <div className="h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full ${d.percent > 85 ? 'bg-rose-500' : 'bg-sky-500'}`}
                  style={{ width: `${d.percent}%` }}
                />
              </div>
              <div className="text-xs text-slate-400">
                {d.used_gb} GB / {d.total_gb} GB ({d.free_gb} GB free)
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Top Processes */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 space-y-3">
        <h3 className="font-semibold text-sm">{t.topProcesses}</h3>
        <div className="max-h-72 overflow-y-auto max-md:overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
          <table className="w-full max-md:min-w-[420px] text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950 text-slate-400 uppercase sticky top-0">
              <tr>
                <th className="py-2 px-3">PID</th>
                <th className="py-2 px-3">Process</th>
                <th className="py-2 px-3">Memory (MB)</th>
                <th className="py-2 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
              {pc.top_processes.map((p: any) => (
                <tr key={p.pid}>
                  <td className="py-1.5 px-3 text-slate-400">{p.pid}</td>
                  <td className="py-1.5 px-3 font-sans font-medium">{p.name}</td>
                  <td className="py-1.5 px-3 text-sky-400">{p.memory_mb} MB</td>
                  <td className="py-1.5 px-3 text-slate-400">{p.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export const ExportsHistoryView: React.FC<{ lang: Lang }> = ({ lang }) => {
  const t = translations[lang];
  const [history, setHistory] = useState<any[]>([]);

  useEffect(() => {
    api.getScanHistory().then(setHistory).catch(() => {});
  }, []);

  const datasets = [
    { id: 'devices', label: lang === 'pt' ? 'Inventário de Dispositivos' : 'Network Devices Inventory', formats: ['csv', 'json', 'xml', 'html'] },
    { id: 'arp', label: lang === 'pt' ? 'Tabela ARP' : 'ARP Table', formats: ['csv', 'json', 'xml', 'html'] },
    { id: 'security', label: lang === 'pt' ? 'Auditoria de Segurança' : 'Security Audit Report', formats: ['csv', 'json', 'xml', 'html'] },
    { id: 'history', label: lang === 'pt' ? 'Histórico de Scans' : 'Scan History', formats: ['csv', 'json', 'xml', 'html'] },
  ];

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4">
        <h3 className="font-semibold text-base">{t.exportsCenter}</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {datasets.map((ds) => (
            <div key={ds.id} className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 flex flex-wrap items-center justify-between gap-3">
              <span className="font-medium text-sm">{ds.label}</span>
              <div className="flex gap-1.5 max-md:flex-wrap">
                {ds.formats.map((fmt) => (
                  <button
                    key={fmt}
                    onClick={() => triggerDownload(`/api/export/${ds.id}?fmt=${fmt}`)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 max-md:py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:border-sky-500 text-xs font-semibold uppercase cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-sky-500" />
                    {fmt}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-3">
        <h3 className="font-semibold text-base">{t.scanHistory}</h3>
        <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
          <table className="w-full max-md:min-w-[600px] text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950 text-slate-400 uppercase">
              <tr>
                <th className="py-2.5 px-4">#</th>
                <th className="py-2.5 px-4">Subnet</th>
                <th className="py-2.5 px-4">Scanned</th>
                <th className="py-2.5 px-4">Online</th>
                <th className="py-2.5 px-4">New</th>
                <th className="py-2.5 px-4">Security Score</th>
                <th className="py-2.5 px-4">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500 font-sans">
                    {lang === 'pt' ? 'Ainda não existem scans registados.' : 'No scan history yet.'}
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id}>
                    <td className="py-2 px-4">{h.id}</td>
                    <td className="py-2 px-4 text-sky-400">{h.subnet}</td>
                    <td className="py-2 px-4">{h.total_scanned}</td>
                    <td className="py-2 px-4 text-emerald-400">{h.online_hosts}</td>
                    <td className="py-2 px-4">{h.new_hosts}</td>
                    <td className="py-2 px-4">{h.security_score}/100</td>
                    <td className="py-2 px-4 text-slate-400">{new Date(h.started_at).toLocaleString()}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
