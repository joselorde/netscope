import React, { useEffect, useState } from 'react';
import { Activity, RefreshCw, Wifi } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api';
import { Lang, translations } from '../i18n';

interface Props {
  lang: Lang;
  trafficHistory: { timestamp: string; rx: number; tx: number }[];
  latestTraffic: any;
}

export const MonitoringView: React.FC<Props> = ({ lang, trafficHistory, latestTraffic }) => {
  const t = translations[lang];
  const [conns, setConns] = useState<any[]>([]);
  const [wifi, setWifi] = useState<any>(null);
  const [loadingWifi, setLoadingWifi] = useState(false);

  const loadConns = () => api.getConnections().then(setConns).catch(() => {});
  const loadWifi = async () => {
    setLoadingWifi(true);
    try {
      setWifi(await api.getWifi());
    } finally {
      setLoadingWifi(false);
    }
  };

  useEffect(() => {
    loadConns();
    loadWifi();
    const id = setInterval(loadConns, 5000);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="space-y-5">
      {/* Live Traffic Chart */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="w-5 h-5 text-sky-400" />
            <h3 className="font-semibold text-base">{t.liveBandwidth}</h3>
          </div>
          <div className="flex gap-4 text-xs font-mono max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1">
            <span className="text-emerald-400">↓ RX: {latestTraffic?.total_rx_kbps ?? 0} KB/s</span>
            <span className="text-sky-400">↑ TX: {latestTraffic?.total_tx_kbps ?? 0} KB/s</span>
          </div>
        </div>

        <div className="h-56 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={trafficHistory}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
              <XAxis dataKey="timestamp" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#94a3b8" fontSize={11} unit=" KB/s" />
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: 10 }} />
              <Area type="monotone" dataKey="rx" name="Download (KB/s)" stroke="#10b981" fill="#10b981" fillOpacity={0.2} />
              <Area type="monotone" dataKey="tx" name="Upload (KB/s)" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Interfaces Table */}
        <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs max-md:min-w-[560px]">
            <thead className="bg-slate-50 dark:bg-slate-950 text-slate-400 uppercase">
              <tr>
                <th className="py-2 px-3">Interface</th>
                <th className="py-2 px-3">RX (KB/s)</th>
                <th className="py-2 px-3">TX (KB/s)</th>
                <th className="py-2 px-3">Total RX (MB)</th>
                <th className="py-2 px-3">Total TX (MB)</th>
                <th className="py-2 px-3">Errors / Drops</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
              {(latestTraffic?.interfaces || []).slice(0, 8).map((iface: any) => (
                <tr key={iface.name}>
                  <td className="py-2 px-3 font-sans font-medium">{iface.name}</td>
                  <td className="py-2 px-3 text-emerald-400">{iface.rx_kbps}</td>
                  <td className="py-2 px-3 text-sky-400">{iface.tx_kbps}</td>
                  <td className="py-2 px-3">{iface.bytes_recv_mb}</td>
                  <td className="py-2 px-3">{iface.bytes_sent_mb}</td>
                  <td className="py-2 px-3 text-slate-400">
                    {iface.errin + iface.errout} / {iface.dropin + iface.dropout}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Wi-Fi Analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Wifi className="w-5 h-5 text-sky-400" />
              <h3 className="font-semibold text-sm">{t.wifiNetworks}</h3>
            </div>
            <button
              onClick={loadWifi}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:border-sky-500 cursor-pointer max-md:p-2.5"
            >
              <RefreshCw className={`w-4 h-4 ${loadingWifi ? 'animate-spin' : ''}`} />
            </button>
          </div>

          {wifi?.current?.ssid && (
            <div className="p-3 rounded-xl bg-sky-500/10 border border-sky-500/20 text-xs flex flex-wrap gap-4 max-sm:gap-x-3 max-sm:gap-y-1 max-md:[overflow-wrap:anywhere]">
              <span><strong>SSID:</strong> {wifi.current.ssid}</span>
              <span><strong>Signal:</strong> {wifi.current.signal}</span>
              <span><strong>Channel:</strong> {wifi.current.channel}</span>
              <span><strong>Radio:</strong> {wifi.current.radio}</span>
            </div>
          )}

          <div className="max-h-64 overflow-y-auto max-md:overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950 text-slate-400 uppercase sticky top-0">
                <tr>
                  <th className="py-2 px-3">SSID</th>
                  <th className="py-2 px-3">BSSID</th>
                  <th className="py-2 px-3">Signal</th>
                  <th className="py-2 px-3">Ch</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {(wifi?.networks || []).length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-6 text-center text-slate-500">
                      {lang === 'pt' ? 'Interface Wi-Fi não detetada ou sem redes próximas.' : 'No Wi-Fi adapter or nearby networks found.'}
                    </td>
                  </tr>
                ) : (
                  wifi.networks.map((n: any, i: number) => (
                    <tr key={i}>
                      <td className="py-2 px-3 font-medium max-md:[overflow-wrap:anywhere]">{n.ssid}</td>
                      <td className="py-2 px-3 font-mono text-slate-400 max-md:whitespace-nowrap">{n.bssid}</td>
                      <td className="py-2 px-3">
                        <span className={n.signal_pct >= 70 ? 'text-emerald-400' : n.signal_pct >= 45 ? 'text-amber-400' : 'text-rose-400'}>
                          {n.signal_pct}%
                        </span>
                      </td>
                      <td className="py-2 px-3 font-mono">{n.channel}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 space-y-4">
          <h3 className="font-semibold text-sm">{t.wifiChannels}</h3>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={wifi?.channel_usage || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="channel" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: 10 }} />
                <Bar dataKey="count" fill="#38bdf8" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Active Connections */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-sm">{t.activeConns} ({conns.length})</h3>
          <button
            onClick={loadConns}
            className="px-3 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-xs cursor-pointer max-md:min-h-10"
          >
            {t.refresh}
          </button>
        </div>
        <div className="max-h-72 overflow-y-auto max-md:overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs font-mono max-md:min-w-[620px]">
            <thead className="bg-slate-50 dark:bg-slate-950 text-slate-400 uppercase sticky top-0">
              <tr>
                <th className="py-2 px-3">Process</th>
                <th className="py-2 px-3">PID</th>
                <th className="py-2 px-3">Proto</th>
                <th className="py-2 px-3">Local</th>
                <th className="py-2 px-3">Remote</th>
                <th className="py-2 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {conns.map((c, idx) => (
                <tr key={idx}>
                  <td className="py-1.5 px-3 font-sans font-medium">{c.process}</td>
                  <td className="py-1.5 px-3 text-slate-400">{c.pid}</td>
                  <td className="py-1.5 px-3 text-sky-400">{c.protocol}</td>
                  <td className="py-1.5 px-3">{c.local}</td>
                  <td className="py-1.5 px-3">{c.remote || '—'}</td>
                  <td className="py-1.5 px-3">
                    <span className={c.status === 'ESTABLISHED' ? 'text-emerald-400' : 'text-slate-400'}>{c.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
