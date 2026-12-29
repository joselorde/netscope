import React, { useEffect, useState } from 'react';
import { Activity, AlertTriangle, Play, Plus, Square, Trash2, Zap } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onToast: (msg: string) => void;
}

export const ResilienceView: React.FC<Props> = ({ lang, onToast }) => {
  const [wd, setWd] = useState<any>({ running: false, targets: [], outages: [] });
  const [newHost, setNewHost] = useState('');
  const [newLabel, setNewLabel] = useState('');

  // Stress / Resilience test
  const [stressHost, setStressHost] = useState('192.168.1.1');
  const [stressPort, setStressPort] = useState(80);
  const [stressConc, setStressConc] = useState(10);
  const [stressRes, setStressRes] = useState<any>(null);
  const [stressLoading, setStressLoading] = useState(false);

  const loadWd = () => api.getWatchdogStatus().then(setWd).catch(() => {});

  useEffect(() => {
    loadWd();
    const id = setInterval(loadWd, 3000);
    return () => clearInterval(id);
  }, []);

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newHost.trim()) return;
    setWd(await api.addWatchdogTarget(newHost.trim(), newLabel.trim()));
    setNewHost('');
    setNewLabel('');
  };

  const handleStress = async (e: React.FormEvent) => {
    e.preventDefault();
    setStressLoading(true);
    try {
      setStressRes(await api.runStressTest({ host: stressHost, port: stressPort, concurrency: stressConc, rounds: 2 }));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setStressLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Multi-Target SLA Watchdog */}
      <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-base flex items-center gap-2">
              <Activity className="w-5 h-5 text-blue-600 dark:text-sky-400" />
              {lang === 'pt' ? 'Watchdog de Resiliência & SLA (Uptime / Jitter / Quedas)' : 'Resilience & SLA Watchdog (Uptime / Jitter / Outages)'}
            </h3>
            <p className="text-xs text-slate-500">
              {lang === 'pt' ? 'Monitorização contínua multi-alvo para detetar quebras intermitentes, jitter e perda de pacotes.' : 'Continuous multi-target monitoring for outages, jitter, and packet loss.'}
            </p>
          </div>
          {!wd.running ? (
            <button
              onClick={async () => setWd(await api.startWatchdog(3))}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-sm:w-full max-sm:justify-center"
            >
              <Play className="w-3.5 h-3.5" /> {lang === 'pt' ? 'Iniciar Watchdog' : 'Start Watchdog'}
            </button>
          ) : (
            <button
              onClick={async () => setWd(await api.stopWatchdog())}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-sm:w-full max-sm:justify-center"
            >
              <Square className="w-3.5 h-3.5" /> {lang === 'pt' ? 'Parar Watchdog' : 'Stop Watchdog'}
            </button>
          )}
        </div>

        <form onSubmit={handleAddTarget} className="flex flex-wrap gap-2 max-sm:flex-col">
          <input value={newHost} onChange={(e) => setNewHost(e.target.value)} placeholder="IP / Host (ex: 192.168.1.50)" className="px-3 py-1.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs font-mono max-md:text-base max-md:min-h-11 max-md:min-w-0" />
          <input value={newLabel} onChange={(e) => setNewLabel(e.target.value)} placeholder="Etiqueta (ex: Servidor Lab)" className="px-3 py-1.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:min-h-11 max-md:min-w-0" />
          <button type="submit" className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-sm:justify-center">
            <Plus className="w-3.5 h-3.5" /> {lang === 'pt' ? 'Adicionar Alvo' : 'Add Target'}
          </button>
        </form>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {(wd.targets || []).map((t: any) => (
            <div key={t.host} className="p-4 rounded-xl border border-blue-100 dark:border-slate-800 bg-blue-50/30 dark:bg-slate-950 space-y-2">
              <div className="flex items-start justify-between max-md:gap-2">
                <div className="max-md:min-w-0 max-md:[overflow-wrap:anywhere]">
                  <div className="font-semibold text-sm">{t.label}</div>
                  <div className="font-mono text-[11px] text-slate-500">{t.host}</div>
                </div>
                <div className="flex items-center gap-1.5 max-md:shrink-0">
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${t.status === 'up' ? 'bg-emerald-500/20 text-emerald-600' : t.status === 'down' ? 'bg-rose-500/20 text-rose-600' : 'bg-slate-500/20 text-slate-500'}`}>
                    {t.status}
                  </span>
                  <button onClick={async () => setWd(await api.removeWatchdogTarget(t.host))} className="text-slate-400 hover:text-rose-500 cursor-pointer max-md:inline-flex max-md:items-center max-md:justify-center max-md:min-h-10 max-md:min-w-10">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2 text-center text-xs font-mono">
                <div className="p-1.5 rounded bg-white dark:bg-slate-900">
                  <div className="text-[10px] text-slate-400">Uptime</div>
                  <div className="font-bold text-emerald-500">{t.uptime_pct}%</div>
                </div>
                <div className="p-1.5 rounded bg-white dark:bg-slate-900">
                  <div className="text-[10px] text-slate-400">Avg RTT</div>
                  <div className="font-bold text-blue-600 dark:text-sky-400">{t.avg_rtt ?? '—'} ms</div>
                </div>
                <div className="p-1.5 rounded bg-white dark:bg-slate-900">
                  <div className="text-[10px] text-slate-400">Jitter</div>
                  <div className="font-bold">{t.jitter_ms} ms</div>
                </div>
              </div>

              {t.history?.length > 1 && (
                <div className="h-20 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={t.history}>
                      <Area type="monotone" dataKey="rtt" stroke="#2563eb" fill="#3b82f6" fillOpacity={0.2} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Outages Log */}
        {wd.outages?.length > 0 && (
          <div className="space-y-1.5 pt-2">
            <div className="text-xs font-bold uppercase text-rose-500 flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4" /> {lang === 'pt' ? 'Registo Cronológico de Quedas (Outages)' : 'Outages Log'}
            </div>
            <div className="max-h-40 overflow-y-auto space-y-1 text-xs font-mono">
              {wd.outages.map((o: any, i: number) => (
                <div key={i} className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/20 flex justify-between max-md:flex-col max-md:gap-0.5 max-md:[overflow-wrap:anywhere]">
                  <span><strong>{o.label}</strong> ({o.host}) — Queda às {o.started_at}</span>
                  <span>{o.recovered_at ? `Recuperou às ${o.recovered_at}` : 'EM CURSO'}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* TCP Concurrency / Resilience Stress Test */}
      <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4 shadow-sm">
        <div className="flex items-center gap-2 font-semibold text-base">
          <Zap className="w-5 h-5 text-amber-500" />
          {lang === 'pt' ? 'Teste de Estabilidade & Carga TCP (Resiliência de Serviços)' : 'TCP Concurrency & Service Resilience Test'}
        </div>

        <form onSubmit={handleStress} className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs text-slate-500 mb-1">Host / IP</label>
            <input value={stressHost} onChange={(e) => setStressHost(e.target.value)} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-mono max-md:text-base max-md:min-h-11" />
          </div>
          <div>
            <label className="block text-xs text-slate-500 mb-1">Porta TCP</label>
            <input type="number" value={stressPort} onChange={(e) => setStressPort(Number(e.target.value))} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-mono max-md:text-base max-md:min-h-11" />
          </div>
          <div>
            <label className="block text-xs text-slate-500 mb-1">Ligações Concorrentes (1–25)</label>
            <input type="number" min={1} max={25} value={stressConc} onChange={(e) => setStressConc(Number(e.target.value))} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-mono max-md:text-base max-md:min-h-11" />
          </div>
          <button type="submit" disabled={stressLoading} className="py-2 px-4 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer max-md:min-h-11">
            {stressLoading ? '...' : lang === 'pt' ? 'Executar Teste' : 'Run Test'}
          </button>
        </form>

        {stressRes && (
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-center text-xs font-mono">
            <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
              <div className="text-slate-500 font-sans">Taxa Sucesso</div>
              <div className="text-lg font-bold text-emerald-500">{stressRes.success_rate_pct}%</div>
            </div>
            <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
              <div className="text-slate-500 font-sans">Avg RTT</div>
              <div className="text-lg font-bold text-blue-600 dark:text-sky-400">{stressRes.avg_ms ?? '—'} ms</div>
            </div>
            <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
              <div className="text-slate-500 font-sans">P95 RTT</div>
              <div className="text-lg font-bold">{stressRes.p95_ms ?? '—'} ms</div>
            </div>
            <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
              <div className="text-slate-500 font-sans">Falhas</div>
              <div className={`text-lg font-bold ${stressRes.failed > 0 ? 'text-rose-500' : 'text-emerald-500'}`}>{stressRes.failed}</div>
            </div>
            <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
              <div className="text-slate-500 font-sans">Veredito</div>
              <div className="text-sm font-bold font-sans mt-1 max-md:[overflow-wrap:anywhere]">{stressRes.verdict}</div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
