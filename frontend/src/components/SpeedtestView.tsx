import React, { useEffect, useState } from 'react';
import { Activity, ArrowDownCircle, ArrowUpCircle, Download, Gauge, Globe, Play, Square, User, Wifi } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onToast: (msg: string) => void;
}

// Non-linear scale matching Google Fiber / Ookla gauge: 0, 10, 50, 100, 200, 500, 750, 1000 (1g), 2000 (2g)
const TICKS = [
  { val: 0, label: '0' },
  { val: 10, label: '10' },
  { val: 50, label: '50' },
  { val: 100, label: '100' },
  { val: 200, label: '200' },
  { val: 500, label: '500' },
  { val: 750, label: '750' },
  { val: 1000, label: '1g' },
  { val: 2000, label: '2g' },
];

function mbpsToRatio(mbps: number): number {
  const v = Math.max(0, Math.min(2000, mbps));
  for (let i = 0; i < TICKS.length - 1; i++) {
    const a = TICKS[i].val;
    const b = TICKS[i + 1].val;
    if (v <= b) {
      const seg = (v - a) / (b - a);
      return (i + seg) / (TICKS.length - 1);
    }
  }
  return 1;
}

function polar(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

function describeClockwiseArc(cx: number, cy: number, r: number, startAngle: number, endAngle: number) {
  const start = polar(cx, cy, r, startAngle);
  const end = polar(cx, cy, r, endAngle);
  const largeArc = endAngle - startAngle > 180 ? '1' : '0';
  return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${largeArc} 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
}

const GAUGE_R = 110;
const GAUGE_SWEEP = 270;
const GAUGE_START = -135;
const GAUGE_ARC_PATH = describeClockwiseArc(160, 155, GAUGE_R, GAUGE_START, GAUGE_START + GAUGE_SWEEP);
const GAUGE_ARC_LEN = 2 * Math.PI * GAUGE_R * (GAUGE_SWEEP / 360);

function MiniSparkline({ data, color }: { data: number[]; color: string }) {
  if (!data || data.length < 2) {
    return <div className="h-12 w-full rounded-lg bg-slate-100/70 dark:bg-slate-800/50" />;
  }
  const max = Math.max(...data, 10);
  const w = 180;
  const h = 48;
  const pts = data.map((v, i) => {
    const x = (i / (data.length - 1)) * w;
    const y = h - (v / max) * (h - 6) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `M 0,${h} L ${pts.join(' L ')} L ${w},${h} Z`;
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-12 overflow-visible">
      <path d={area} fill={color} opacity="0.85" />
    </svg>
  );
}

export const SpeedtestView: React.FC<Props> = ({ lang, onToast }) => {
  const [st, setSt] = useState<any>({
    running: false,
    phase: 'idle',
    isp: '',
    public_ip: '',
    city: '',
    server: 'Cloudflare Edge',
    ping_ms: null,
    jitter_ms: null,
    download_mbps: 0,
    upload_mbps: 0,
    current_mbps: 0,
    download_samples: [],
    upload_samples: [],
    history: [],
    error: '',
  });

  const loadStatus = async () => {
    try {
      setSt(await api.getSpeedtestStatus());
    } catch { /* ignore */ }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  useEffect(() => {
    if (!st.running) return;
    const id = setInterval(loadStatus, 350);
    return () => clearInterval(id);
  }, [st.running]);

  const start = async () => {
    try {
      await api.startSpeedtest();
      await loadStatus();
    } catch (e: any) {
      onToast(String(e.message || e));
    }
  };

  const stop = async () => {
    await api.stopSpeedtest();
    await loadStatus();
  };

  const exportCsv = () => {
    const rows = st.history || [];
    if (!rows.length) return;
    const header = 'Timestamp,ISP,Public_IP,City,Server,Ping_ms,Jitter_ms,Download_Mbps,Upload_Mbps';
    const body = rows.map((r: any) =>
      `"${r.timestamp}","${r.isp}","${r.public_ip}","${r.city}","${r.server}",${r.ping_ms},${r.jitter_ms},${r.download_mbps},${r.upload_mbps}`
    ).join('\n');
    const blob = new Blob([`${header}\n${body}`], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `netscope-speedtest-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
  };

  // Gauge geometry: -135° to +135° (270° sweep)
  const startDeg = -135;
  const sweepDeg = 270;
  const displayMbps = st.running
    ? (st.phase === 'ping' ? 0 : Number(st.current_mbps || 0))
    : Number(st.download_mbps || 0);
  const ratio = mbpsToRatio(displayMbps);
  const activeEndDeg = startDeg + ratio * sweepDeg;
  const activeColor = st.phase === 'upload' ? '#2563eb' : '#059669'; // Emerald for Download (like Google Fiber), Blue for Upload

  const phaseLabel: Record<string, string> = {
    idle: lang === 'pt' ? 'Pronto para testar' : 'Ready to test',
    ping: lang === 'pt' ? 'A medir Ping & Jitter...' : 'Measuring Ping & Jitter...',
    download: lang === 'pt' ? 'A testar Download...' : 'Testing Download...',
    upload: lang === 'pt' ? 'A testar Upload...' : 'Testing Upload...',
    done: lang === 'pt' ? 'Teste concluído' : 'Test completed',
    error: lang === 'pt' ? 'Erro no teste' : 'Test error',
  };

  return (
    <div className="space-y-5">
      {/* Main Speedtest Card (Google Fiber / Ookla style) */}
      <div className="panel p-6 space-y-6 max-sm:p-4 max-sm:space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-emerald-600 text-white flex items-center justify-center shadow-sm">
              <Gauge size={20} />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-white">
                {lang === 'pt' ? 'Teste de Velocidade de Internet (Speedtest)' : 'Internet Speed Test'}
              </h2>
              <p className="text-xs text-slate-500">
                {phaseLabel[st.phase] || st.phase}
                {st.error && <span className="text-rose-600 ml-2">({st.error})</span>}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {st.running ? (
              <button onClick={stop} className="btn-secondary text-rose-600 border-rose-200 hover:bg-rose-50">
                <Square size={14} /> {lang === 'pt' ? 'Parar' : 'Stop'}
              </button>
            ) : (
              <button onClick={start} className="btn-primary bg-emerald-600 hover:bg-emerald-700 px-5">
                <Play size={15} /> {lang === 'pt' ? 'Iniciar Teste' : 'Start Test'}
              </button>
            )}
          </div>
        </div>

        {/* Gauge + Metrics Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          {/* Speedometer Gauge */}
          <div className="lg:col-span-6 flex flex-col items-center justify-center">
            <svg viewBox="0 0 320 250" className="w-full max-w-[340px]">
              {/* Background Arc */}
              <path
                d={GAUGE_ARC_PATH}
                fill="none"
                stroke="currentColor"
                strokeWidth="22"
                strokeLinecap="butt"
                className="text-slate-200 dark:text-slate-800"
              />
              {/* Active Progress Arc (fixed circle + stroke-dashoffset so it NEVER leaves the track) */}
              <path
                d={GAUGE_ARC_PATH}
                fill="none"
                stroke={activeColor}
                strokeWidth="22"
                strokeLinecap="butt"
                strokeDasharray={GAUGE_ARC_LEN}
                strokeDashoffset={GAUGE_ARC_LEN * (1 - Math.max(0, Math.min(1, ratio)))}
                style={{ transition: 'stroke-dashoffset 0.25s ease-out, stroke 0.25s ease-out' }}
              />

              {/* Scale Labels */}
              {TICKS.map((tk, idx) => {
                const ang = startDeg + (idx / (TICKS.length - 1)) * sweepDeg;
                const pos = polar(160, 155, 82, ang);
                return (
                  <text
                    key={tk.label}
                    x={pos.x}
                    y={pos.y + 4}
                    textAnchor="middle"
                    fontSize="11"
                    fontWeight="600"
                    className="fill-slate-500 dark:fill-slate-400"
                  >
                    {tk.label}
                  </text>
                );
              })}

              {/* Center Needle */}
              <g transform={`rotate(${activeEndDeg}, 160, 155)`} style={{ transition: 'transform 0.25s ease-out' }}>
                <polygon points="156,155 164,155 161,72 159,72" className="fill-slate-400/70 dark:fill-slate-500/80" />
                <circle cx="160" cy="155" r="7" fill={activeColor} />
              </g>

              {/* Big Numeric Readout */}
              <text x="160" y="218" textAnchor="middle" fontSize="36" fontWeight="700" className="fill-slate-900 dark:fill-white font-mono">
                {displayMbps > 0 ? displayMbps.toFixed(1) : (st.running ? '...' : '0.0')}
              </text>
              <text x="160" y="238" textAnchor="middle" fontSize="13" fontWeight="500" className="fill-slate-400">
                Mbps {st.phase === 'upload' ? '(Upload)' : '(Download)'}
              </text>
            </svg>
          </div>

          {/* Right Side Metrics: PING, JITTER, DOWNLOAD, UPLOAD */}
          <div className="lg:col-span-6 grid grid-cols-1 sm:grid-cols-2 gap-4">
            {/* Ping & Jitter Column */}
            <div className="space-y-4">
              <div className={`p-4 rounded-2xl border transition ${st.phase === 'ping' ? 'border-emerald-500 bg-emerald-50/40 dark:bg-emerald-950/20 shadow-md' : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40'}`}>
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 uppercase">
                  <Wifi size={14} className="text-emerald-600" /> PING
                </div>
                <div className="mt-2 flex items-baseline gap-1.5">
                  <span className="text-3xl font-bold text-slate-900 dark:text-white font-mono">
                    {st.ping_ms !== null && st.ping_ms !== undefined ? st.ping_ms : '—'}
                  </span>
                  <span className="text-xs text-slate-400">ms</span>
                </div>
              </div>

              <div className={`p-4 rounded-2xl border transition ${st.phase === 'ping' ? 'border-emerald-500 bg-emerald-50/40 dark:bg-emerald-950/20 shadow-md' : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40'}`}>
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 uppercase">
                  <Activity size={14} className="text-blue-600" /> JITTER
                </div>
                <div className="mt-2 flex items-baseline gap-1.5">
                  <span className="text-3xl font-bold text-slate-900 dark:text-white font-mono">
                    {st.jitter_ms !== null && st.jitter_ms !== undefined ? st.jitter_ms : '—'}
                  </span>
                  <span className="text-xs text-slate-400">ms</span>
                </div>
              </div>
            </div>

            {/* Download & Upload Column with Live Sparklines */}
            <div className="space-y-4">
              <div className={`p-4 rounded-2xl border transition ${st.phase === 'download' ? 'border-emerald-500 bg-white dark:bg-slate-900 shadow-lg ring-2 ring-emerald-500/20' : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40'}`}>
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 uppercase">
                  <ArrowDownCircle size={14} className="text-emerald-600" /> DOWNLOAD
                </div>
                <div className="mt-2 flex items-end justify-between gap-2">
                  <div>
                    <div className="text-3xl font-bold text-slate-900 dark:text-white font-mono">
                      {st.download_mbps > 0 ? st.download_mbps.toFixed(1) : '—'}
                    </div>
                    <div className="text-xs text-slate-400">Mbps</div>
                  </div>
                  <div className="w-28">
                    <MiniSparkline data={st.download_samples || []} color="#059669" />
                  </div>
                </div>
              </div>

              <div className={`p-4 rounded-2xl border transition ${st.phase === 'upload' ? 'border-blue-500 bg-white dark:bg-slate-900 shadow-lg ring-2 ring-blue-500/20' : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40'}`}>
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 uppercase">
                  <ArrowUpCircle size={14} className="text-blue-600" /> UPLOAD
                </div>
                <div className="mt-2 flex items-end justify-between gap-2">
                  <div>
                    <div className="text-3xl font-bold text-slate-900 dark:text-white font-mono">
                      {st.upload_mbps > 0 ? st.upload_mbps.toFixed(1) : '—'}
                    </div>
                    <div className="text-xs text-slate-400">Mbps</div>
                  </div>
                  <div className="w-28">
                    <MiniSparkline data={st.upload_samples || []} color="#2563eb" />
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom ISP / Progress / Server Bar (just like Google Fiber) */}
        <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-full bg-emerald-50 dark:bg-emerald-950/50 text-emerald-600 flex items-center justify-center">
              <User size={16} />
            </div>
            <div>
              <div className="font-bold text-slate-900 dark:text-white">{st.isp || (lang === 'pt' ? 'Operador ISP' : 'ISP Provider')}</div>
              <div className="font-mono text-slate-500 max-md:[overflow-wrap:anywhere]">{st.public_ip || '—'}</div>
            </div>
          </div>

          {/* Step Indicators */}
          <div className="flex items-center gap-3 max-md:flex-wrap max-md:gap-2">
            {[
              { id: 'ping', icon: Wifi, label: 'Ping' },
              { id: 'download', icon: ArrowDownCircle, label: 'Download' },
              { id: 'upload', icon: ArrowUpCircle, label: 'Upload' },
            ].map((step) => {
              const Icon = step.icon;
              const isCur = st.phase === step.id;
              const isDone =
                st.phase === 'done' ||
                (step.id === 'ping' && (st.phase === 'download' || st.phase === 'upload')) ||
                (step.id === 'download' && st.phase === 'upload');
              return (
                <div
                  key={step.id}
                  className={`flex items-center gap-1 px-2.5 py-1 rounded-full font-medium transition ${
                    isCur
                      ? 'bg-emerald-600 text-white shadow-sm'
                      : isDone
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-400'
                  }`}
                >
                  <Icon size={13} /> {step.label}
                </div>
              );
            })}
          </div>

          <div className="flex items-center gap-2.5 text-right">
            <div>
              <div className="font-bold text-slate-900 dark:text-white">{st.server || 'Cloudflare Edge'}</div>
              <div className="text-slate-500">{st.city || 'Multi-Stream HTTPS'}</div>
            </div>
            <div className="w-8 h-8 rounded-full bg-blue-50 dark:bg-blue-950/50 text-blue-600 flex items-center justify-center">
              <Globe size={16} />
            </div>
          </div>
        </div>
      </div>

      {/* Saved Speedtest History */}
      <div className="panel p-5 max-sm:p-4 space-y-3">
        <div className="flex items-center justify-between max-sm:flex-wrap max-sm:gap-2">
          <h3 className="font-bold text-sm text-slate-900 dark:text-white">
            {lang === 'pt' ? `Histórico de Testes de Velocidade (${(st.history || []).length})` : `Speedtest History (${(st.history || []).length})`}
          </h3>
          <button onClick={exportCsv} disabled={!(st.history || []).length} className="btn-secondary text-xs py-1.5 max-md:py-2.5">
            <Download size={13} /> Export CSV
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full max-md:min-w-[640px] text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-900/60 border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase">
              <tr>
                <th className="px-3 py-2">{lang === 'pt' ? 'Data / Hora' : 'Timestamp'}</th>
                <th className="px-3 py-2">ISP / IP</th>
                <th className="px-3 py-2">Servidor</th>
                <th className="px-3 py-2">Ping</th>
                <th className="px-3 py-2">Jitter</th>
                <th className="px-3 py-2">Download</th>
                <th className="px-3 py-2">Upload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {(st.history || []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-8 text-center text-slate-400">
                    {lang === 'pt' ? 'Clique em "Iniciar Teste" acima para medir a velocidade real da sua ligação.' : 'Click "Start Test" above to measure your real Internet speed.'}
                  </td>
                </tr>
              ) : (st.history || []).map((h: any, idx: number) => (
                <tr key={idx} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="px-3 py-2 font-mono text-slate-500">{h.timestamp}</td>
                  <td className="px-3 py-2"><span className="font-semibold">{h.isp}</span> <span className="font-mono text-slate-400">{h.public_ip}</span></td>
                  <td className="px-3 py-2 text-slate-500">{h.server} {h.city ? `(${h.city})` : ''}</td>
                  <td className="px-3 py-2 font-mono">{h.ping_ms} ms</td>
                  <td className="px-3 py-2 font-mono">{h.jitter_ms} ms</td>
                  <td className="px-3 py-2 font-mono font-bold text-emerald-600">{Number(h.download_mbps).toFixed(1)} Mbps</td>
                  <td className="px-3 py-2 font-mono font-bold text-blue-600">{Number(h.upload_mbps).toFixed(1)} Mbps</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
