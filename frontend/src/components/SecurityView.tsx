import React, { useState } from 'react';
import { AlertTriangle, Check, ChevronDown, ChevronUp, Copy, Download, FileText, Loader2, RefreshCw, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import { api, triggerDownload } from '../api';
import { Lang, translations } from '../i18n';

interface Props {
  lang: Lang;
  audit: any;
  onRefresh: () => void;
  onAuditUpdated?: (newAudit: any) => void;
  onToast?: (msg: string) => void;
}

export const SecurityView: React.FC<Props> = ({ lang, audit, onRefresh, onAuditUpdated, onToast }) => {
  const t = translations[lang];
  const [reauditing, setReauditing] = useState(false);
  const [lastAuditTime, setLastAuditTime] = useState<string>('');
  const [deltaMsg, setDeltaMsg] = useState<string>('');
  const [expanded, setExpanded] = useState<Record<number, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string>('');

  const score = audit?.score ?? 100;
  const grade = audit?.grade ?? 'A';
  const findings = audit?.findings ?? [];
  const counts = audit?.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  const scoreColor =
    score >= 85 ? 'text-emerald-500' : score >= 65 ? 'text-amber-500' : 'text-rose-500';

  const sevBadge = (sev: string) => {
    switch (sev) {
      case 'critical':
        return 'bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30';
      case 'high':
        return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30';
      case 'medium':
        return 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30';
      case 'low':
        return 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30';
      default:
        return 'bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30';
    }
  };

  const runActiveReaudit = async () => {
    if (reauditing) return;
    setReauditing(true);
    const prevScore = score;
    const prevCount = findings.length;
    try {
      const fresh = await api.reauditSecurity();
      const now = new Date().toLocaleTimeString();
      setLastAuditTime(now);
      const diffScore = (fresh.score ?? 100) - prevScore;
      const diffFindings = (fresh.findings?.length ?? 0) - prevCount;
      const msg = lang === 'pt'
        ? `Re-auditoria ativa concluída às ${now} (${fresh.devices_evaluated ?? 0} dispositivos, Score ${fresh.score}/100, Δ ${diffScore >= 0 ? '+' : ''}${diffScore} pts, ${diffFindings >= 0 ? '+' : ''}${diffFindings} alertas)`
        : `Active re-audit finished at ${now} (${fresh.devices_evaluated ?? 0} devices, Score ${fresh.score}/100, Δ ${diffScore >= 0 ? '+' : ''}${diffScore} pts)`;
      setDeltaMsg(msg);
      if (onAuditUpdated) onAuditUpdated(fresh);
      else onRefresh();
      onToast?.(msg);
    } catch (e: any) {
      onToast?.(String(e.message || e));
    } finally {
      setReauditing(false);
    }
  };

  const copyCmd = (cmd: string, key: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1500);
  };

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="panel p-6 flex items-center gap-5 max-sm:p-4 max-sm:gap-4">
          <div className="relative w-28 h-28 flex items-center justify-center shrink-0">
            <svg className="w-28 h-28 -rotate-90" viewBox="0 0 100 100">
              <circle cx="50" cy="50" r="42" stroke="currentColor" strokeWidth="8" fill="none" className="text-slate-200 dark:text-slate-800" />
              <circle
                cx="50" cy="50" r="42" stroke="currentColor" strokeWidth="8" fill="none"
                strokeDasharray={264} strokeDashoffset={264 - (264 * score) / 100}
                strokeLinecap="round" className={scoreColor}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className={`text-2xl font-bold ${scoreColor}`}>{score}</span>
              <span className="text-[11px] text-slate-400">/ 100 ({grade})</span>
            </div>
          </div>

          <div className="space-y-1.5 min-w-0">
            <h3 className="font-bold text-base text-slate-900 dark:text-white">{t.securityOverview}</h3>
            <p className="text-xs text-slate-500">
              {audit?.devices_evaluated ?? 0} {lang === 'pt' ? 'dispositivos avaliados' : 'devices evaluated'}
              {lastAuditTime && <span className="block text-emerald-600 dark:text-emerald-400 font-mono mt-0.5">✓ {lastAuditTime}</span>}
            </p>
            <button
              onClick={runActiveReaudit}
              disabled={reauditing}
              className="mt-1 btn-primary text-xs py-1.5 px-3 max-md:min-h-10"
            >
              {reauditing ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
              {reauditing
                ? (lang === 'pt' ? 'A re-auditar portas...' : 'Re-auditing ports...')
                : (lang === 'pt' ? 'Re-auditar Agora (Ativo)' : 'Re-audit Now (Active)')}
            </button>
          </div>
        </div>

        <div className="lg:col-span-2 panel p-6 flex flex-col justify-between gap-4 max-sm:p-4">
          <div className="grid grid-cols-5 gap-3 text-center max-sm:grid-cols-3 max-sm:gap-2">
            {[
              ['Critical', counts.critical, 'text-rose-600 dark:text-rose-400'],
              ['High', counts.high, 'text-orange-600 dark:text-orange-400'],
              ['Medium', counts.medium, 'text-amber-600 dark:text-amber-400'],
              ['Low', counts.low, 'text-sky-600 dark:text-sky-400'],
              ['Info', counts.info, 'text-slate-500'],
            ].map(([label, val, cls]) => (
              <div key={label as string} className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 max-sm:p-2">
                <div className="text-[11px] text-slate-500 uppercase font-medium">{label}</div>
                <div className={`text-xl font-bold mt-1 ${cls}`}>{val as number}</div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => triggerDownload('/api/export/forensic-report?fmt=html')}
                className="btn-primary text-xs py-1.5 px-3 max-md:min-h-10"
              >
                <FileText size={14} /> {lang === 'pt' ? 'Relatório Forense (PDF/HTML)' : 'Forensic Report (PDF/HTML)'}
              </button>
              <button
                onClick={() => triggerDownload('/api/export/forensic-report?fmt=csv')}
                className="btn-secondary text-xs py-1.5 px-3 max-md:min-h-10"
              >
                <Download size={14} /> CSV Forense
              </button>
            </div>
            <div className="flex items-center gap-1.5 max-md:flex-wrap">
              <span className="text-xs text-slate-400">{t.exportAs}:</span>
              {(['csv', 'json', 'html'] as const).map((fmt) => (
                <button
                  key={fmt}
                  onClick={() => triggerDownload(`/api/export/security?fmt=${fmt}`)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-xs uppercase hover:bg-slate-50 dark:hover:bg-slate-800 max-md:min-h-10 max-md:px-3"
                >
                  <Download className="w-3 h-3 text-blue-600" /> {fmt}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {deltaMsg && (
        <div className="max-md:[overflow-wrap:anywhere] px-4 py-2.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-800 dark:text-emerald-300 font-medium">
          {deltaMsg}
        </div>
      )}

      {/* Findings List with Expandable Resolution & PowerShell */}
      <div className="panel p-5 space-y-3 max-sm:p-3">
        <div className="flex items-center justify-between max-md:flex-col max-md:items-start max-md:gap-1">
          <h3 className="font-bold text-sm text-slate-900 dark:text-white">
            {lang === 'pt' ? `Problemas Detetados & Passos de Resolução (${findings.length})` : `Detected Issues & Resolution Steps (${findings.length})`}
          </h3>
          <span className="text-xs text-slate-500">
            {lang === 'pt' ? 'Clique em "Como Resolver" para ver passos e comandos PowerShell.' : 'Click "How to Fix" to view steps and PowerShell commands.'}
          </span>
        </div>

        {findings.length === 0 ? (
          <div className="py-10 text-center space-y-2">
            <ShieldCheck className="w-10 h-10 text-emerald-500 mx-auto" />
            <div className="text-sm font-medium text-emerald-600 dark:text-emerald-400">{t.noFindings}</div>
          </div>
        ) : (
          findings.map((f: any, idx: number) => {
            const isOpen = Boolean(expanded[idx]);
            const steps: string[] = (lang === 'pt' ? f.steps : f.steps_en) || f.steps || [];
            const psCmd: string = f.powershell || '';
            return (
              <div
                key={idx}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 overflow-hidden"
              >
                <div className="p-4 flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-start gap-3 flex-1 min-w-[260px] max-sm:min-w-0 max-sm:basis-full">
                    <div className="mt-0.5 shrink-0">
                      {f.severity === 'critical' || f.severity === 'high' ? (
                        <ShieldAlert className="w-5 h-5 text-rose-500" />
                      ) : (
                        <AlertTriangle className="w-5 h-5 text-amber-500" />
                      )}
                    </div>
                    <div className="space-y-1 max-md:min-w-0 max-md:[overflow-wrap:anywhere]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`px-2 py-0.5 text-[10px] font-bold uppercase rounded border ${sevBadge(f.severity)}`}>
                          {f.severity}
                        </span>
                        {f.criticality === 'critical' && (
                          <span className="px-2 py-0.5 text-[10px] font-bold uppercase rounded bg-rose-600 text-white">
                            LAB / CRÍTICO
                          </span>
                        )}
                        <span className="font-semibold text-sm text-slate-900 dark:text-white">
                          {lang === 'pt' ? f.title : (f.title_en || f.title)}
                        </span>
                        <span className="font-mono text-xs text-blue-600 dark:text-blue-400 font-semibold">{f.ip}</span>
                        {f.device && f.device !== f.ip && (
                          <span className="text-xs text-slate-500">({f.device})</span>
                        )}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        {lang === 'pt' ? f.recommendation : (f.recommendation_en || f.recommendation)}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-semibold text-rose-600 dark:text-rose-400">-{f.penalty} pts</span>
                    {(steps.length > 0 || psCmd) && (
                      <button
                        onClick={() => setExpanded((p) => ({ ...p, [idx]: !p[idx] }))}
                        className="btn-secondary text-xs py-1 px-2.5 max-md:min-h-10"
                      >
                        {lang === 'pt' ? 'Como Resolver' : 'How to Fix'}
                        {isOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                      </button>
                    )}
                  </div>
                </div>

                {isOpen && (steps.length > 0 || psCmd) && (
                  <div className="px-4 pb-4 pt-3 border-t border-slate-200/80 dark:border-slate-800 bg-white dark:bg-slate-900/60 space-y-3">
                    {steps.length > 0 && (
                      <div>
                        <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                          {lang === 'pt' ? 'Passos de Resolução:' : 'Remediation Steps:'}
                        </div>
                        <ol className="list-decimal list-inside space-y-1 text-xs text-slate-600 dark:text-slate-300">
                          {steps.map((s, i) => <li key={i}>{s}</li>)}
                        </ol>
                      </div>
                    )}
                    {psCmd && (
                      <div>
                        <div className="flex items-center justify-between mb-1 max-md:flex-wrap max-md:gap-x-2">
                          <span className="text-xs font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1">
                            <Terminal size={12} className="text-blue-600" /> PowerShell (Executar como Administrador):
                          </span>
                          <button
                            onClick={() => copyCmd(psCmd, `ps-${idx}`)}
                            className="text-xs text-blue-600 hover:underline flex items-center gap-1 max-md:min-h-10"
                          >
                            {copiedKey === `ps-${idx}` ? <><Check size={12} /> Copiado</> : <><Copy size={12} /> Copiar Comando</>}
                          </button>
                        </div>
                        <pre className="p-2.5 rounded-lg bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto whitespace-pre-wrap max-md:[overflow-wrap:anywhere]">
                          {psCmd}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
