import React, { useEffect, useState } from 'react';
import { Camera, CheckCircle2, Download, FileCheck2, GitCompare, Save, ShieldAlert, Trash2 } from 'lucide-react';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, triggerDownload } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onToast: (msg: string) => void;
}

export const BeforeAfterView: React.FC<Props> = ({ lang, onToast }) => {
  const [snapshots, setSnapshots] = useState<any[]>([]);
  const [label, setLabel] = useState('');
  const [notes, setNotes] = useState('');
  const [beforeId, setBeforeId] = useState<number>(0);
  const [afterId, setAfterId] = useState<number>(0);
  const [diff, setDiff] = useState<any>(null);

  // Forensic Case Metadata
  const [caseMeta, setCaseMeta] = useState({ organization: '', auditor: '', case_id: '' });

  const load = () => {
    api.listSnapshots().then((list) => {
      setSnapshots(list);
      if (list.length >= 2 && !beforeId && !afterId) {
        setBeforeId(list[list.length - 1].id);
        setAfterId(list[0].id);
      }
    }).catch(() => {});
  };

  useEffect(() => {
    load();
    api.getSettings().then((s) => {
      if (s?.case_meta) setCaseMeta({ organization: s.case_meta.organization || '', auditor: s.case_meta.auditor || '', case_id: s.case_meta.case_id || '' });
    }).catch(() => {});
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const s = await api.createSnapshot(label || `Snapshot ${new Date().toLocaleDateString()}`, notes);
      setLabel('');
      setNotes('');
      load();
      onToast(lang === 'pt' ? `Snapshot guardado (Score ${s.security_score}/100 • SHA-256 ${s.sha256.slice(0, 10)})` : `Snapshot saved (Score ${s.security_score}/100)`);
    } catch (err: any) {
      onToast(err.message);
    }
  };

  const handleSaveCase = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.saveSettings({ case_meta: caseMeta });
    onToast(lang === 'pt' ? 'Dados forenses do caso guardados para todos os relatórios!' : 'Forensic case metadata saved!');
  };

  const handleCompare = async () => {
    if (!beforeId || !afterId) {
      onToast(lang === 'pt' ? 'Selecione dois snapshots (Antes e Depois).' : 'Select two snapshots (Before and After).');
      return;
    }
    try {
      setDiff(await api.compareSnapshots(beforeId, afterId));
    } catch (err: any) {
      onToast(err.message);
    }
  };

  const chartData = snapshots.slice().reverse().map((s) => ({
    name: s.label.slice(0, 14),
    score: s.security_score,
    alerts: s.findings_count,
  }));

  return (
    <div className="space-y-5">
      {/* Forensic Case Metadata (Chain of Custody) */}
      <form onSubmit={handleSaveCase} className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 shadow-sm space-y-3">
        <div className="flex items-center gap-2 font-semibold text-sm">
          <FileCheck2 className="w-4 h-4 text-blue-600 dark:text-sky-400" />
          {lang === 'pt' ? 'Cabeçalho Forense & Cadeia de Custódia (usado nos Relatórios PDF/HTML)' : 'Forensic Case Metadata & Chain of Custody'}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs text-slate-500 mb-1">{lang === 'pt' ? 'Organização / Cliente' : 'Organization / Client'}</label>
            <input value={caseMeta.organization} onChange={(e) => setCaseMeta({ ...caseMeta, organization: e.target.value })} placeholder="Ex: Laboratório Central" className="w-full px-3 py-1.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:min-h-11" />
          </div>
          <div>
            <label className="block text-xs text-slate-500 mb-1">{lang === 'pt' ? 'Nome do Auditor' : 'Auditor Name'}</label>
            <input value={caseMeta.auditor} onChange={(e) => setCaseMeta({ ...caseMeta, auditor: e.target.value })} placeholder="Ex: João Silva" className="w-full px-3 py-1.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:min-h-11" />
          </div>
          <div>
            <label className="block text-xs text-slate-500 mb-1">{lang === 'pt' ? 'Nº do Caso / Auditoria' : 'Case / Audit ID'}</label>
            <input value={caseMeta.case_id} onChange={(e) => setCaseMeta({ ...caseMeta, case_id: e.target.value })} placeholder="AUD-2026-001" className="w-full px-3 py-1.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs font-mono max-md:text-base max-md:min-h-11" />
          </div>
          <button type="submit" className="inline-flex items-center justify-center gap-1.5 py-1.5 px-4 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11">
            <Save className="w-3.5 h-3.5" /> {lang === 'pt' ? 'Guardar Dados do Caso' : 'Save Case Info'}
          </button>
        </div>
      </form>

      {/* Capture Snapshot + Score Evolution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form onSubmit={handleCreate} className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 shadow-sm space-y-3">
          <div className="flex items-center gap-2 font-semibold text-base">
            <Camera className="w-5 h-5 text-blue-600 dark:text-sky-400" />
            {lang === 'pt' ? 'Guardar Fotografia (Snapshot) da Auditoria Atual' : 'Capture Current Audit Snapshot'}
          </div>
          <p className="text-xs text-slate-500">
            {lang === 'pt'
              ? 'Guarde um Snapshot "Antes (Baseline)" antes de corrigir os problemas e outro "Depois" após aplicar as melhorias para provar os resultados com hash SHA-256.'
              : 'Save a "Before (Baseline)" snapshot and an "After" snapshot after remediation to prove improvements with SHA-256 integrity.'}
          </p>
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={lang === 'pt' ? 'Ex: Antes (Baseline Nov 2026) ou Pós-Correção VLAN' : 'e.g. Before (Baseline) or After Hardening'} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm max-md:text-base max-md:min-h-11" />
          <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder={lang === 'pt' ? 'Notas opcionais...' : 'Optional notes...'} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-md:text-base max-md:min-h-11" />
          <button type="submit" className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-md:w-full max-md:justify-center">
            <Camera className="w-4 h-4" /> {lang === 'pt' ? 'Criar Snapshot Agora' : 'Capture Snapshot Now'}
          </button>
        </form>

        <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 shadow-sm space-y-2">
          <h3 className="font-semibold text-sm">{lang === 'pt' ? 'Evolução do Score de Segurança' : 'Security Score Evolution'}</h3>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.2} />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: 10, color: '#fff' }} />
                <Line type="monotone" dataKey="score" name="Score" stroke="#2563eb" strokeWidth={2.5} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Compare Before vs After */}
      <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 max-sm:p-4 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 font-semibold text-base">
            <GitCompare className="w-5 h-5 text-blue-600 dark:text-sky-400" />
            {lang === 'pt' ? 'Comparar Antes vs. Depois (Prova de Resolução)' : 'Compare Before vs. After (Proof of Remediation)'}
          </div>
          {diff && (
            <button
              onClick={() => triggerDownload(`/api/export/before-after-report?before_id=${beforeId}&after_id=${afterId}`)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-md:w-full max-md:justify-center"
            >
              <Download className="w-3.5 h-3.5" />
              {lang === 'pt' ? 'Exportar Relatório Antes vs. Depois (PDF/HTML)' : 'Export Before vs. After Report (PDF/HTML)'}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select value={beforeId} onChange={(e) => setBeforeId(Number(e.target.value))} className="px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-sm:w-full max-sm:min-w-0 max-md:text-base max-md:min-h-11">
            <option value={0}>{lang === 'pt' ? 'Selecionar Snapshot ANTES...' : 'Select BEFORE snapshot...'}</option>
            {snapshots.map((s) => (
              <option key={s.id} value={s.id}>#{s.id} — {s.label} ({s.security_score}/100)</option>
            ))}
          </select>
          <span className="text-xs font-bold text-slate-400 max-sm:hidden">→</span>
          <select value={afterId} onChange={(e) => setAfterId(Number(e.target.value))} className="px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs max-sm:w-full max-sm:min-w-0 max-md:text-base max-md:min-h-11">
            <option value={0}>{lang === 'pt' ? 'Selecionar Snapshot DEPOIS...' : 'Select AFTER snapshot...'}</option>
            {snapshots.map((s) => (
              <option key={s.id} value={s.id}>#{s.id} — {s.label} ({s.security_score}/100)</option>
            ))}
          </select>
          <button onClick={handleCompare} className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-sm:w-full">
            {lang === 'pt' ? 'Comparar' : 'Compare'}
          </button>
        </div>

        {diff && (
          <div className="space-y-4 pt-2">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-center">
              <div className="p-3 rounded-xl bg-blue-50/50 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
                <div className="text-[11px] text-slate-500">Evolução Score</div>
                <div className={`text-2xl font-bold ${diff.score_delta >= 0 ? 'text-emerald-500' : 'text-rose-500'}`}>
                  {diff.score_delta > 0 ? `+${diff.score_delta}` : diff.score_delta} pts
                </div>
              </div>
              <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
                <div className="text-[11px] text-emerald-600 dark:text-emerald-400">Resolvidos</div>
                <div className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">{diff.resolved_count}</div>
              </div>
              <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30">
                <div className="text-[11px] text-amber-600 dark:text-amber-400">Pendentes</div>
                <div className="text-2xl font-bold text-amber-600 dark:text-amber-400">{diff.persistent_count}</div>
              </div>
              <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30">
                <div className="text-[11px] text-rose-600 dark:text-rose-400">Novos Riscos</div>
                <div className="text-2xl font-bold text-rose-600 dark:text-rose-400">{diff.new_count}</div>
              </div>
            </div>

            {diff.resolved_findings?.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-bold text-emerald-600 dark:text-emerald-400 uppercase flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" /> Problemas Resolvidos
                </div>
                {diff.resolved_findings.map((f: any, i: number) => (
                  <div key={i} className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-xs flex justify-between max-md:gap-2">
                    <span className="max-md:min-w-0 max-md:[overflow-wrap:anywhere]"><strong>{f.ip}</strong> — {f.title}</span>
                    <span className="font-mono text-emerald-600 max-md:shrink-0">FIXED</span>
                  </div>
                ))}
              </div>
            )}

            {diff.new_findings?.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-bold text-rose-600 dark:text-rose-400 uppercase flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" /> Novos Riscos Detetados
                </div>
                {diff.new_findings.map((f: any, i: number) => (
                  <div key={i} className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/20 text-xs flex justify-between max-md:gap-2">
                    <span className="max-md:min-w-0 max-md:[overflow-wrap:anywhere]"><strong>{f.ip}</strong> — {f.title}</span>
                    <span className="font-mono text-rose-600 max-md:shrink-0">NEW</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Snapshots Table */}
      <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-hidden shadow-sm">
        {/* Horizontal scroll on narrow screens */}
        <div className="overflow-x-auto">
        <table className="w-full text-left text-xs max-md:min-w-[600px]">
          <thead className="bg-blue-50/70 dark:bg-slate-950 text-slate-500 uppercase">
            <tr>
              <th className="py-2.5 px-4">#</th>
              <th className="py-2.5 px-4">Snapshot</th>
              <th className="py-2.5 px-4">Score</th>
              <th className="py-2.5 px-4">Hosts / Alerts</th>
              <th className="py-2.5 px-4">SHA-256 (Integridade)</th>
              <th className="py-2.5 px-4 text-right"></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
            {snapshots.map((s) => (
              <tr key={s.id}>
                <td className="py-2.5 px-4">{s.id}</td>
                <td className="py-2.5 px-4 font-sans font-semibold">{s.label}</td>
                <td className="py-2.5 px-4 font-bold text-blue-600 dark:text-sky-400">{s.security_score}/100 ({s.grade})</td>
                <td className="py-2.5 px-4">{s.online_hosts} hosts • {s.findings_count} alerts</td>
                <td className="py-2.5 px-4 text-slate-400">{s.sha256?.slice(0, 16)}…</td>
                <td className="py-2.5 px-4 text-right">
                  <button onClick={async () => { await api.deleteSnapshot(s.id); load(); }} className="text-slate-400 hover:text-rose-500 cursor-pointer max-md:inline-flex max-md:items-center max-md:justify-center max-md:min-h-10 max-md:min-w-10">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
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
