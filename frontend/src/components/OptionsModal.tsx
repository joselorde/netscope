import React, { useEffect, useState } from 'react';
import { X, Save, Trash2, Settings } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  open: boolean;
  onClose: () => void;
  lang: Lang;
  onSaved: (settings: Record<string, any>) => void;
  onToast: (msg: string) => void;
}

export const OptionsModal: React.FC<Props> = ({ open, onClose, lang, onSaved, onToast }) => {
  const [tab, setTab] = useState<'general' | 'additional' | 'shares' | 'apps'>('general');
  const [cfg, setCfg] = useState<Record<string, any>>({
    scan_speed: 3,
    default_ports: '21,22,23,25,53,80,135,139,443,445,1433,3306,3389,5900,8080,8443',
    scan_shares: true,
    grab_banners: true,
    zebra_striping: true,
    rdp_port: 3389,
    ssh_port: 22,
  });
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    api.getSettings().then((s) => setCfg((prev) => ({ ...prev, ...s }))).catch(() => {});
  }, [open]);

  if (!open) return null;

  const save = async () => {
    setSaving(true);
    try {
      const updated = await api.saveSettings(cfg);
      onSaved(updated);
      onToast(lang === 'pt' ? 'Opções guardadas com sucesso.' : 'Options saved successfully.');
      onClose();
    } catch (e: any) {
      onToast(String(e.message || e));
    } finally {
      setSaving(false);
    }
  };

  const clearData = async () => {
    if (!confirm(lang === 'pt' ? 'Limpar todos os dispositivos e histórico de scans da base de dados local?' : 'Clear all devices and scan history from the local database?')) return;
    await api.clearStoredData();
    onToast(lang === 'pt' ? 'Dados locais limpos.' : 'Local data cleared.');
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-sm flex items-center justify-center p-4 max-md:p-3 max-sm:p-2">
      <div className="panel w-full max-w-2xl overflow-hidden shadow-2xl max-md:flex max-md:flex-col max-md:max-h-[calc(100dvh-1.5rem)] max-sm:max-h-[calc(100dvh-1rem)]" role="dialog" aria-modal="true" aria-labelledby="options-modal-title">
        <div className="px-5 py-4 max-sm:px-4 max-sm:py-2 max-md:shrink-0 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between max-sm:gap-2">
          <div id="options-modal-title" className="flex items-center gap-2 font-bold text-slate-900 dark:text-white max-sm:min-w-0">
            <Settings size={18} className="text-blue-600" />
            {lang === 'pt' ? 'Opções do NetScope' : 'NetScope Options'}
          </div>
          <button onClick={onClose} aria-label={lang === 'pt' ? 'Fechar' : 'Close'} title={lang === 'pt' ? 'Fechar' : 'Close'} className="p-1 max-sm:w-10 max-sm:h-10 max-sm:inline-flex max-sm:items-center max-sm:justify-center max-sm:shrink-0 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"><X size={18} /></button>
        </div>

        <div className="flex border-b border-slate-200 dark:border-slate-800 px-5 pt-2 gap-2 text-xs font-medium max-md:shrink-0 max-md:overflow-x-auto max-sm:px-2 max-sm:gap-1">
          {[
            { id: 'general', label: lang === 'pt' ? 'Geral & Velocidade' : 'General & Speed' },
            { id: 'additional', label: lang === 'pt' ? 'Portas & Protocolos' : 'Ports & Protocols' },
            { id: 'shares', label: lang === 'pt' ? 'Partilhas SMB' : 'SMB Shares' },
            { id: 'apps', label: lang === 'pt' ? 'Interface & Dados' : 'UI & Data' },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id as any)}
              className={`px-3 py-2 border-b-2 transition max-md:shrink-0 max-md:whitespace-nowrap max-sm:min-h-10 ${tab === t.id ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800'}`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="p-5 space-y-4 text-sm min-h-[220px] max-md:flex-1 max-md:min-h-0 max-md:overflow-y-auto max-sm:p-4">
          {tab === 'general' && (
            <>
              <div>
                <label className="text-xs font-medium text-slate-600 dark:text-slate-400 block mb-1">
                  {lang === 'pt' ? `Velocidade de Scan (Concorrência: nível ${cfg.scan_speed || 3}/5)` : `Scan Speed (Concurrency: level ${cfg.scan_speed || 3}/5)`}
                </label>
                <input
                  type="range" min={1} max={5} value={Number(cfg.scan_speed || 3)}
                  onChange={(e) => setCfg({ ...cfg, scan_speed: Number(e.target.value) })}
                  className="w-full accent-blue-600 max-sm:h-8"
                />
                <div className="flex justify-between text-[11px] text-slate-400 max-sm:gap-2">
                  <span>{lang === 'pt' ? '1 — Discreto' : '1 — Stealth/Slow'}</span>
                  <span>{lang === 'pt' ? '3 — Equilibrado' : '3 — Balanced'}</span>
                  <span>{lang === 'pt' ? '5 — Máximo' : '5 — Insane'}</span>
                </div>
              </div>
              <label className="flex items-center gap-2 cursor-pointer max-sm:items-start max-sm:py-1">
                <input type="checkbox" checked={Boolean(cfg.grab_banners)} onChange={(e) => setCfg({ ...cfg, grab_banners: e.target.checked })} className="rounded accent-blue-600 max-sm:w-5 max-sm:h-5 max-sm:shrink-0" />
                <span>{lang === 'pt' ? 'Capturar banners de serviço automaticamente durante o scan' : 'Automatically grab service banners during scans'}</span>
              </label>
            </>
          )}

          {tab === 'additional' && (
            <div className="space-y-3">
              <div>
                <label className="text-xs font-medium text-slate-600 dark:text-slate-400 block mb-1">{lang === 'pt' ? 'Portas TCP Predefinidas' : 'Default TCP Ports'}</label>
                <input className="input font-mono text-xs" value={cfg.default_ports || ''} onChange={(e) => setCfg({ ...cfg, default_ports: e.target.value })} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs font-medium text-slate-600 dark:text-slate-400 block mb-1">RDP Port</label>
                  <input className="input font-mono" type="number" value={cfg.rdp_port || 3389} onChange={(e) => setCfg({ ...cfg, rdp_port: Number(e.target.value) })} />
                </div>
                <div>
                  <label className="text-xs font-medium text-slate-600 dark:text-slate-400 block mb-1">SSH Port</label>
                  <input className="input font-mono" type="number" value={cfg.ssh_port || 22} onChange={(e) => setCfg({ ...cfg, ssh_port: Number(e.target.value) })} />
                </div>
              </div>
            </div>
          )}

          {tab === 'shares' && (
            <div className="space-y-3">
              <label className="flex items-center gap-2 cursor-pointer max-sm:items-start max-sm:py-1">
                <input type="checkbox" checked={Boolean(cfg.scan_shares)} onChange={(e) => setCfg({ ...cfg, scan_shares: e.target.checked })} className="rounded accent-blue-600 max-sm:w-5 max-sm:h-5 max-sm:shrink-0" />
                <span>{lang === 'pt' ? 'Enumerar partilhas SMB/Windows (porta 445) durante o scan' : 'Enumerate SMB/Windows shares (port 445) during scans'}</span>
              </label>
              <p className="text-xs text-slate-500">
                {lang === 'pt'
                  ? 'Permite detetar pastas partilhadas expostas na rede semipública para a Auditoria Forense.'
                  : 'Detects shared folders exposed on semipublic networks for Forensic Auditing.'}
              </p>
            </div>
          )}

          {tab === 'apps' && (
            <div className="space-y-4">
              <label className="flex items-center gap-2 cursor-pointer max-sm:items-start max-sm:py-1">
                <input type="checkbox" checked={Boolean(cfg.zebra_striping)} onChange={(e) => setCfg({ ...cfg, zebra_striping: e.target.checked })} className="rounded accent-blue-600 max-sm:w-5 max-sm:h-5 max-sm:shrink-0" />
                <span>{lang === 'pt' ? 'Linhas alternadas (Zebra Striping) na tabela do Scanner' : 'Alternate row shading (Zebra Striping) in Scanner table'}</span>
              </label>
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800">
                <button onClick={clearData} className="btn-secondary max-sm:w-full max-sm:justify-center max-sm:text-left text-rose-600 border-rose-200 hover:bg-rose-50 dark:border-rose-900/50 dark:hover:bg-rose-950/30">
                  <Trash2 size={14} /> {lang === 'pt' ? 'Limpar Base de Dados Local (Dispositivos & Histórico)' : 'Clear Local Database (Devices & History)'}
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="px-5 py-3.5 max-sm:px-4 max-sm:py-3 max-md:shrink-0 bg-slate-50 dark:bg-slate-900/60 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
          <button onClick={onClose} className="btn-secondary">{lang === 'pt' ? 'Cancelar' : 'Cancel'}</button>
          <button onClick={save} disabled={saving} className="btn-primary"><Save size={14} /> {lang === 'pt' ? 'Guardar' : 'Save'}</button>
        </div>
      </div>
    </div>
  );
};
