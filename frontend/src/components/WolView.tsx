import React, { useEffect, useState } from 'react';
import { Power, Plus, Trash2, RefreshCw, Activity, Wifi } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onToast: (msg: string) => void;
}

export const WolView: React.FC<Props> = ({ lang, onToast }) => {
  const [targets, setTargets] = useState<any[]>([]);
  const [name, setName] = useState('');
  const [ip, setIp] = useState('');
  const [mac, setMac] = useState('');
  const [notes, setNotes] = useState('');
  const [pingStatus, setPingStatus] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      setTargets(await api.getWolTargets());
    } catch { /* ignore */ }
  };

  useEffect(() => { load(); }, []);

  const addTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mac.trim()) return;
    try {
      await api.addWolTarget({ name: name.trim() || ip.trim() || mac.trim(), ip: ip.trim(), mac: mac.trim(), notes: notes.trim() });
      setName(''); setIp(''); setMac(''); setNotes('');
      onToast(lang === 'pt' ? 'Dispositivo guardado na lista Wake-on-LAN.' : 'Device saved to Wake-on-LAN list.');
      load();
    } catch (err: any) {
      onToast(String(err.message || err));
    }
  };

  const wakeOne = async (t: any) => {
    try {
      await api.wakeWolTarget(t.id);
      onToast(`${lang === 'pt' ? 'Magic Packet enviado para' : 'Magic Packet sent to'} ${t.name || t.mac} (${t.mac})`);
      load();
    } catch (err: any) {
      onToast(String(err.message || err));
    }
  };

  const wakeAll = async () => {
    setBusy(true);
    let ok = 0;
    for (const t of targets) {
      try {
        await api.wakeWolTarget(t.id);
        ok++;
      } catch { /* continue */ }
    }
    setBusy(false);
    onToast(lang === 'pt' ? `Magic Packet enviado para ${ok} dispositivo(s).` : `Magic Packet sent to ${ok} device(s).`);
    load();
  };

  const checkPing = async (t: any) => {
    if (!t.ip) return;
    setPingStatus((p) => ({ ...p, [t.id]: '...' }));
    try {
      const res = await api.runPing({ hostname: t.ip, count: 1, interval: 1, protocol: 'ipv4' });
      const alive = res.received > 0;
      setPingStatus((p) => ({ ...p, [t.id]: alive ? `Online (${res.avg_ms ?? 0} ms)` : 'Offline' }));
    } catch {
      setPingStatus((p) => ({ ...p, [t.id]: 'Offline' }));
    }
  };

  const remove = async (id: number) => {
    await api.deleteWolTarget(id);
    load();
  };

  return (
    <div className="space-y-4">
      <div className="panel p-5 max-sm:p-4">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2.5 max-md:min-w-0">
            <div className="max-md:shrink-0 w-9 h-9 rounded-xl bg-blue-600 text-white flex items-center justify-center shadow-sm">
              <Power size={18} />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-white">Wake-on-LAN (WoL)</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {lang === 'pt'
                  ? 'Ligue PCs e servidores remotamente via Magic Packet (UDP 9). Pode também adicionar com 1 clique no Scanner.'
                  : 'Wake remote PCs & servers via Magic Packet (UDP 9). You can also add targets in 1 click from the Scanner.'}
              </p>
            </div>
          </div>
          <div className="flex gap-2 max-md:flex-wrap">
            <button onClick={load} className="btn-secondary text-xs max-md:min-h-10"><RefreshCw size={14} /> {lang === 'pt' ? 'Atualizar' : 'Refresh'}</button>
            <button onClick={wakeAll} disabled={busy || targets.length === 0} className="btn-primary text-xs max-md:min-h-10">
              <Power size={14} /> {lang === 'pt' ? `Ligar Todos (${targets.length})` : `Wake All (${targets.length})`}
            </button>
          </div>
        </div>

        <form onSubmit={addTarget} className="grid grid-cols-1 md:grid-cols-5 gap-2.5">
          <input className="input max-md:text-base max-md:min-h-11" placeholder={lang === 'pt' ? 'Nome (ex: Servidor Lab)' : 'Name (e.g. Lab Server)'} value={name} onChange={(e) => setName(e.target.value)} />
          <input className="input font-mono max-md:text-base max-md:min-h-11" placeholder="IP (ex: 192.168.1.50)" value={ip} onChange={(e) => setIp(e.target.value)} />
          <input className="input font-mono max-md:text-base max-md:min-h-11" placeholder="MAC (ex: AA:BB:CC:DD:EE:FF)" value={mac} onChange={(e) => setMac(e.target.value)} required />
          <input className="input max-md:text-base max-md:min-h-11" placeholder={lang === 'pt' ? 'Notas (opcional)' : 'Notes (optional)'} value={notes} onChange={(e) => setNotes(e.target.value)} />
          <button type="submit" className="btn-primary justify-center max-md:min-h-11"><Plus size={15} /> {lang === 'pt' ? 'Adicionar' : 'Add'}</button>
        </form>
      </div>

      <div className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left max-md:min-w-[680px]">
            <thead className="bg-slate-50 dark:bg-slate-900/60 border-b border-slate-200 dark:border-slate-800 text-xs uppercase text-slate-500">
              <tr>
                <th className="px-4 py-3">{lang === 'pt' ? 'Nome' : 'Name'}</th>
                <th className="px-4 py-3">IP</th>
                <th className="px-4 py-3">MAC</th>
                <th className="px-4 py-3">{lang === 'pt' ? 'Estado Ping' : 'Ping Status'}</th>
                <th className="px-4 py-3">{lang === 'pt' ? 'Último WoL' : 'Last Woken'}</th>
                <th className="px-4 py-3 text-right">{lang === 'pt' ? 'Ações' : 'Actions'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {targets.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                    <Wifi className="mx-auto mb-2 opacity-30" size={28} />
                    {lang === 'pt'
                      ? 'Nenhum dispositivo guardado. Adicione acima ou clique num IP no Scanner de Rede → "Adicionar ao Wake-on-LAN".'
                      : 'No saved WoL targets yet. Add one above or click an IP in Network Scanner → "Add to Wake-on-LAN".'}
                  </td>
                </tr>
              ) : targets.map((t) => (
                <tr key={t.id} className="hover:bg-blue-50/40 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">
                    {t.name}
                    {t.notes && <div className="text-xs text-slate-500 font-normal">{t.notes}</div>}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">{t.ip || '—'}</td>
                  <td className="px-4 py-3 font-mono text-xs text-blue-700 dark:text-blue-400">{t.mac}</td>
                  <td className="px-4 py-3 text-xs">
                    {pingStatus[t.id] ? (
                      <span className={`badge ${pingStatus[t.id].startsWith('Online') ? 'badge-green' : pingStatus[t.id] === '...' ? 'badge-blue' : 'badge-red'}`}>
                        {pingStatus[t.id]}
                      </span>
                    ) : <span className="text-slate-400">—</span>}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500 font-mono">{t.last_woken ? String(t.last_woken).replace('T', ' ').slice(0, 19) : '—'}</td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      {t.ip && (
                        <button onClick={() => checkPing(t)} className="btn-secondary text-xs py-1 px-2 max-md:min-h-10" title="Ping">
                          <Activity size={13} /> Ping
                        </button>
                      )}
                      <button onClick={() => wakeOne(t)} className="btn-primary text-xs py-1 px-2.5 max-md:min-h-10">
                        <Power size={13} /> {lang === 'pt' ? 'Ligar' : 'Wake'}
                      </button>
                      <button onClick={() => remove(t.id)} className="p-1.5 rounded-lg text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40 max-md:p-2.5" title="Delete">
                        <Trash2 size={14} />
                      </button>
                    </div>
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
