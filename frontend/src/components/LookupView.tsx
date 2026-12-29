import React, { useState } from 'react';
import { Search, Server, Monitor, FolderOpen, Play, Loader2 } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  initialHost?: string;
}

export const LookupView: React.FC<Props> = ({ lang, initialHost = '' }) => {
  const [tab, setTab] = useState<'workstation' | 'wmi' | 'snmp' | 'file'>('workstation');
  const [host, setHost] = useState(initialHost || '127.0.0.1');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [wmiQuery, setWmiQuery] = useState('SELECT Caption, Version, CSName, LastBootUpTime FROM Win32_OperatingSystem');
  const [snmpCommunity, setSnmpCommunity] = useState('public');
  const [snmpOids, setSnmpOids] = useState('1.3.6.1.2.1.1.1.0\n1.3.6.1.2.1.1.5.0\n1.3.6.1.2.1.1.3.0');
  const [remotePath, setRemotePath] = useState('C$\\Windows\\System32\\drivers\\etc\\hosts');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  React.useEffect(() => {
    if (initialHost) setHost(initialHost);
  }, [initialHost]);

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!host.trim()) return;
    setLoading(true);
    setError('');
    setResult(null);
    try {
      if (tab === 'workstation') {
        setResult(await api.lookupWorkstation({ host: host.trim() }));
      } else if (tab === 'wmi') {
        setResult(await api.lookupWmi({ host: host.trim(), query: wmiQuery.trim(), username: username.trim() || undefined, password: password || undefined }));
      } else if (tab === 'snmp') {
        const oids = snmpOids.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
        setResult(await api.lookupSnmpCustom({ host: host.trim(), community: snmpCommunity.trim() || 'public', oids }));
      } else {
        setResult(await api.lookupRemoteFile({ host: host.trim(), share_path: remotePath.trim() }));
      }
    } catch (err: any) {
      setError(String(err.message || err));
    } finally {
      setLoading(false);
    }
  };

  const tabs = [
    { id: 'workstation', label: lang === 'pt' ? 'Workstation & Partilhas' : 'Workstation & Shares', icon: Monitor },
    { id: 'wmi', label: 'Remote WMI (WQL)', icon: Server },
    { id: 'snmp', label: 'SNMP Custom OIDs', icon: Search },
    { id: 'file', label: lang === 'pt' ? 'Ficheiro Remoto (C$)' : 'Remote File (C$)', icon: FolderOpen },
  ] as const;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 max-sm:grid max-sm:grid-cols-2">
        {tabs.map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              onClick={() => { setTab(t.id); setResult(null); setError(''); }}
              className={`px-3.5 py-2 rounded-xl text-sm font-medium flex items-center gap-2 transition max-md:min-h-11 max-sm:px-2.5 max-sm:text-xs max-sm:text-left ${
                tab === t.id
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-blue-50 dark:hover:bg-slate-800'
              }`}
            >
              <Icon size={15} className="max-md:shrink-0" /> {t.label}
            </button>
          );
        })}
      </div>

      <form onSubmit={run} className="panel p-5 max-sm:p-4 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="text-xs font-medium text-slate-500 block mb-1">{lang === 'pt' ? 'IP ou Hostname Alvo' : 'Target IP or Hostname'}</label>
            <input className="input font-mono max-md:text-base max-md:min-h-11" value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.50" />
          </div>

          {tab === 'wmi' && (
            <>
              <div>
                <label className="text-xs font-medium text-slate-500 block mb-1">{lang === 'pt' ? 'Utilizador (opcional)' : 'Username (optional)'}</label>
                <input className="input max-md:text-base max-md:min-h-11" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="DOMAIN\Administrator" />
              </div>
              <div>
                <label className="text-xs font-medium text-slate-500 block mb-1">Password (opcional)</label>
                <input className="input max-md:text-base max-md:min-h-11" type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" />
              </div>
            </>
          )}

          {tab === 'snmp' && (
            <div>
              <label className="text-xs font-medium text-slate-500 block mb-1">Community String</label>
              <input className="input font-mono max-md:text-base max-md:min-h-11" value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} />
            </div>
          )}

          {tab === 'file' && (
            <div className="md:col-span-2">
              <label className="text-xs font-medium text-slate-500 block mb-1">{lang === 'pt' ? 'Caminho na Partilha Administrativa' : 'Admin Share Path'}</label>
              <input className="input font-mono max-md:text-base max-md:min-h-11" value={remotePath} onChange={(e) => setRemotePath(e.target.value)} />
            </div>
          )}
        </div>

        {tab === 'wmi' && (
          <div>
            <label className="text-xs font-medium text-slate-500 block mb-1">WQL Query</label>
            <div className="flex flex-wrap gap-1.5 mb-2">
              {[
                { label: 'OS Info', q: 'SELECT Caption, Version, CSName, LastBootUpTime FROM Win32_OperatingSystem' },
                { label: 'Computer System', q: 'SELECT Name, Domain, Manufacturer, Model, UserName FROM Win32_ComputerSystem' },
                { label: 'Local Admins/Users', q: 'SELECT Name, Disabled, PasswordRequired, SID FROM Win32_UserAccount WHERE LocalAccount=True' },
                { label: 'Shares', q: 'SELECT Name, Path, Description FROM Win32_Share' },
              ].map((p) => (
                <button type="button" key={p.label} onClick={() => setWmiQuery(p.q)} className="text-[11px] px-2 py-1 max-md:px-3 max-md:min-h-10 max-md:text-xs rounded-lg bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300 hover:bg-blue-100">
                  {p.label}
                </button>
              ))}
            </div>
            <input className="input font-mono text-xs max-md:text-base max-md:min-h-11" value={wmiQuery} onChange={(e) => setWmiQuery(e.target.value)} />
          </div>
        )}

        {tab === 'snmp' && (
          <div>
            <label className="text-xs font-medium text-slate-500 block mb-1">OIDs (1 por linha)</label>
            <textarea className="input font-mono text-xs h-24 max-md:text-base max-md:h-32" value={snmpOids} onChange={(e) => setSnmpOids(e.target.value)} />
          </div>
        )}

        <button type="submit" disabled={loading} className="btn-primary max-md:min-h-11 max-sm:w-full max-sm:justify-center">
          {loading ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
          {lang === 'pt' ? 'Executar Consulta' : 'Run Lookup'}
        </button>
      </form>

      {error && (
        <div className="panel p-4 border-rose-300 dark:border-rose-800 bg-rose-50/70 dark:bg-rose-950/30 text-sm text-rose-700 dark:text-rose-300 max-md:[overflow-wrap:anywhere]">
          {error}
        </div>
      )}

      {result && (
        <div className="panel p-5 max-sm:p-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-2">{lang === 'pt' ? 'Resultado da Consulta' : 'Lookup Result'}</h3>
          <pre className="p-3.5 rounded-xl bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto max-h-[460px] whitespace-pre-wrap max-md:[overflow-wrap:anywhere] max-md:p-2.5">
            {JSON.stringify(result, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
