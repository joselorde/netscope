import React, { useState } from 'react';
import { CheckCircle2, Globe, Lock, Network, Play, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onToast: (msg: string) => void;
}

export const VlanConfigAuditView: React.FC<Props> = ({ lang, onToast }) => {
  const [subTab, setSubTab] = useState<'vlan' | 'tls' | 'dns'>('vlan');

  // VLAN Segmentation zones
  const [zones, setZones] = useState([
    { id: 1, name: 'Servidores Críticos / Lab', targets: '192.168.1.1', expected_isolated: true },
    { id: 2, name: 'DMZ / Gestão', targets: '10.0.0.1', expected_isolated: true },
  ]);
  const [vlanRes, setVlanRes] = useState<any>(null);
  const [vlanLoading, setVlanLoading] = useState(false);

  // TLS & HTTP Headers
  const [tlsHost, setTlsHost] = useState('192.168.1.1');
  const [tlsPort, setTlsPort] = useState(443);
  const [tlsRes, setTlsRes] = useState<any>(null);
  const [tlsLoading, setTlsLoading] = useState(false);

  // DNS & Email Security
  const [dnsDomain, setDnsDomain] = useState('google.com');
  const [dnsRes, setDnsRes] = useState<any>(null);
  const [dnsLoading, setDnsLoading] = useState(false);

  const runVlan = async () => {
    setVlanLoading(true);
    try {
      setVlanRes(await api.runVlanCheck(zones));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setVlanLoading(false);
    }
  };

  const runTls = async (e: React.FormEvent) => {
    e.preventDefault();
    setTlsLoading(true);
    try {
      setTlsRes(await api.auditTls(tlsHost, tlsPort));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setTlsLoading(false);
    }
  };

  const runDns = async (e: React.FormEvent) => {
    e.preventDefault();
    setDnsLoading(true);
    try {
      setDnsRes(await api.auditDns(dnsDomain));
    } catch (err: any) {
      onToast(err.message);
    } finally {
      setDnsLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2 p-1.5 rounded-2xl max-md:flex-col border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80">
        {(
          [
            ['vlan', lang === 'pt' ? 'Matriz de Isolamento VLAN / Firewall' : 'VLAN / Firewall Isolation Matrix', <Network className="w-4 h-4" />],
            ['tls', lang === 'pt' ? 'Auditoria TLS / SSL & Cabeçalhos HTTP' : 'TLS / SSL & HTTP Headers Audit', <Lock className="w-4 h-4" />],
            ['dns', lang === 'pt' ? 'Auditoria DNS & Email (SPF/DMARC/AXFR)' : 'DNS & Email Audit (SPF/DMARC/AXFR)', <Globe className="w-4 h-4" />],
          ] as const
        ).map(([id, label, icon]) => (
          <button
            key={id}
            onClick={() => setSubTab(id)}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition cursor-pointer max-md:min-h-11 max-md:text-left ${
              subTab === id ? 'bg-blue-600 text-white' : 'text-slate-600 dark:text-slate-400 hover:bg-blue-50 dark:hover:bg-slate-800'
            }`}
          >
            {icon} {label}
          </button>
        ))}
      </div>

      {/* 1. VLAN ISOLATION MATRIX */}
      {subTab === 'vlan' && (
        <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-semibold text-base">
                {lang === 'pt' ? 'Teste de Isolamento de VLANs & Segmentação' : 'VLAN Isolation & Segmentation Check'}
              </h3>
              <p className="text-xs text-slate-500">
                {lang === 'pt'
                  ? 'Verifica a partir desta máquina se servidores críticos/Lab respondem indevidamente em portas sensíveis (SSH, SMB, RDP, SQL, VNC).'
                  : 'Tests from this workstation whether sensitive zones/servers are improperly reachable on critical ports.'}
              </p>
            </div>
            <div className="flex gap-2 max-md:flex-wrap max-sm:w-full">
              <button
                onClick={() => setZones((prev) => [...prev, { id: Date.now(), name: 'Nova Zona', targets: '', expected_isolated: true }])}
                className="inline-flex items-center gap-1 px-3 py-2 rounded-xl border border-blue-200 dark:border-slate-700 text-xs font-semibold cursor-pointer max-md:min-h-11"
              >
                <Plus className="w-3.5 h-3.5" /> {lang === 'pt' ? 'Zona' : 'Add Zone'}
              </button>
              <button
                onClick={runVlan}
                disabled={vlanLoading}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer max-md:min-h-11 max-sm:flex-1 max-sm:justify-center"
              >
                <Play className="w-3.5 h-3.5" /> {vlanLoading ? '...' : lang === 'pt' ? 'Testar Segmentação' : 'Run Matrix Check'}
              </button>
            </div>
          </div>

          <div className="space-y-2">
            {zones.map((z) => (
              <div key={z.id} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center p-3 rounded-xl bg-blue-50/30 dark:bg-slate-950 border border-blue-100 dark:border-slate-800 text-xs">
                <input
                  value={z.name}
                  onChange={(e) => setZones((prev) => prev.map((x) => (x.id === z.id ? { ...x, name: e.target.value } : x)))}
                  placeholder="Nome da Zona"
                  className="md:col-span-3 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 max-md:min-w-0 max-md:text-base max-md:min-h-11"
                />
                <input
                  value={z.targets}
                  onChange={(e) => setZones((prev) => prev.map((x) => (x.id === z.id ? { ...x, targets: e.target.value } : x)))}
                  placeholder="IPs ou CIDR (ex: 192.168.10.5, 192.168.10.6)"
                  className="md:col-span-6 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono max-md:min-w-0 max-md:text-base max-md:min-h-11"
                />
                <label className="md:col-span-2 flex items-center gap-1.5 cursor-pointer max-md:min-h-10">
                  <input
                    type="checkbox"
                    checked={z.expected_isolated}
                    onChange={(e) => setZones((prev) => prev.map((x) => (x.id === z.id ? { ...x, expected_isolated: e.target.checked } : x)))}
                    className="accent-blue-600 max-md:w-5 max-md:h-5"
                  />
                  <span>{lang === 'pt' ? 'Deve estar isolada' : 'Must be isolated'}</span>
                </label>
                <div className="md:col-span-1 text-right">
                  <button onClick={() => setZones((prev) => prev.filter((x) => x.id !== z.id))} className="text-slate-400 hover:text-rose-500 cursor-pointer max-md:inline-flex max-md:items-center max-md:justify-center max-md:min-h-10 max-md:min-w-10">
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>

          {vlanRes && (
            <div className="space-y-3 pt-2">
              {vlanRes.zones.map((zr: any, idx: number) => (
                <div key={idx} className={`p-4 rounded-xl border ${zr.status === 'breach' ? 'border-rose-500/40 bg-rose-500/5' : zr.status === 'not_tested' ? 'border-amber-500/40 bg-amber-500/5' : 'border-emerald-500/40 bg-emerald-500/5'}`}>
                  <div className="flex items-center justify-between mb-2 max-md:flex-wrap max-md:gap-2">
                    <span className="font-bold text-sm max-md:min-w-0 max-md:[overflow-wrap:anywhere]">{zr.zone}</span>
                    <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold ${zr.status === 'breach' ? 'bg-rose-500/20 text-rose-600' : zr.status === 'not_tested' ? 'bg-amber-500/20 text-amber-700' : 'bg-emerald-500/20 text-emerald-600'}`}>
                      {zr.status === 'breach' ? `FALHA DE ISOLAMENTO (${zr.exposed_count} exposto)` : zr.status === 'not_tested' ? 'NÃO TESTADO (sem alvos válidos)' : 'ISOLADO / CONFORME'}
                    </span>
                  </div>
                  {zr.rejected?.length > 0 && (
                    <div className="mb-2 text-[11px] text-amber-700 dark:text-amber-400 max-md:[overflow-wrap:anywhere]">
                      Alvos recusados: {zr.rejected.map((r: any) => `${r.target} (${r.reason})`).join('; ')}
                    </div>
                  )}
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-xs font-mono">
                    {zr.hosts.map((h: any) => (
                      <div key={h.ip} className="p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex justify-between items-center max-md:gap-2">
                        <div className="max-md:min-w-0 max-md:[overflow-wrap:anywhere]">
                          <div className="font-bold">{h.ip}</div>
                          <div className="text-[11px] text-slate-500">Portas: {h.open_ports?.join(', ') || 'nenhuma'}</div>
                        </div>
                        {h.compliant ? <CheckCircle2 className="w-4 h-4 text-emerald-500" /> : <ShieldAlert className="w-4 h-4 text-rose-500" />}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 2. TLS & HTTP HEADERS AUDIT */}
      {subTab === 'tls' && (
        <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4 shadow-sm">
          <form onSubmit={runTls} className="flex flex-wrap gap-3 items-end">
            <div className="flex-1 min-w-[220px] max-sm:min-w-0 max-sm:basis-full">
              <label className="block text-xs text-slate-500 mb-1">Host / IP</label>
              <input value={tlsHost} onChange={(e) => setTlsHost(e.target.value)} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-mono max-md:text-base max-md:min-h-11" />
            </div>
            <div className="w-28">
              <label className="block text-xs text-slate-500 mb-1">Porta</label>
              <input type="number" value={tlsPort} onChange={(e) => setTlsPort(Number(e.target.value))} className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-mono max-md:text-base max-md:min-h-11" />
            </div>
            <button type="submit" disabled={tlsLoading} className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer max-md:min-h-11 max-sm:flex-1">
              {tlsLoading ? '...' : lang === 'pt' ? 'Auditar TLS & HTTP' : 'Audit TLS & HTTP'}
            </button>
          </form>

          {tlsRes && (
            <div className="space-y-4">
              {tlsRes.tls?.supported && (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                  <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
                    <div className="text-slate-500">Protocolo TLS</div>
                    <div className="font-bold text-sm text-blue-600 dark:text-sky-400">{tlsRes.tls.version}</div>
                  </div>
                  <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
                    <div className="text-slate-500">Cipher</div>
                    <div className="font-mono text-xs font-semibold truncate">{tlsRes.tls.cipher}</div>
                  </div>
                  <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
                    <div className="text-slate-500">Validade (Dias)</div>
                    <div className="font-bold text-sm">{tlsRes.tls.days_left ?? '—'}</div>
                  </div>
                  <div className="p-3 rounded-xl bg-blue-50/40 dark:bg-slate-950 border border-blue-100 dark:border-slate-800">
                    <div className="text-slate-500">Emissor / CN</div>
                    <div className="font-semibold truncate">{tlsRes.tls.issuer || tlsRes.tls.common_name || '—'}</div>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                {tlsRes.findings.length === 0 ? (
                  <div className="p-3 rounded-xl bg-emerald-500/10 text-emerald-600 text-xs font-semibold">Nenhum problema TLS/HTTP detetado!</div>
                ) : (
                  tlsRes.findings.map((f: any, i: number) => (
                    <div key={i} className="p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs max-md:[overflow-wrap:anywhere]">
                      <span className="uppercase font-bold text-rose-500 mr-2">[{f.severity}]</span>
                      <strong>{f.title}</strong> — <span className="text-slate-500">{f.detail}</span>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 3. DNS & EMAIL SECURITY AUDIT */}
      {subTab === 'dns' && (
        <div className="rounded-2xl border border-blue-100 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-6 max-sm:p-4 space-y-4 shadow-sm">
          <form onSubmit={runDns} className="flex flex-wrap gap-3 items-end">
            <div className="flex-1 min-w-[240px] max-sm:min-w-0 max-sm:basis-full">
              <label className="block text-xs text-slate-500 mb-1">{lang === 'pt' ? 'Domínio a auditar' : 'Domain to audit'}</label>
              <input value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} placeholder="empresa.pt" className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-mono max-md:text-base max-md:min-h-11" />
            </div>
            <button type="submit" disabled={dnsLoading} className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold cursor-pointer max-md:min-h-11 max-sm:w-full">
              {dnsLoading ? '...' : lang === 'pt' ? 'Auditar DNS & Email' : 'Audit DNS & Email'}
            </button>
          </form>

          {dnsRes && (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="p-3 rounded-xl border border-blue-100 dark:border-slate-800 bg-blue-50/40 dark:bg-slate-950">
                  <div className="font-bold text-slate-500">SPF</div>
                  <div className="font-mono mt-1 break-all">{dnsRes.spf || '❌ Não configurado'}</div>
                </div>
                <div className="p-3 rounded-xl border border-blue-100 dark:border-slate-800 bg-blue-50/40 dark:bg-slate-950">
                  <div className="font-bold text-slate-500">DMARC</div>
                  <div className="font-mono mt-1 break-all">{dnsRes.dmarc || '❌ Não configurado'}</div>
                </div>
                <div className="p-3 rounded-xl border border-blue-100 dark:border-slate-800 bg-blue-50/40 dark:bg-slate-950">
                  <div className="font-bold text-slate-500">DNSSEC &amp; AXFR</div>
                  <div className="mt-1 max-md:[overflow-wrap:anywhere]">
                    DNSSEC: <strong>{dnsRes.dnssec ? '✅ Ativo' : '⚠️ Inativo'}</strong><br />
                    AXFR: <strong>{dnsRes.axfr_exposed?.length ? `❌ Exposto (${dnsRes.axfr_exposed.join(', ')})` : '✅ Protegido'}</strong>
                  </div>
                </div>
              </div>

              {dnsRes.findings?.map((f: any, i: number) => (
                <div key={i} className="p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 max-md:[overflow-wrap:anywhere]">
                  <span className="uppercase font-bold text-amber-600 mr-2">[{f.severity}]</span>
                  <strong>{f.title}</strong> — <span className="text-slate-500">{f.detail}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
