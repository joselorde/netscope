export interface NetworkInterface {
  name: string;
  ipv4: string;
  netmask: string;
  ipv6: string;
  mac: string;
  subnet: string;
  is_up: boolean;
  speed_mbps: number;
  mtu: number;
  gateway: string;
}

export interface DeviceService {
  port: number;
  name: string;
  banner: string;
}

export interface Device {
  id: number;
  device_key: string;
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  device_type: string;
  criticality?: 'critical' | 'normal' | 'guest' | string;
  alias: string;
  comment: string;
  favorite: boolean;
  status: string;
  response_ms: number | null;
  open_ports: number[];
  services: DeviceService[];
  shares: string[];
  os_hint: string;
  subnet: string;
  first_seen: string;
  last_seen: string;
  is_new: boolean;
}

export interface ScanStatus {
  running: boolean;
  phase: string;
  completed: number;
  total: number;
  found: number;
  target: string;
  error: string;
}

export function getSessionToken(): string {
  const hash = window.location.hash || '';
  const m = hash.match(/(?:^#|&)token=([^&]+)/);
  if (m && m[1]) {
    const tok = decodeURIComponent(m[1]);
    try {
      sessionStorage.setItem('netscope.token', tok);
    } catch {
      // ignore storage errors
    }
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    return tok;
  }
  try {
    return sessionStorage.getItem('netscope.token') || '';
  } catch {
    return '';
  }
}

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getSessionToken();
  const baseHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) baseHeaders['X-NetScope-Token'] = token;
  const mergedHeaders = { ...baseHeaders, ...(init?.headers as Record<string, string> | undefined) };
  const res = await fetch(url, { ...init, headers: mergedHeaders });
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(txt || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  getInterfaces: () => req<NetworkInterface[]>('/api/interfaces'),
  getDevices: () => req<Device[]>('/api/devices'),
  updateDevice: (id: number, body: Partial<Pick<Device, 'alias' | 'comment' | 'favorite' | 'device_type' | 'criticality'>>) =>
    req<Device>(`/api/devices/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteDevice: (id: number) => req<{ deleted: boolean }>(`/api/devices/${id}`, { method: 'DELETE' }),
  startScan: (body: { target: string; ports?: number[] | null; scan_shares: boolean; grab_banners: boolean }) =>
    req<{ started: boolean; target: string }>('/api/scan/start', { method: 'POST', body: JSON.stringify(body) }),
  getScanStatus: () => req<ScanStatus>('/api/scan/status'),
  getScanHistory: () => req<any[]>('/api/scan/history'),
  sendWol: (mac: string) => req<any>('/api/wol', { method: 'POST', body: JSON.stringify({ mac }) }),

  // Diagnostics & Wireshark
  dnsLookup: (hostname: string) => req<any>('/api/diagnostics/dns', { method: 'POST', body: JSON.stringify({ hostname }) }),
  getArpTable: (search = '', filter_field = 'all') =>
    req<any[]>(`/api/diagnostics/arp?search=${encodeURIComponent(search)}&filter_field=${encodeURIComponent(filter_field)}`),
  deleteArp: (ip: string) =>
    req<any>(`/api/diagnostics/arp/${encodeURIComponent(ip)}`, { method: 'DELETE', headers: { 'X-Confirm-Action': 'true' } }),
  runPing: (body: any) => req<any>('/api/diagnostics/ping', { method: 'POST', body: JSON.stringify(body) }),
  runTraceroute: (body: any) => req<any>('/api/diagnostics/traceroute', { method: 'POST', body: JSON.stringify(body) }),
  testPort: (body: any) => req<any>('/api/diagnostics/test-port', { method: 'POST', body: JSON.stringify(body) }),
  getCaptureInterfaces: () => req<any[]>('/api/diagnostics/capture/interfaces'),
  startCapture: (body: any) => req<any>('/api/diagnostics/capture/start', { method: 'POST', body: JSON.stringify(body) }),
  stopCapture: () => req<any>('/api/diagnostics/capture/stop', { method: 'POST' }),
  getCaptureStatus: () => req<any>('/api/diagnostics/capture/status'),
  getCapturePacket: (no: number) => req<any>(`/api/diagnostics/capture/packet/${no}`),
  getCaptureStream: (no: number) => req<any>(`/api/diagnostics/capture/stream/${no}`),
  getCaptureStats: () => req<any>('/api/diagnostics/capture/stats'),
  uploadPcap: async (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    const token = getSessionToken();
    const headers: Record<string, string> = token ? { 'X-NetScope-Token': token } : {};
    const res = await fetch('/api/diagnostics/capture/upload', { method: 'POST', headers, body: fd });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  },

  // Security & Monitoring
  inspectHost: (ip: string) => req<any>('/api/scanner/inspect-host', { method: 'POST', body: JSON.stringify({ ip }) }),
  getSecurityAudit: () => req<any>('/api/security/audit'),
  reauditSecurity: () => req<any>('/api/security/reaudit', { method: 'POST' }),
  runSlowness: () => req<any>('/api/security/slowness'),
  getTraffic: () => req<any>('/api/monitoring/traffic'),
  getConnections: () => req<any[]>('/api/monitoring/connections'),
  getWifi: () => req<any>('/api/monitoring/wifi'),
  getLocalPc: () => req<any>('/api/monitoring/pc'),
  querySnmp: (body: { host: string; community: string; port: number }) =>
    req<any>('/api/infra/snmp', { method: 'POST', body: JSON.stringify(body) }),
  checkDhcp: () => req<any>('/api/infra/dhcp'),

  // WoL, Tools, Lookup, Settings
  getWolTargets: () => req<any[]>('/api/wol/targets'),
  addWolTarget: (body: any) => req<any>('/api/wol/targets', { method: 'POST', body: JSON.stringify(body) }),
  deleteWolTarget: (id: number) => req<any>(`/api/wol/targets/${id}`, { method: 'DELETE' }),
  wakeWolTarget: (id: number) => req<any>(`/api/wol/targets/${id}/wake`, { method: 'POST' }),
  launchTool: (body: any) =>
    req<any>('/api/tools/launch', { method: 'POST', headers: { 'X-Confirm-Action': 'true' }, body: JSON.stringify(body) }),
  remoteShutdown: (body: any) =>
    req<any>('/api/tools/shutdown', { method: 'POST', headers: { 'X-Confirm-Action': 'true' }, body: JSON.stringify(body) }),
  lookupWmi: (body: any) => req<any>('/api/lookup/wmi', { method: 'POST', body: JSON.stringify(body) }),
  lookupWorkstation: (body: any) => req<any>('/api/lookup/workstation', { method: 'POST', body: JSON.stringify(body) }),
  lookupRemoteFile: (body: any) => req<any>('/api/lookup/remote-file', { method: 'POST', body: JSON.stringify(body) }),
  lookupSnmpCustom: (body: any) => req<any>('/api/lookup/snmp-custom', { method: 'POST', body: JSON.stringify(body) }),
  getSettings: () => req<Record<string, any>>('/api/settings'),
  saveSettings: (body: Record<string, any>) => req<Record<string, any>>('/api/settings', { method: 'POST', body: JSON.stringify(body) }),
  clearStoredData: (fullReset = false) =>
    req<any>(`/api/settings/clear-data?full_reset=${fullReset ? 'true' : 'false'}`, {
      method: 'POST',
      headers: { 'X-Confirm-Action': 'true' },
    }),

  // Zenmap & AI
  getZenmapInfo: () => req<any>('/api/zenmap/info'),
  runZenmapScan: (body: any) => req<any>('/api/zenmap/scan', { method: 'POST', body: JSON.stringify(body) }),
  getZenmapScans: () => req<any[]>('/api/zenmap/scans'),
  getZenmapScanDetail: (id: number) => req<any>(`/api/zenmap/scans/${id}`),
  compareZenmapScans: (scan_a: number, scan_b: number) =>
    req<any>('/api/zenmap/compare', { method: 'POST', body: JSON.stringify({ scan_a, scan_b }) }),
  getAiConfig: () => req<any>('/api/ai/config'),
  saveAiConfig: (body: any) => req<any>('/api/ai/config', { method: 'POST', body: JSON.stringify(body) }),
  getAiContext: () => req<{ context: string }>('/api/ai/context'),
  getAiModels: () => req<{ provider: string; models: { id: string; label: string }[]; error?: string }>('/api/ai/models'),
  askAi: (body: any) => req<{ provider: string; model: string; reply: string }>('/api/ai/chat', { method: 'POST', body: JSON.stringify(body) }),

  // v2.0: Snapshots (Before/After), VLAN, TLS/DNS, Watchdog SLA, Stress
  listSnapshots: () => req<any[]>('/api/v2/snapshots'),
  createSnapshot: (label: string, notes = '') =>
    req<any>('/api/v2/snapshots', { method: 'POST', body: JSON.stringify({ label, notes }) }),
  deleteSnapshot: (id: number) => req<any>(`/api/v2/snapshots/${id}`, { method: 'DELETE' }),
  compareSnapshots: (before_id: number, after_id: number) =>
    req<any>('/api/v2/snapshots/compare', { method: 'POST', body: JSON.stringify({ before_id, after_id }) }),
  runVlanCheck: (zones: any[]) => req<any>('/api/v2/vlan-check', { method: 'POST', body: JSON.stringify({ zones }) }),
  auditTls: (host: string, port: number) => req<any>('/api/v2/audit-tls', { method: 'POST', body: JSON.stringify({ host, port }) }),
  auditDns: (domain: string) => req<any>('/api/v2/audit-dns', { method: 'POST', body: JSON.stringify({ domain }) }),
  getWatchdogStatus: () => req<any>('/api/v2/watchdog/status'),
  startWatchdog: (interval = 3) => req<any>(`/api/v2/watchdog/start?interval=${interval}`, { method: 'POST' }),
  stopWatchdog: () => req<any>('/api/v2/watchdog/stop', { method: 'POST' }),
  addWatchdogTarget: (host: string, label = '') =>
    req<any>('/api/v2/watchdog/targets', { method: 'POST', body: JSON.stringify({ host, label }) }),
  removeWatchdogTarget: (host: string) =>
    req<any>(`/api/v2/watchdog/targets/${encodeURIComponent(host)}`, { method: 'DELETE' }),
  runStressTest: (body: { host: string; port: number; concurrency: number; rounds: number }) =>
    req<any>('/api/v2/resilience/stress', { method: 'POST', headers: { 'X-Confirm-Action': 'true' }, body: JSON.stringify(body) }),
  getSpeedtestStatus: () => req<any>('/api/speedtest/status'),
  startSpeedtest: () => req<any>('/api/speedtest/start', { method: 'POST' }),
  stopSpeedtest: () => req<any>('/api/speedtest/stop', { method: 'POST' }),
  getWsTicket: () => req<{ ticket: string; ttl_seconds: number }>('/api/ws-ticket', { method: 'POST' }),
};

export async function triggerDownload(url: string) {
  const token = getSessionToken();
  const headers: Record<string, string> = token ? { 'X-NetScope-Token': token } : {};
  const res = await fetch(url, { headers });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  const blob = await res.blob();
  const disp = res.headers.get('content-disposition') || '';
  const match = disp.match(/filename="?([^";]+)"?/i);
  const filename = match?.[1] || 'netscope-export';
  const objUrl = URL.createObjectURL(blob);
  if (disp.toLowerCase().includes('inline') && blob.type.includes('text/html')) {
    window.open(objUrl, '_blank', 'noopener,noreferrer');
    setTimeout(() => URL.revokeObjectURL(objUrl), 60_000);
    return;
  }
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objUrl), 15_000);
}
