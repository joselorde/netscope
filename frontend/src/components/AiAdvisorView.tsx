import React, { useEffect, useRef, useState } from 'react';
import { Sparkles, Send, Key, RefreshCw, ShieldAlert, FileText, Download, Trash2, Copy, Check, Loader2, PlugZap } from 'lucide-react';
import { api, triggerDownload } from '../api';
import { Lang } from '../i18n';

interface ChatMsg {
  role: 'user' | 'assistant';
  content: string;
  model?: string;
  isError?: boolean;
}

interface Props {
  lang: Lang;
  onToast: (msg: string) => void;
}

export const AiAdvisorView: React.FC<Props> = ({ lang, onToast }) => {
  const [provider, setProvider] = useState('ollama');
  const [apiKey, setApiKey] = useState('');
  const [baseUrl, setBaseUrl] = useState('');
  const [maskedKey, setMaskedKey] = useState('');
  const [hasKey, setHasKey] = useState(false);
  const [model, setModel] = useState('llama3.1');
  const [models, setModels] = useState<{ id: string; label: string }[]>([]);
  const [connecting, setConnecting] = useState(false);
  const [modelsError, setModelsError] = useState('');
  const [includeContext, setIncludeContext] = useState(false);

  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  const loadConfig = async () => {
    try {
      const cfg = await api.getAiConfig();
      setProvider(cfg.provider || 'ollama');
      setModel(cfg.model || 'llama3.1');
      setBaseUrl(cfg.base_url || '');
      const hasApiKey = Boolean(cfg.has_api_key ?? cfg.has_key);
      setHasKey(hasApiKey);
      setMaskedKey(cfg.api_key_masked || '');
      if (hasApiKey || cfg.provider === 'ollama') {
        refreshModels(cfg.model);
      }
    } catch { /* ignore */ }
  };

  const refreshModels = async (preferredModel?: string) => {
    setConnecting(true);
    setModelsError('');
    try {
      const res = await api.getAiModels();
      setModels(res.models || []);
      if (res.error) setModelsError(res.error);
      if (res.models && res.models.length > 0) {
        const cur = preferredModel || model;
        const exists = res.models.some((m) => m.id === cur);
        if (!exists) {
          const picked = res.models[0].id;
          setModel(picked);
          await api.saveAiConfig({ provider, model: picked, base_url: baseUrl });
        }
      }
    } catch (e: any) {
      setModelsError(String(e.message || e));
    } finally {
      setConnecting(false);
    }
  };

  useEffect(() => { loadConfig(); }, []);
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages]);

  const connectAndDetect = async () => {
    setConnecting(true);
    setModelsError('');
    try {
      const saved = await api.saveAiConfig({
        provider,
        api_key: apiKey.trim() || undefined,
        model,
        base_url: baseUrl.trim(),
      });
      setHasKey(Boolean(saved.has_api_key ?? saved.has_key));
      setMaskedKey(saved.api_key_masked || '');
      setApiKey('');
      const res = await api.getAiModels();
      setModels(res.models || []);
      if (res.error) {
        setModelsError(res.error);
        onToast(res.error);
      } else if (res.models?.length) {
        const chosen = res.models.some((m) => m.id === model) ? model : res.models[0].id;
        setModel(chosen);
        await api.saveAiConfig({ provider, model: chosen, base_url: baseUrl.trim() });
        onToast(lang === 'pt'
          ? `Ligado! ${res.models.length} modelos detetados. Ativo: ${chosen}`
          : `Connected! ${res.models.length} models detected. Active: ${chosen}`);
      }
    } catch (e: any) {
      setModelsError(String(e.message || e));
    } finally {
      setConnecting(false);
    }
  };

  const onModelChange = async (newModel: string) => {
    setModel(newModel);
    try {
      await api.saveAiConfig({ provider, model: newModel, base_url: baseUrl.trim() });
    } catch { /* ignore */ }
  };

  const sendPrompt = async (text: string, reauditFirst = false) => {
    const prompt = text.trim();
    if (!prompt || sending) return;
    setSending(true);
    setInput('');
    const currentModel = model;
    setMessages((prev) => [...prev, { role: 'user', content: prompt }]);
    try {
      if (reauditFirst) {
        await api.reauditSecurity();
      }
      const cleanHistory = messages
        .filter((m) => !m.isError)
        .slice(-10)
        .map((m) => ({ role: m.role, content: m.content }));
      const res = await api.askAi({
        message: prompt,
        history: cleanHistory,
        include_context: includeContext,
        lang,
      });
      setMessages((prev) => [...prev, { role: 'assistant', content: res.reply, model: res.model || currentModel }]);
    } catch (err: any) {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: `⚠️ **Erro:** ${String(err.message || err)}`,
          model: currentModel,
          isError: true,
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  const exportMarkdown = () => {
    const md = messages.map((m) => `### ${m.role === 'user' ? 'Auditor' : `IA (${m.model || model})`}\n\n${m.content}\n`).join('\n---\n\n');
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `netscope-ai-audit-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
  };

  const copyMsg = (txt: string, i: number) => {
    navigator.clipboard.writeText(txt);
    setCopiedIdx(i);
    setTimeout(() => setCopiedIdx(null), 1500);
  };

  return (
    <div className="space-y-4">
      {/* Connect-First Card */}
      <div className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 max-md:min-w-0">
            <div className="max-md:shrink-0 w-10 h-10 rounded-xl bg-blue-600 text-white flex items-center justify-center shadow-sm">
              <Sparkles size={20} />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-white">
                {lang === 'pt' ? 'Assistente IA de Auditoria & Segurança' : 'AI Security & Audit Advisor'}
              </h2>
              <p className="text-xs text-slate-500">
                {lang === 'pt'
                  ? 'Coloque a sua API Key primeiro — o NetScope deteta automaticamente os modelos disponíveis para a sua chave.'
                  : 'Enter your API Key first — NetScope automatically detects available models for your key.'}
              </p>
            </div>
          </div>
          {hasKey && (
            <span className="badge badge-green font-mono text-xs max-w-full max-md:[overflow-wrap:anywhere]">API Key: {maskedKey}</span>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-3">
            <label className="text-xs font-medium text-slate-500 block mb-1">Provider</label>
            <select className="input max-md:text-base max-md:min-h-11" value={provider} onChange={(e) => { setProvider(e.target.value); setModels([]); }}>
              <option value="gemini">Google Gemini</option>
              <option value="openai">OpenAI (ChatGPT)</option>
              <option value="anthropic">Anthropic (Claude)</option>
              <option value="ollama">Ollama (Local / Privado)</option>
            </select>
          </div>
          <div className="md:col-span-6">
            <label className="text-xs font-medium text-slate-500 block mb-1">
              {provider === 'ollama' ? 'URL do Servidor Ollama' : (lang === 'pt' ? 'API Key (guardada apenas localmente)' : 'API Key (stored locally only)')}
            </label>
            {provider === 'ollama' ? (
              <input className="input font-mono max-md:text-base max-md:min-h-11" value={baseUrl || 'http://127.0.0.1:11434'} onChange={(e) => setBaseUrl(e.target.value)} />
            ) : (
              <div className="relative">
                <Key size={14} className="absolute left-3 top-3 max-md:top-[15px] text-slate-400" />
                <input
                  type="password"
                  className="input pl-8 font-mono max-md:text-base max-md:min-h-11"
                  placeholder={hasKey ? '•••••••••••• (deixe vazio para manter)' : 'Cole aqui a sua API Key...'}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                />
              </div>
            )}
          </div>
          <div className="md:col-span-3">
            <button onClick={connectAndDetect} disabled={connecting} className="btn-primary w-full justify-center max-md:min-h-11">
              {connecting ? <Loader2 size={15} className="animate-spin" /> : <PlugZap size={15} />}
              {lang === 'pt' ? 'Ligar & Detetar Modelos' : 'Connect & Detect Models'}
            </button>
          </div>
        </div>

        {/* Detected Models Selector */}
        {(hasKey || provider === 'ollama' || models.length > 0) && (
          <div className="p-3 rounded-xl bg-blue-50/70 dark:bg-blue-950/30 border border-blue-200/70 dark:border-blue-900/60 flex flex-wrap items-center gap-3">
            <span className="text-xs font-semibold text-blue-800 dark:text-blue-300">
              {lang === 'pt' ? 'Versão / Modelo disponível para esta chave:' : 'Available Model for this key:'}
            </span>
            <select className="input w-auto min-w-[260px] text-xs font-medium max-md:w-full max-md:min-w-0 max-md:text-base max-md:min-h-11" value={model} onChange={(e) => onModelChange(e.target.value)}>
              {models.length === 0 ? (
                <option value={model}>{model}</option>
              ) : (
                models.map((m) => <option key={m.id} value={m.id}>{m.label} ({m.id})</option>)
              )}
            </select>
            <button onClick={() => refreshModels()} disabled={connecting} className="btn-secondary text-xs py-1.5 max-md:min-h-10">
              <RefreshCw size={13} className={connecting ? 'animate-spin' : ''} /> {lang === 'pt' ? 'Atualizar lista' : 'Refresh list'}
            </button>
            {modelsError && <span className="text-xs text-rose-600 max-md:[overflow-wrap:anywhere]">{modelsError}</span>}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer max-md:min-h-10">
            <input type="checkbox" checked={includeContext} onChange={(e) => setIncludeContext(e.target.checked)} className="rounded accent-blue-600 max-md:w-5 max-md:h-5 max-md:shrink-0" />
            {lang === 'pt'
              ? 'Incluir automaticamente contexto dos scans atuais (dispositivos, criticidade Lab, portas, SMB, alertas)'
              : 'Automatically include live scan context (devices, Lab criticality, ports, SMB, alerts)'}
          </label>
          <div className="flex gap-2 max-md:flex-wrap">
            <button onClick={() => triggerDownload('/api/export/forensic-report?fmt=html')} className="btn-secondary text-xs py-1.5 max-md:min-h-10">
              <FileText size={13} /> {lang === 'pt' ? 'Relatório Forense (PDF/HTML)' : 'Forensic Report (PDF/HTML)'}
            </button>
            <button onClick={() => triggerDownload('/api/export/forensic-report?fmt=csv')} className="btn-secondary text-xs py-1.5 max-md:min-h-10">
              <Download size={13} /> CSV Forense
            </button>
          </div>
        </div>
      </div>

      {/* Quick Audit Action Prompts: horizontal scroll strip on phones */}
      <div className="flex flex-wrap gap-2 max-md:flex-nowrap max-md:overflow-x-auto max-md:-mx-1 max-md:px-1 max-md:pb-1">
        <button
          disabled={sending}
          onClick={() => sendPrompt(lang === 'pt'
            ? 'Faz uma auditoria forense completa aos dados atuais da rede: identifica servidores críticos/Lab expostos, partilhas SMB abertas, portas perigosas e propõe um plano de ação imediato com comandos PowerShell e obrigações de segurança.'
            : 'Perform a full forensic audit of the current network data: identify exposed critical/Lab servers, open SMB shares, risky ports, and propose an immediate remediation plan with PowerShell commands and mandatory security policies.', true)}
          className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold flex items-center gap-1.5 shadow-sm transition max-md:shrink-0 max-md:min-h-10 max-md:whitespace-nowrap"
        >
          <RefreshCw size={13} /> {lang === 'pt' ? 'Re-auditar Rede + Analisar com IA' : 'Re-audit Network + Analyze with AI'}
        </button>
        <button
          disabled={sending}
          onClick={() => sendPrompt(lang === 'pt'
            ? 'Quais são as exposições mais críticas encontradas neste momento (ex: contas Administrator sem password, SMB/RDP abertos, servidores de projetos na rede semipública)? Prioriza por risco.'
            : 'What are the most critical exposures found right now (e.g. passwordless Admin accounts, open SMB/RDP, project servers on semipublic network)? Prioritize by risk.')}
          className="btn-secondary text-xs max-md:shrink-0 max-md:min-h-10 max-md:whitespace-nowrap"
        >
          <ShieldAlert size={13} className="text-rose-500" /> {lang === 'pt' ? 'Analisar Exposições Críticas' : 'Analyze Critical Exposures'}
        </button>
        <button
          disabled={sending}
          onClick={() => sendPrompt(lang === 'pt'
            ? 'Redige um documento formal de Obrigações de Segurança & Hardening (Políticas GPO de Passwords, Desativação de conta Administrator padrão, Isolamento VLAN de Servidores Lab, Firewall Windows) pronto para entregar à Direção.'
            : 'Draft a formal Security Obligations & Hardening policy (GPO Password policy, disabling default Administrator, VLAN isolation for Lab servers, Windows Firewall) ready for Management.')}
          className="btn-secondary text-xs max-md:shrink-0 max-md:min-h-10 max-md:whitespace-nowrap"
        >
          <FileText size={13} className="text-blue-600" /> {lang === 'pt' ? 'Plano de Obrigações (Passwords, Admin, VLANs)' : 'Security Obligations Plan'}
        </button>
        <button
          disabled={sending}
          onClick={() => sendPrompt(lang === 'pt'
            ? 'Gera um Relatório Executivo conciso para a Direção explicando o risco financeiro/operacional de manter esta rede aberta e os 5 passos obrigatórios para resolver.'
            : 'Generate a concise Executive Report for Management explaining the operational risk and the 5 mandatory remediation steps.')}
          className="btn-secondary text-xs max-md:shrink-0 max-md:min-h-10 max-md:whitespace-nowrap"
        >
          <FileText size={13} className="text-indigo-600" /> {lang === 'pt' ? 'Relatório Executivo para Direção' : 'Executive Report'}
        </button>
      </div>

      {/* Chat Area */}
      <div className="panel flex flex-col h-[500px] max-md:h-[calc(100dvh-7rem)] max-md:min-h-[380px]">
        <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs max-md:flex-wrap max-md:gap-2 max-md:px-3">
          <span className="max-md:min-w-0 max-md:[overflow-wrap:anywhere] font-semibold text-slate-700 dark:text-slate-300">
            {lang === 'pt' ? `Conversa de Auditoria (${messages.length})` : `Audit Conversation (${messages.length})`} • <span className="font-mono text-blue-600">{model}</span>
          </span>
          <div className="flex gap-2">
            <button onClick={exportMarkdown} disabled={messages.length === 0} className="btn-secondary text-xs py-1 px-2.5 max-md:min-h-10">
              <Download size={12} /> Export .MD
            </button>
            <button onClick={() => setMessages([])} disabled={messages.length === 0} className="btn-secondary text-xs py-1 px-2.5 text-rose-600 max-md:min-h-10">
              <Trash2 size={12} /> {lang === 'pt' ? 'Limpar' : 'Clear'}
            </button>
          </div>
        </div>

        <div className="flex-1 max-md:min-h-0 overflow-y-auto p-4 space-y-3 max-md:p-3">
          {messages.length === 0 && (
            <div className="h-full flex flex-col items-center justify-center text-center text-slate-400 text-sm px-6">
              <Sparkles size={32} className="mb-2 text-blue-500/40" />
              <p>{lang === 'pt'
                ? 'Ligue a sua chave API acima e clique num botão de auditoria rápida ou escreva a sua pergunta abaixo.'
                : 'Connect your API key above and click a quick audit button or ask a question below.'}</p>
            </div>
          )}

          {messages.map((m, idx) => (
            <div key={idx} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div className={`min-w-0 max-w-[85%] max-md:max-w-[92%] rounded-2xl px-4 py-3 max-md:px-3 text-sm ${
                m.role === 'user'
                  ? 'bg-blue-600 text-white'
                  : m.isError
                    ? 'bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900 text-rose-800 dark:text-rose-200'
                    : 'bg-slate-50 dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200'
              }`}>
                {m.role === 'assistant' && m.model && (
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold ${
                      m.isError
                        ? 'bg-rose-200/70 text-rose-900 dark:bg-rose-900/60 dark:text-rose-200'
                        : 'bg-blue-100 text-blue-800 dark:bg-blue-900/50 dark:text-blue-200'
                    }`}>
                      Modelo: {m.model}
                    </span>
                  </div>
                )}
                <div className="whitespace-pre-wrap leading-relaxed break-words max-md:[overflow-wrap:anywhere]">{m.content}</div>
                {m.role === 'assistant' && (
                  <div className="mt-2 pt-1.5 border-t border-slate-200/60 dark:border-slate-700/50 flex justify-end">
                    <button onClick={() => copyMsg(m.content, idx)} className="text-[11px] text-slate-500 hover:text-blue-600 flex items-center gap-1 max-md:min-h-10 max-md:px-2">
                      {copiedIdx === idx ? <><Check size={12} /> Copiado</> : <><Copy size={12} /> Copiar</>}
                    </button>
                  </div>
                )}
              </div>
            </div>
          ))}
          {sending && (
            <div className="flex justify-start">
              <div className="px-4 py-2.5 rounded-2xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-500 flex items-center gap-2">
                <Loader2 size={14} className="animate-spin text-blue-600" />
                {lang === 'pt' ? `A analisar com ${model}...` : `Analyzing with ${model}...`}
              </div>
            </div>
          )}
          <div ref={endRef} />
        </div>

        <form onSubmit={(e) => { e.preventDefault(); sendPrompt(input); }} className="p-3 border-t border-slate-200 dark:border-slate-800 flex gap-2 max-md:shrink-0 max-md:p-2">
          <input
            className="input flex-1 max-md:min-w-0 max-md:text-base max-md:min-h-11"
            placeholder={lang === 'pt'
              ? 'Pergunte sobre portas abertas, partilhas públicas, isolamento de servidores Lab, políticas GPO...'
              : 'Ask about open ports, public shares, Lab server isolation, GPO policies...'}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={sending}
          />
          <button type="submit" disabled={sending || !input.trim()} className="btn-primary px-4 max-md:shrink-0 max-md:min-h-11 max-md:px-3">
            <Send size={15} /> {lang === 'pt' ? 'Enviar' : 'Send'}
          </button>
        </form>
      </div>
    </div>
  );
};
