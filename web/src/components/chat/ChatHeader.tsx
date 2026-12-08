import React, { useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  Loader2,
  Mic,
  PanelLeft,
  PanelRight,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { getChatExportUrl } from '../../services/forensicApi';
import { useForensicStore } from '../../stores/useForensicStore';
import { ForensicChat } from '../../types/forensic';
import { AvatarBadge } from '../sidebar/AvatarBadge';

interface ChatHeaderProps {
  chat: ForensicChat;
  inChatSearch: string;
  onInChatSearchChange: (q: string) => void;
  showInlineMetadata: boolean;
  onToggleInlineMetadata: () => void;
  sidebarOpen: boolean;
  onToggleSidebar: () => void;
  evidencePanelOpen: boolean;
  onToggleEvidencePanel: () => void;
}

export const ChatHeader: React.FC<ChatHeaderProps> = ({
  chat,
  inChatSearch,
  onInChatSearchChange,
  showInlineMetadata,
  onToggleInlineMetadata,
  sidebarOpen,
  onToggleSidebar,
  evidencePanelOpen,
  onToggleEvidencePanel,
}) => {
  const [exportOpen, setExportOpen] = useState(false);
  const [transcribeOpen, setTranscribeOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [copiedConvHash, setCopiedConvHash] = useState(false);
  const backendConnected = useForensicStore((s) => s.backendConnected);
  const isDemoData = useForensicStore((s) => s.isDemoData);
  const showToast = useForensicStore((s) => s.showToast);
  const whisperModel = useForensicStore((s) => s.whisperModel);
  const transcribeProgress = useForensicStore((s) => s.transcribeProgress);
  const transcribeActiveChatAudios = useForensicStore((s) => s.transcribeActiveChatAudios);

  const alertCount = chat.messages.filter(
    (m) =>
      m.forensicMetadata.diskMediaStatus === 'HASH DIVERGENTE' ||
      m.forensicMetadata.diskMediaStatus === 'AUSENTE EM DISCO',
  ).length;

  const totalDisplay =
    chat.totalMessages ||
    (chat.messagesSent || 0) + (chat.messagesReceived || 0) ||
    chat.messages.length;

  const handleExportChat = async (fmt: 'pdf' | 'html' | 'json' | 'txt') => {
    setExportOpen(false);
    setExporting(true);
    if (fmt === 'pdf') {
      showToast(
        'info',
        'Gerando PDF Pericial A4...',
        'Embutindo imagens reais (somente-leitura) e transcricoes offline...',
      );
    }
    try {
      if (backendConnected && !isDemoData) {
        const res = await fetch(getChatExportUrl(chat.key, fmt));
        if (!res.ok) {
          const body = await res.json().catch(() => ({}));
          throw new Error(body.detail || `Erro HTTP ${res.status}`);
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const safeName = (chat.contactName || chat.key).replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 48);
        a.download = `${safeName}-forense.${fmt}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } else {
        if (fmt === 'pdf') {
          throw new Error(
            'Exportacao PDF A4 requer o backend Docker/FastAPI ativo (ou use HTML A4 para imprimir em PDF pelo navegador).',
          );
        }
        // Local offline export fallback
        const content =
          fmt === 'json'
            ? JSON.stringify(chat, null, 2)
            : chat.messages
                .map((m) => `[${m.timestamp}] ${m.fromMe ? 'Proprietario' : chat.contactName}: ${m.caption || m.text || `[${m.type}]`}`)
                .join('\n');
        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${(chat.contactName || 'conversa').replace(/[^a-zA-Z0-9._-]+/g, '_')}.${fmt}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }
      showToast(
        'success',
        `Conversa exportada (${fmt.toUpperCase()})`,
        `${chat.contactName || chat.key} salva com sucesso.`,
      );
    } catch (err) {
      showToast(
        'error',
        'Erro ao exportar conversa',
        err instanceof Error ? err.message : 'Erro desconhecido.',
      );
    } finally {
      setExporting(false);
    }
  };

  return (
    <header className="flex h-[58px] shrink-0 items-center justify-between gap-3 bg-wa-sidebar px-4">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label={sidebarOpen ? 'Recolher barra de conversas' : 'Abrir barra de conversas'}
          title="Alternar Conversas"
          className="rounded-full p-2 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
        >
          <PanelLeft className="h-4 w-4" />
        </button>

        <AvatarBadge name={chat.contactName} jidKey={chat.key} avatarUrl={chat.avatarUrl} />

        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="truncate text-[15.5px] font-semibold text-wa-textPrimary">
              {chat.contactName || chat.key}
            </h1>
            {alertCount > 0 && (
              <span className="inline-flex items-center gap-1 rounded-full bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold text-red-400">
                <ShieldAlert className="h-3 w-3" /> {alertCount} alertas
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-wa-textSecondary">
            <span className="truncate">
              {totalDisplay} mensagens{' '}
              {chat.messages.length < totalDisplay ? `(exibindo ${chat.messages.length} mais recentes)` : ''}
            </span>
            {chat.chatRowIds && chat.chatRowIds.length > 0 && (
              <span className="font-mono text-[10px] text-wa-textSecondary/85">
                • ID DB: {chat.chatRowIds.map((id) => `#${id}`).join(',')}
              </span>
            )}
            {chat.conversationSha256Hex && (
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(chat.conversationSha256Hex || '').then(() => {
                    setCopiedConvHash(true);
                    window.setTimeout(() => setCopiedConvHash(false), 1600);
                  });
                }}
                title={`SHA-256 da conversa no banco: ${chat.conversationSha256Hex} (clique para copiar)`}
                className="inline-flex items-center gap-1 rounded px-1 py-0.5 font-mono text-[10px] text-wa-textSecondary hover:bg-black/10 dark:hover:bg-white/10 hover:text-wa-green transition-colors"
              >
                {copiedConvHash ? (
                  <>
                    <Check className="h-2.5 w-2.5 text-wa-green" />
                    <span className="text-wa-green">Copiado</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-2.5 w-2.5 opacity-75" />
                    <span>SHA256:{chat.conversationSha256Hex.slice(0, 10)}…</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="flex items-center gap-1.5">
        <div className="hidden sm:flex items-center gap-2 rounded-full bg-[#e9edef] dark:bg-[#242626] px-3 py-1.5">
          <Search className="h-3.5 w-3.5 text-wa-textSecondary" />
          <input
            type="text"
            value={inChatSearch}
            onChange={(e) => onInChatSearchChange(e.target.value)}
            placeholder="Buscar no chat..."
            aria-label="Filtrar mensagens nesta conversa"
            className="w-28 lg:w-36 bg-transparent text-xs text-wa-textPrimary placeholder:text-wa-textSecondary focus:outline-none"
          />
        </div>

        {backendConnected && !isDemoData && (
          <div className="relative">
            <button
              type="button"
              disabled={transcribeProgress.active}
              onClick={() => {
                setTranscribeOpen((v) => !v);
                setExportOpen(false);
              }}
              title="Transcrever audios desta conversa 100% offline (faster-whisper CPU int8)"
              aria-label="Transcrever audios da conversa"
              className="inline-flex items-center gap-1.5 rounded-full bg-[#e9edef] dark:bg-[#242626] hover:dark:bg-[#2e2f2f] px-3 py-1.5 text-xs font-medium text-wa-textPrimary transition-colors disabled:opacity-50"
            >
              {transcribeProgress.active ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-wa-green" />
              ) : (
                <Mic className="h-3.5 w-3.5 text-wa-green" />
              )}
              <span className="hidden xl:inline">Transcrever</span>
            </button>
            {transcribeOpen && (
              <div className="absolute right-0 top-10 z-40 w-60 rounded-xl bg-[#242626] p-1.5 shadow-2xl border border-wa-border">
                <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                  Transcricao Offline (CPU int8)
                </div>
                {[
                  { id: 'small', label: 'Whisper Small (Recomendado PT-BR)' },
                  { id: 'base', label: 'Whisper Base (Triagem rapida)' },
                  { id: 'medium', label: 'Whisper Medium (Alta precisao)' },
                  { id: 'large-v3-turbo', label: 'Large-v3-Turbo (Precisao maxima)' },
                ].map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      setTranscribeOpen(false);
                      void transcribeActiveChatAudios(m.id);
                    }}
                    className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs hover:bg-[#2e2f2f] ${
                      whisperModel === m.id ? 'text-wa-green font-semibold' : 'text-wa-textPrimary'
                    }`}
                  >
                    <span>{m.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="relative">
          <button
            type="button"
            disabled={exporting}
            onClick={() => setExportOpen((v) => !v)}
            title="Exportar esta conversa individualmente (HTML, JSON ou TXT)"
            aria-label="Exportar conversa"
            className="inline-flex items-center gap-1.5 rounded-full bg-[#e9edef] dark:bg-[#242626] hover:dark:bg-[#2e2f2f] px-3 py-1.5 text-xs font-medium text-wa-textPrimary transition-colors disabled:opacity-50"
          >
            {exporting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-wa-green" />
            ) : (
              <Download className="h-3.5 w-3.5 text-wa-green" />
            )}
            <span className="hidden lg:inline">Exportar</span>
          </button>
          {exportOpen && (
            <div className="absolute right-0 top-10 z-40 w-56 rounded-xl bg-[#242626] p-1.5 shadow-2xl border border-wa-border">
              <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                Exportar Conversa Atual
              </div>
              <button
                type="button"
                onClick={() => void handleExportChat('pdf')}
                className="flex w-full items-center justify-between rounded-lg bg-[#103529]/70 px-2.5 py-1.5 text-left text-xs font-semibold text-wa-green hover:bg-[#103529]"
              >
                <span>PDF Pericial A4 (.pdf)</span>
                <span className="font-mono text-[9px]">A4+IMG</span>
              </button>
              <button
                type="button"
                onClick={() => void handleExportChat('html')}
                className="mt-0.5 block w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-wa-textPrimary hover:bg-[#2e2f2f]"
              >
                HTML Alto Contraste A4 (.html)
              </button>
              <button
                type="button"
                onClick={() => void handleExportChat('json')}
                className="block w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-wa-textPrimary hover:bg-[#2e2f2f]"
              >
                Dados Estruturados (.json)
              </button>
              <button
                type="button"
                onClick={() => void handleExportChat('txt')}
                className="block w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-wa-textPrimary hover:bg-[#2e2f2f]"
              >
                Transcricao Texto (.txt)
              </button>
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={onToggleInlineMetadata}
          title="Mostrar/ocultar metadados inline nos baloes (Alt+M)"
          aria-pressed={showInlineMetadata}
          className={`rounded-full p-2 transition-colors ${
            showInlineMetadata
              ? 'bg-[#103529] text-wa-green'
              : 'text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10'
          }`}
        >
          {showInlineMetadata ? <Eye className="h-4 w-4" /> : <EyeOff className="h-4 w-4" />}
        </button>

        <button
          type="button"
          onClick={onToggleEvidencePanel}
          aria-label={evidencePanelOpen ? 'Ocultar painel forense' : 'Mostrar painel forense'}
          title="Painel Forense a direita (Alt+E)"
          className={`rounded-full p-2 transition-colors ${
            evidencePanelOpen
              ? 'bg-[#103529] text-wa-green'
              : 'text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10'
          }`}
        >
          <PanelRight className="h-4 w-4" />
        </button>
      </div>
    </header>
  );
};
