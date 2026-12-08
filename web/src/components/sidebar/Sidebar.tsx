import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Database,
  FileCheck2,
  FolderOpen,
  Loader2,
  MessageSquareText,
  Moon,
  RotateCcw,
  Scale,
  Sun,
  Upload,
  X,
} from 'lucide-react';
import {
  getReportDownloadUrl,
  GlobalSearchHit,
  searchGlobalApi,
} from '../../services/forensicApi';
import { useForensicStore } from '../../stores/useForensicStore';
import { formatDayLabel, formatShortTime } from '../../utils/formatters';
import { MethodologyModal } from '../evidence/MethodologyModal';
import { ConversationList } from './ConversationList';
import { FilterBar } from './FilterBar';
import { SearchBox } from './SearchBox';

export const Sidebar: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const mediaFolderInputRef = useRef<HTMLInputElement>(null);
  const [reportMenuOpen, setReportMenuOpen] = useState(false);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [methodologyOpen, setMethodologyOpen] = useState(false);
  const [globalHits, setGlobalHits] = useState<GlobalSearchHit[]>([]);
  const [searchingGlobal, setSearchingGlobal] = useState(false);
  const {
    databaseMetadata,
    chats,
    activeChatKey,
    searchQuery,
    conversationFilter,
    theme,
    isDemoData,
    localMediaFolderName,
    localMediaFileCount,
    backendConnected,
    setActiveChatKey,
    jumpToGlobalSearchHit,
    setSearchQuery,
    setConversationFilter,
    toggleTheme,
    setCaseModalOpen,
    showToast,
    importJsonBundle,
    resetDemoBundle,
    linkLocalMediaFiles,
    clearLocalMediaFiles,
  } = useForensicStore();

  const handleDownloadReport = async (fmt: 'html' | 'md' | 'json') => {
    setReportMenuOpen(false);
    setGeneratingReport(true);
    showToast('info', `Gerando Laudo Forense ISO (${fmt.toUpperCase()})...`, 'Verificando estatisticas e integridade SHA-256...');
    try {
      const url = getReportDownloadUrl(fmt, false);
      const res = await fetch(url);
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `Erro HTTP ${res.status} ao gerar laudo.`);
      }
      const blob = await res.blob();
      const blobUrl = URL.createObjectURL(blob);
      if (fmt === 'html') {
        window.open(blobUrl, '_blank', 'noopener,noreferrer');
      } else {
        const a = document.createElement('a');
        a.href = blobUrl;
        a.download = `Laudo-Forense-ISO27037.${fmt}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
      }
      showToast('success', `Laudo Forense ISO (${fmt.toUpperCase()}) gerado!`, 'Cadeia de custodia e integridade SHA-256 confirmadas.');
    } catch (err) {
      showToast(
        'error',
        'Falha ao gerar Laudo Forense',
        err instanceof Error ? err.message : 'Erro desconhecido.',
      );
    } finally {
      setGeneratingReport(false);
    }
  };

  useEffect(() => {
    if (mediaFolderInputRef.current) {
      mediaFolderInputRef.current.setAttribute('webkitdirectory', '');
      mediaFolderInputRef.current.setAttribute('directory', '');
    }
  }, []);

  useEffect(() => {
    const trimmed = searchQuery.trim();
    if (!backendConnected || isDemoData || trimmed.length < 2) {
      setGlobalHits([]);
      setSearchingGlobal(false);
      return;
    }
    let cancelled = false;
    setSearchingGlobal(true);
    const timer = window.setTimeout(() => {
      void searchGlobalApi(trimmed, 50)
        .then((res) => {
          if (!cancelled) {
            setGlobalHits(res.results || []);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setGlobalHits([]);
          }
        })
        .finally(() => {
          if (!cancelled) {
            setSearchingGlobal(false);
          }
        });
    }, 300);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [searchQuery, backendConnected, isDemoData]);

  const chatHasMedia = (c: (typeof chats)[number]) =>
    (c.mediaCount ?? 0) > 0 ||
    c.messages.some((m) => ['image', 'audio', 'video', 'file', 'sticker'].includes(m.type));

  const chatHasAlerts = (c: (typeof chats)[number]) =>
    (c.mediaAlertCount ?? 0) > 0 ||
    c.messages.some(
      (m) =>
        m.forensicMetadata.diskMediaStatus === 'HASH DIVERGENTE' ||
        m.forensicMetadata.diskMediaStatus === 'AUSENTE EM DISCO',
    );

  const filterCounts = useMemo(
    () => ({
      all: chats.length,
      media: chats.filter(chatHasMedia).length,
      alerts: chats.filter(chatHasAlerts).length,
    }),
    [chats],
  );

  const filteredChats = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return chats.filter((c) => {
      if (q) {
        const matchName = (c.contactName || '').toLowerCase().includes(q);
        const matchKey = c.key.toLowerCase().includes(q);
        if (!matchName && !matchKey) return false;
      }
      if (conversationFilter === 'media') {
        return chatHasMedia(c);
      }
      if (conversationFilter === 'alerts') {
        return chatHasAlerts(c);
      }
      return true;
    });
  }, [chats, conversationFilter, searchQuery]);

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      importJsonBundle(JSON.parse(text));
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Erro ao ler JSON exportado.');
    } finally {
      e.target.value = '';
    }
  };

  const handleMediaFolderChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      linkLocalMediaFiles(e.target.files);
    }
    e.target.value = '';
  };

  return (
    <aside
      aria-label="Barra lateral de conversas"
      className="flex h-full w-full md:w-[350px] shrink-0 flex-col bg-wa-sidebar border-r border-wa-border/60"
    >
      {/* WhatsApp Web 2025/2026 Clean Header */}
      <header className="flex h-[58px] shrink-0 items-center justify-between gap-2 bg-wa-sidebar px-3">
        <div className="flex min-w-0 items-center gap-2 overflow-hidden">
          <img
            src="/favicon.svg"
            alt="HorusLex"
            className="h-6 w-6 shrink-0 rounded-md"
          />
          <span className="truncate text-[17px] font-bold tracking-tight text-wa-textPrimary">
            HorusLex
          </span>
          <span className="shrink-0 rounded-full bg-[#103529] px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-wider text-wa-green">
            FORENSIC
          </span>
        </div>

        <div className="relative flex shrink-0 items-center gap-0.5">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={handleFileChange}
            className="hidden"
          />
          <input
            ref={mediaFolderInputRef}
            type="file"
            multiple
            onChange={handleMediaFolderChange}
            className="hidden"
          />
          {backendConnected && (
            <button
              type="button"
              onClick={() => setCaseModalOpen(true)}
              title="Abrir evidencia (/evidence:ro) ou descriptografar .crypt15"
              aria-label="Abrir evidencia forense"
              className="rounded-full p-1.5 text-wa-green hover:bg-wa-green/15 transition-colors"
            >
              <Database className="h-[17px] w-[17px]" />
            </button>
          )}
          {backendConnected && !isDemoData && (
            <div className="relative">
              <button
                type="button"
                disabled={generatingReport}
                onClick={() => setReportMenuOpen((v) => !v)}
                title="Gerar Laudo Forense ISO/IEC 27037 (HTML, MD ou JSON)"
                aria-label="Gerar Laudo Forense ISO"
                className="rounded-full p-1.5 text-wa-textSecondary hover:bg-white/10 hover:text-wa-green transition-colors disabled:opacity-50"
              >
                {generatingReport ? (
                  <Loader2 className="h-[17px] w-[17px] animate-spin text-wa-green" />
                ) : (
                  <FileCheck2 className="h-[17px] w-[17px]" />
                )}
              </button>
              {reportMenuOpen && (
                <div className="absolute right-0 top-10 z-40 w-48 rounded-xl bg-[#242626] p-1.5 shadow-2xl border border-wa-border">
                  <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                    Laudo Forense ISO 27037
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDownloadReport('html')}
                    className="block w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-wa-textPrimary hover:bg-[#2e2f2f]"
                  >
                    Abrir Laudo HTML (Imprimivel)
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDownloadReport('md')}
                    className="block w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-wa-textPrimary hover:bg-[#2e2f2f]"
                  >
                    Baixar Markdown (.md)
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDownloadReport('json')}
                    className="block w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-wa-textPrimary hover:bg-[#2e2f2f]"
                  >
                    Baixar Auditoria (.json)
                  </button>
                </div>
              )}
            </div>
          )}
          {!backendConnected && (
            <>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                title="Importar extrato forense (.json)"
                aria-label="Importar JSON forense"
                className="rounded-full p-1.5 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
              >
                <Upload className="h-[17px] w-[17px]" />
              </button>
              <button
                type="button"
                onClick={() => mediaFolderInputRef.current?.click()}
                title="Vincular pasta Media/ ou Avatars/ local (somente leitura)"
                aria-label="Vincular pasta de midias local"
                className="rounded-full p-1.5 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
              >
                <FolderOpen className="h-[17px] w-[17px]" />
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => setMethodologyOpen(true)}
            title="Metodologia Forense, Reprodutibilidade & Licenca MIT"
            aria-label="Metodologia Forense e Licenca Open Source"
            className="rounded-full p-1.5 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10 hover:text-wa-green transition-colors"
          >
            <Scale className="h-[17px] w-[17px]" />
          </button>
          <button
            type="button"
            onClick={resetDemoBundle}
            title="Restaurar dataset demonstrativo"
            aria-label="Restaurar dataset demonstrativo"
            className="rounded-full p-1.5 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
          >
            <RotateCcw className="h-[17px] w-[17px]" />
          </button>
          <button
            type="button"
            onClick={toggleTheme}
            title="Alternar Claro/Escuro (Alt+D)"
            aria-label="Alternar tema"
            className="rounded-full p-1.5 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
          >
            {theme === 'light' ? <Moon className="h-[17px] w-[17px]" /> : <Sun className="h-[17px] w-[17px]" />}
          </button>
        </div>
      </header>

      <SearchBox
        value={searchQuery}
        onChange={setSearchQuery}
        placeholder="Pesquisar conversas ou mensagens..."
      />
      <FilterBar active={conversationFilter} onSelect={setConversationFilter} counts={filterCounts} />
      {backendConnected && !isDemoData && databaseMetadata && (
        <div className="mx-3 mb-2 rounded-xl bg-[#e9edef] dark:bg-[#1d1f1f] px-3 py-2 text-[11px]">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 font-medium text-wa-green">
              <span className="h-2 w-2 rounded-full bg-wa-green" />
              {databaseMetadata.filename || 'msgstore.db'} (:ro)
            </span>
            <button
              type="button"
              onClick={() => setCaseModalOpen(true)}
              className="text-[11px] text-wa-textSecondary hover:text-wa-textPrimary transition-colors"
            >
              Trocar
            </button>
          </div>
          {databaseMetadata.mediaRootPath ? (
            <p
              className="mt-0.5 truncate font-mono text-[10px] text-wa-textSecondary"
              title={databaseMetadata.mediaRootPath}
            >
              Media: {databaseMetadata.mediaRootPath}
              {typeof databaseMetadata.mediaFilesIndexed === 'number'
                ? ` (${databaseMetadata.mediaFilesIndexed} arq.)`
                : ''}
            </p>
          ) : (
            <p className="mt-0.5 truncate font-mono text-[10px] text-[#b06000] dark:text-[#fdd663]">
              Media: Nenhuma vinculada (somente banco/miniaturas)
            </p>
          )}
        </div>
      )}
      {localMediaFolderName && (
        <div className="mx-3 mb-2 flex items-center justify-between gap-2 rounded-lg border border-wa-green/35 bg-wa-green/10 px-2.5 py-1.5 text-[11px] text-wa-textPrimary">
          <div className="min-w-0 leading-snug">
            <p className="truncate font-semibold text-wa-darkGreen dark:text-wa-green">
              Midias: {localMediaFolderName} ({localMediaFileCount} arquivos)
            </p>
            <p className="text-[10px] text-wa-textSecondary">
              Vinculo local somente leitura (em memoria)
            </p>
          </div>
          <button
            type="button"
            onClick={clearLocalMediaFiles}
            title="Desvincular pasta local de midias"
            aria-label="Desvincular pasta local de midias"
            className="shrink-0 rounded-full p-1 text-wa-textSecondary hover:bg-black/10 dark:hover:bg-white/10"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
      {isDemoData && (
        <div className="mx-3 mb-2 flex items-center justify-between gap-2 rounded-lg border border-wa-green/35 bg-wa-green/10 px-2.5 py-2 text-[11px] text-wa-textPrimary">
          <div className="min-w-0 leading-snug">
            <p className="font-semibold text-wa-darkGreen dark:text-wa-green">
              Modo demonstrativo ativo
            </p>
            <p className="text-[10px] text-wa-textSecondary">
              {backendConnected
                ? 'Conectado ao backend forense (:ro). Abra um caso ou carregue um .json.'
                : 'Arraste um extrato forense (.json) para esta janela ou vincule a pasta Media/.'}
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-1">
            {backendConnected && (
              <button
                type="button"
                onClick={() => setCaseModalOpen(true)}
                className="rounded bg-wa-green px-2 py-1 text-[10px] font-semibold text-white hover:bg-wa-darkGreen transition-colors"
              >
                Abrir Caso
              </button>
            )}
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="rounded border border-wa-green/50 px-2 py-1 text-[10px] font-semibold text-wa-darkGreen dark:text-wa-green hover:bg-wa-green/10 transition-colors"
            >
              .json
            </button>
          </div>
        </div>
      )}
      {backendConnected && !isDemoData && searchQuery.trim().length >= 2 && (
        <div className="mx-3 mb-2 max-h-56 overflow-y-auto rounded-xl border border-wa-border/70 bg-[#f7f8fa] dark:bg-[#1d1f1f] p-2">
          <div className="mb-1.5 flex items-center justify-between px-1 text-[10.5px] font-semibold uppercase tracking-wider text-wa-green">
            <span className="flex items-center gap-1.5">
              <MessageSquareText className="h-3.5 w-3.5" />
              Mensagens encontradas ({globalHits.length})
            </span>
            {searchingGlobal && <Loader2 className="h-3 w-3 animate-spin" />}
          </div>
          {!searchingGlobal && globalHits.length === 0 ? (
            <p className="px-1 py-1 text-[11px] text-wa-textSecondary">
              Nenhuma mensagem correspondente em todo o banco.
            </p>
          ) : (
            <div className="space-y-1">
              {globalHits.map((hit) => (
                <button
                  key={`${hit.chatKey}-${hit.rowId}`}
                  type="button"
                  onClick={() => void jumpToGlobalSearchHit(hit)}
                  className="w-full rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-black/5 dark:hover:bg-[#2e2f2f]"
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="truncate font-semibold text-wa-textPrimary">
                      {hit.chatName}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-wa-textSecondary">
                      {formatDayLabel(hit.timestampUtc)} {formatShortTime(hit.timestampUtc)}
                    </span>
                  </div>
                  <p className="mt-0.5 line-clamp-2 text-[11px] text-wa-textSecondary">
                    {hit.fromMe ? 'Voce: ' : ''}
                    {hit.snippet}
                  </p>
                </button>
              ))}
            </div>
          )}
        </div>
      )}
      <ConversationList
        chats={filteredChats}
        activeChatKey={activeChatKey}
        onSelectChat={setActiveChatKey}
      />
      <MethodologyModal open={methodologyOpen} onClose={() => setMethodologyOpen(false)} />
    </aside>
  );
};
