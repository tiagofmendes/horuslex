import React, { useMemo } from 'react';
import { Loader2, Lock } from 'lucide-react';
import { useForensicStore } from '../../stores/useForensicStore';
import { ChatHeader } from './ChatHeader';
import { MessageList } from './MessageList';

export const ChatArea: React.FC = () => {
  const {
    chats,
    activeChatKey,
    selectedMessageId,
    inChatSearchQuery,
    showInlineMetadata,
    sidebarOpen,
    evidencePanelOpen,
    loadingChatKey,
    loadingOlderChatKey,
    transcribeProgress,
    setSelectedMessageId,
    setInChatSearchQuery,
    toggleInlineMetadata,
    setSidebarOpen,
    setEvidencePanelOpen,
    loadOlderChatMessages,
  } = useForensicStore();

  const activeChat = useMemo(
    () => chats.find((c) => c.key === activeChatKey),
    [activeChatKey, chats],
  );

  const visibleMessages = useMemo(() => {
    if (!activeChat) return [];
    const q = inChatSearchQuery.trim().toLowerCase();
    if (!q) return activeChat.messages;
    return activeChat.messages.filter((m) => {
      const textMatch = (m.text || '').toLowerCase().includes(q);
      const captionMatch = (m.caption || '').toLowerCase().includes(q);
      const keyMatch = m.id.toLowerCase().includes(q);
      const rowMatch = String(m.forensicMetadata.rowId).includes(q);
      return textMatch || captionMatch || keyMatch || rowMatch;
    });
  }, [activeChat, inChatSearchQuery]);

  if (!activeChat) {
    return (
      <main className="wa-wallpaper-bg flex flex-1 flex-col items-center justify-center px-8 text-center">
        <div className="max-w-md rounded-2xl bg-[#f0f2f5]/95 dark:bg-[#1d1f1f]/95 p-8 shadow-lg">
          <Lock className="mx-auto mb-3 h-10 w-10 text-wa-green" />
          <h2 className="text-lg font-semibold text-wa-textPrimary">
            WhatsApp Forensic Viewer
          </h2>
          <p className="mt-2 text-sm text-wa-textSecondary">
            Selecione uma conversa na barra lateral ou abra uma evidencia em modo somente-leitura
            para analisar mensagens, midias e cadeia de custodia.
          </p>
        </div>
      </main>
    );
  }

  const isLoadingChat = loadingChatKey === activeChat.key;

  return (
    <main className="wa-wallpaper-bg flex min-w-0 flex-1 flex-col">
      <ChatHeader
        chat={activeChat}
        inChatSearch={inChatSearchQuery}
        onInChatSearchChange={setInChatSearchQuery}
        showInlineMetadata={showInlineMetadata}
        onToggleInlineMetadata={toggleInlineMetadata}
        sidebarOpen={sidebarOpen}
        onToggleSidebar={() => setSidebarOpen(!sidebarOpen)}
        evidencePanelOpen={evidencePanelOpen}
        onToggleEvidencePanel={() => setEvidencePanelOpen(!evidencePanelOpen)}
      />

      {transcribeProgress.active && (
        <div className="shrink-0 bg-[#1d1f1f] px-4 py-2 border-b border-wa-border/60">
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="flex items-center gap-2 font-medium text-wa-green">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Transcrevendo audios offline ({transcribeProgress.current}/{transcribeProgress.total || '?'})
              {transcribeProgress.currentFile ? ` • ${transcribeProgress.currentFile}` : ''}
            </span>
            <span className="font-mono text-wa-textSecondary">{transcribeProgress.percent}%</span>
          </div>
          <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#161717]">
            <div
              className="h-full rounded-full bg-wa-green transition-all duration-300"
              style={{ width: `${Math.max(8, transcribeProgress.percent)}%` }}
            />
          </div>
        </div>
      )}

      {isLoadingChat ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-wa-textSecondary">
          <Loader2 className="h-7 w-7 animate-spin text-wa-green" />
          <p className="text-xs font-medium text-wa-textPrimary">
            Carregando mensagens de {activeChat.contactName || activeChat.key}...
          </p>
        </div>
      ) : (
        <MessageList
          messages={visibleMessages}
          allMessages={activeChat.messages}
          selectedMessageId={selectedMessageId}
          showInlineMetadata={showInlineMetadata}
          hasMoreOlder={Boolean(activeChat.hasMoreMessages)}
          loadingOlder={loadingOlderChatKey === activeChat.key}
          onLoadOlder={() => void loadOlderChatMessages(activeChat.key)}
          onSelectMessage={setSelectedMessageId}
        />
      )}

      {/* Rodapé limpo em tom grafite estilo barra inferior do WhatsApp Web */}
      <footer className="flex shrink-0 items-center justify-center px-4 py-2.5 bg-wa-sidebar/90">
        <div className="flex items-center gap-2 rounded-full bg-[#e9edef] dark:bg-[#242626] px-4 py-1.5 text-[11.5px] text-wa-textSecondary">
          <Lock className="h-3.5 w-3.5 text-wa-green shrink-0" />
          <span>
            Modo somente-leitura (ISO/IEC 27037) &#8226; Clique em qualquer mensagem para ver dados
            forenses a direita
          </span>
        </div>
      </footer>
    </main>
  );
};
