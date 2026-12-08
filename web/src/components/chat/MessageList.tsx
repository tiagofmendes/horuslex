import React, { useEffect, useMemo, useRef } from 'react';
import { History, Loader2 } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { formatDayLabel } from '../../utils/formatters';
import { MessageBubble } from './MessageBubble';

interface MessageListProps {
  messages: ForensicMessage[];
  allMessages: ForensicMessage[];
  selectedMessageId: string | null;
  showInlineMetadata: boolean;
  hasMoreOlder?: boolean;
  loadingOlder?: boolean;
  onLoadOlder?: () => void;
  onSelectMessage: (id: string) => void;
}

export const MessageList: React.FC<MessageListProps> = ({
  messages,
  allMessages,
  selectedMessageId,
  showInlineMetadata,
  hasMoreOlder = false,
  loadingOlder = false,
  onLoadOlder,
  onSelectMessage,
}) => {
  const scrollContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!selectedMessageId || !scrollContainerRef.current) return;
    const nodes = scrollContainerRef.current.querySelectorAll<HTMLElement>('[data-message-id]');
    for (const el of nodes) {
      if (el.getAttribute('data-message-id') === selectedMessageId) {
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        break;
      }
    }
  }, [selectedMessageId, messages.length]);

  const byId = useMemo(() => {
    const map = new Map<string, ForensicMessage>();
    allMessages.forEach((m) => map.set(m.id, m));
    return map;
  }, [allMessages]);

  if (messages.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center p-8 text-center text-sm text-wa-textSecondary">
        Nenhuma mensagem exibida com o filtro atual.
      </div>
    );
  }

  let lastDay = '';

  return (
    <div
      ref={scrollContainerRef}
      role="log"
      aria-label="Historico de mensagens"
      className="flex-1 overflow-y-auto px-4 sm:px-8 lg:px-14 py-4 space-y-1.5"
    >
      {hasMoreOlder && onLoadOlder && (
        <div className="mb-3 flex justify-center">
          <button
            type="button"
            disabled={loadingOlder}
            onClick={onLoadOlder}
            className="inline-flex items-center gap-2 rounded-full bg-[#e9edef] dark:bg-[#242626] hover:dark:bg-[#2e2f2f] px-4 py-1.5 text-xs font-medium text-wa-textPrimary shadow-xs transition-colors disabled:opacity-50"
          >
            {loadingOlder ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-wa-green" />
            ) : (
              <History className="h-3.5 w-3.5 text-wa-green" />
            )}
            Carregar mensagens anteriores
          </button>
        </div>
      )}
      {messages.map((msg) => {
        const day = formatDayLabel(msg.timestamp);
        const showDayBreak = day !== lastDay;
        lastDay = day;

        return (
          <React.Fragment key={msg.id}>
            {showDayBreak && (
              <div className="my-3 flex justify-center">
                <span className="rounded-lg bg-[#e9edef]/90 dark:bg-[#1f2121]/95 px-3 py-1 text-[11.5px] font-medium text-wa-textSecondary shadow-xs">
                  {day}
                </span>
              </div>
            )}
            <MessageBubble
              message={msg}
              quotedOriginal={msg.quotedMessageId ? byId.get(msg.quotedMessageId) : undefined}
              isSelected={msg.id === selectedMessageId}
              showInlineMetadata={showInlineMetadata}
              onSelect={() => onSelectMessage(msg.id)}
            />
          </React.Fragment>
        );
      })}
    </div>
  );
};
