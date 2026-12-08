import React from 'react';
import { AlertTriangle, CheckCheck, FileText, Image, Mic, Video } from 'lucide-react';
import { ForensicChat } from '../../types/forensic';
import { formatShortTime } from '../../utils/formatters';
import { AvatarBadge } from './AvatarBadge';

interface ConversationItemProps {
  chat: ForensicChat;
  isActive: boolean;
  onClick: () => void;
}

export const ConversationItem: React.FC<ConversationItemProps> = ({
  chat,
  isActive,
  onClick,
}) => {
  const lastMsg = chat.messages[chat.messages.length - 1];
  const hasHashAlert = chat.messages.some(
    (m) =>
      m.forensicMetadata.diskMediaStatus === 'HASH DIVERGENTE' ||
      m.forensicMetadata.diskMediaStatus === 'AUSENTE EM DISCO',
  );

  const previewIcon = () => {
    if (!lastMsg) return null;
    if (lastMsg.type === 'image' || lastMsg.type === 'sticker')
      return <Image className="h-3.5 w-3.5 shrink-0" />;
    if (lastMsg.type === 'audio') return <Mic className="h-3.5 w-3.5 shrink-0" />;
    if (lastMsg.type === 'video') return <Video className="h-3.5 w-3.5 shrink-0" />;
    if (lastMsg.type === 'file') return <FileText className="h-3.5 w-3.5 shrink-0" />;
    return null;
  };

  const previewText =
    lastMsg?.caption ||
    lastMsg?.text ||
    (lastMsg?.type === 'audio'
      ? 'Mensagem de voz'
      : lastMsg?.type === 'video'
        ? 'Video'
        : lastMsg?.type === 'file'
          ? lastMsg?.name || 'Documento'
          : chat.key);

  const totalCount =
    (chat.messagesSent || 0) + (chat.messagesReceived || 0) || chat.messages.length;

  return (
    <div className="px-2 py-0.5">
      <button
        type="button"
        onClick={onClick}
        aria-current={isActive ? 'true' : undefined}
        className={`flex w-full items-center gap-3 rounded-xl px-2.5 py-2.5 text-left transition-colors ${
          isActive
            ? 'bg-[#e9edef] dark:bg-[#2e2f2f]'
            : 'bg-transparent hover:bg-[#f5f6f6] dark:hover:bg-[#202222]'
        }`}
      >
        <AvatarBadge
          name={chat.contactName}
          jidKey={chat.key}
          avatarUrl={chat.avatarUrl}
          size="lg"
        />

        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-[15px] font-medium text-wa-textPrimary">
              {chat.contactName || chat.key}
            </span>
            <span className="shrink-0 text-[11px] text-wa-textSecondary">
              {formatShortTime(lastMsg?.timestamp || chat.lastMessageTimestampUtc)}
            </span>
          </div>

          <div className="mt-0.5 flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-1 text-[13px] text-wa-textSecondary">
              {lastMsg?.fromMe && (
                <CheckCheck
                  className={`h-3.5 w-3.5 shrink-0 ${
                    lastMsg.forensicMetadata.status === 13 || lastMsg.forensicMetadata.status === 8
                      ? 'text-[#53bdeb]'
                      : 'text-wa-textSecondary'
                  }`}
                />
              )}
              {previewIcon()}
              <span className="truncate">{previewText}</span>
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              {hasHashAlert && (
                <span
                  title="Conversa possui alerta forense de integridade em midia"
                  className="inline-flex items-center rounded-full bg-red-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-red-400"
                >
                  <AlertTriangle className="h-3 w-3" />
                </span>
              )}
              <span className="min-w-[20px] rounded-full bg-[#e9edef] dark:bg-[#242626] px-1.5 py-0.5 text-center font-mono text-[10px] text-wa-textSecondary">
                {totalCount}
              </span>
            </div>
          </div>
        </div>
      </button>
    </div>
  );
};
