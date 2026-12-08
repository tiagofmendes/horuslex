import React from 'react';
import { ForensicChat } from '../../types/forensic';
import { ConversationItem } from './ConversationItem';

interface ConversationListProps {
  chats: ForensicChat[];
  activeChatKey: string | null;
  onSelectChat: (key: string) => void;
}

export const ConversationList: React.FC<ConversationListProps> = ({
  chats,
  activeChatKey,
  onSelectChat,
}) => {
  if (chats.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center px-6 text-center text-sm text-wa-textSecondary">
        Nenhuma conversa encontrada com os filtros atuais.
      </div>
    );
  }

  return (
    <div
      role="list"
      aria-label="Lista de conversas"
      className="flex-1 overflow-y-auto bg-wa-sidebar"
    >
      {chats.map((chat) => (
        <ConversationItem
          key={chat.key}
          chat={chat}
          isActive={chat.key === activeChatKey}
          onClick={() => onSelectChat(chat.key)}
        />
      ))}
    </div>
  );
};
