import React from 'react';
import { Check, CheckCheck, Clock } from 'lucide-react';

interface MessageStatusProps {
  fromMe: boolean;
  status: number;
}

export const MessageStatus: React.FC<MessageStatusProps> = ({ fromMe, status }) => {
  if (!fromMe) return null;

  if (status === 13 || status === 8) {
    return (
      <CheckCheck
        aria-label={status === 8 ? 'Reproduzida' : 'Lida'}
        className="h-3.5 w-3.5 text-[#53bdeb]"
      />
    );
  }
  if (status === 5) {
    return <CheckCheck aria-label="Entregue" className="h-3.5 w-3.5 text-wa-textSecondary" />;
  }
  if (status === 4) {
    return <Check aria-label="Enviada ao servidor" className="h-3.5 w-3.5 text-wa-textSecondary" />;
  }
  return <Clock aria-label="Aguardando" className="h-3 w-3 text-wa-textSecondary" />;
};
