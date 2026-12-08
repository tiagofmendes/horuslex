import React from 'react';
import { ForensicMessage } from '../../types/forensic';
import { formatShortTime } from '../../utils/formatters';

interface ReplyPreviewProps {
  quotedMessageId?: string;
  quotedTimestamp?: string;
  originalMessage?: ForensicMessage;
}

export const ReplyPreview: React.FC<ReplyPreviewProps> = ({
  quotedMessageId,
  quotedTimestamp,
  originalMessage,
}) => {
  if (!quotedMessageId) return null;

  return (
    <div className="mb-1.5 rounded-md border-l-4 border-wa-green bg-black/[0.045] dark:bg-black/25 px-2.5 py-1.5 text-xs">
      <div className="font-semibold text-wa-green">
        {originalMessage?.fromMe ? 'Voce' : originalMessage?.remoteResourceDisplayName || 'Mensagem citada'}
        {quotedTimestamp && (
          <span className="ml-2 font-normal text-wa-textSecondary">
            {formatShortTime(quotedTimestamp)}
          </span>
        )}
      </div>
      <div className="truncate text-wa-textSecondary">
        {originalMessage?.text || originalMessage?.caption || `KeyID: ${quotedMessageId}`}
      </div>
    </div>
  );
};
