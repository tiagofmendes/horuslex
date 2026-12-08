import React from 'react';
import { formatShortTime } from '../../utils/formatters';

interface MessageTimestampProps {
  timestamp: string;
  localFallback?: string;
}

export const MessageTimestamp: React.FC<MessageTimestampProps> = ({
  timestamp,
  localFallback,
}) => {
  return (
    <time
      dateTime={timestamp}
      title={`UTC: ${timestamp}`}
      className="text-[11px] leading-none text-wa-textSecondary"
    >
      {formatShortTime(timestamp, localFallback)}
    </time>
  );
};
