import React from 'react';
import { Film } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { useForensicStore } from '../../stores/useForensicStore';
import { formatClockDuration } from '../../utils/formatters';
import { MediaHashFooter } from './MediaHashFooter';

interface VideoViewerProps {
  message: ForensicMessage;
}

export const VideoViewer: React.FC<VideoViewerProps> = ({ message }) => {
  const resolveMediaUrl = useForensicStore((s) => s.resolveMediaUrl);
  useForensicStore((s) => s.localMediaFileCount);
  const videoUri = resolveMediaUrl(message.filename, message.forensicMetadata.fileUri);
  const posterUri = message.image ? `data:image/jpeg;base64,${message.image}` : undefined;

  return (
    <div className="mb-1.5">
      <div className="overflow-hidden rounded-md border border-wa-border bg-black/5 dark:bg-white/5">
        {videoUri ? (
          <video
            controls
            preload="metadata"
            poster={posterUri}
            src={videoUri}
            onClick={(e) => e.stopPropagation()}
            className="max-h-[280px] w-full max-w-[330px] bg-black"
          />
        ) : (
          <div className="flex items-center gap-2.5 px-3 py-2.5 text-xs">
            <Film className="h-5 w-5 shrink-0 text-wa-green" />
            <div className="min-w-0">
              <div className="font-medium text-wa-textPrimary">
                Video &#8226; {formatClockDuration(message.duration)}
              </div>
              <div className="truncate font-mono text-[11px] text-wa-textSecondary">
                {message.filename || 'Arquivo nao vinculado'}
              </div>
            </div>
          </div>
        )}
      </div>
      <MediaHashFooter message={message} />
    </div>
  );
};
