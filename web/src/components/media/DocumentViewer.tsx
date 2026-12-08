import React from 'react';
import { ExternalLink, FileText } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { useForensicStore } from '../../stores/useForensicStore';
import { formatByteSize } from '../../utils/formatters';
import { MediaHashFooter } from './MediaHashFooter';

interface DocumentViewerProps {
  message: ForensicMessage;
}

export const DocumentViewer: React.FC<DocumentViewerProps> = ({ message }) => {
  const resolveMediaUrl = useForensicStore((s) => s.resolveMediaUrl);
  useForensicStore((s) => s.localMediaFileCount);
  const fileUri = resolveMediaUrl(message.filename, message.forensicMetadata.fileUri);

  return (
    <div className="mb-1.5">
      <div className="flex items-center justify-between gap-3 rounded-lg border border-wa-border bg-black/[0.03] dark:bg-white/[0.04] px-3 py-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-wa-green/15 text-wa-green">
            <FileText className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <div className="truncate text-[13px] font-medium text-wa-textPrimary">
              {message.name || message.filename?.split('/').pop() || 'Documento'}
            </div>
            <div className="truncate font-mono text-[11px] text-wa-textSecondary">
              {message.forensicMetadata.mimeType || 'application/octet-stream'} &#8226;{' '}
              {formatByteSize(message.forensicMetadata.mediaSize)}
            </div>
          </div>
        </div>

        {fileUri && (
          <a
            href={fileUri}
            target="_blank"
            rel="noreferrer"
            onClick={(e) => e.stopPropagation()}
            title="Abrir documento original"
            className="shrink-0 rounded-md p-1.5 text-wa-green hover:bg-wa-green/10"
          >
            <ExternalLink className="h-4 w-4" />
          </a>
        )}
      </div>
      <MediaHashFooter message={message} />
    </div>
  );
};
