import React from 'react';
import { Image as ImageIcon, Maximize2 } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { useForensicStore } from '../../stores/useForensicStore';
import { MediaHashFooter } from './MediaHashFooter';

interface ImageViewerProps {
  message: ForensicMessage;
}

export const ImageViewer: React.FC<ImageViewerProps> = ({ message }) => {
  const setLightboxSrc = useForensicStore((s) => s.setLightboxSrc);
  const resolveMediaUrl = useForensicStore((s) => s.resolveMediaUrl);
  useForensicStore((s) => s.localMediaFileCount);

  const resolvedDiskUrl = resolveMediaUrl(message.filename, message.forensicMetadata.fileUri);
  const imgSrc =
    resolvedDiskUrl ||
    (message.image ? `data:image/jpeg;base64,${message.image}` : undefined);

  if (!imgSrc) {
    return (
      <div className="mb-1.5 rounded-md border border-wa-border bg-black/5 dark:bg-white/5 px-3 py-2.5 text-xs text-wa-textSecondary">
        <div className="flex items-center gap-2">
          <ImageIcon className="h-5 w-5 shrink-0 text-wa-green" />
          <div className="min-w-0">
            <div className="font-medium text-wa-textPrimary">
              {message.type === 'sticker' ? 'Figurinha (Sticker)' : 'Imagem'}
            </div>
            <div className="truncate font-mono text-[11px]">
              {message.filename || 'Sem miniatura embarcada'}
            </div>
          </div>
        </div>
        <MediaHashFooter message={message} />
      </div>
    );
  }

  return (
    <div className="mb-1.5">
      <div className="group relative overflow-hidden rounded-md border border-wa-border">
        <img
          src={imgSrc}
          alt={message.caption || 'Imagem anexada'}
          className="max-h-[300px] w-full max-w-[320px] object-cover cursor-zoom-in"
          onClick={(e) => {
            e.stopPropagation();
            setLightboxSrc(imgSrc);
          }}
        />
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            setLightboxSrc(imgSrc);
          }}
          aria-label="Ampliar imagem"
          className="absolute right-2 top-2 rounded-full bg-black/55 p-1.5 text-white opacity-0 transition-opacity group-hover:opacity-100"
        >
          <Maximize2 className="h-3.5 w-3.5" />
        </button>
      </div>
      <MediaHashFooter message={message} />
    </div>
  );
};
