import React, { useState } from 'react';
import { Check, Copy, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';

interface MediaHashFooterProps {
  message: ForensicMessage;
}

export const MediaHashFooter: React.FC<MediaHashFooterProps> = ({ message }) => {
  const [copied, setCopied] = useState(false);
  const fm = message.forensicMetadata;

  const primaryHex = fm.mediaDiskSha256Hex || fm.mediaFileHashSha256Hex || '';
  const primaryFallback = primaryHex || fm.mediaFileHashSha256Base64 || '';
  if (!primaryFallback && !fm.diskMediaStatus) return null;

  const isDivergent = fm.diskMediaStatus === 'HASH DIVERGENTE';
  const isMissing = fm.diskMediaStatus === 'AUSENTE EM DISCO';
  const isOk = fm.diskMediaStatus === 'SHA-256 OK';

  const shortHash = primaryHex
    ? `${primaryHex.slice(0, 12)}…${primaryHex.slice(-6)}`
    : primaryFallback.length > 20
      ? `${primaryFallback.slice(0, 14)}…`
      : primaryFallback;

  const sourceLabel = fm.mediaDiskSha256Hex
    ? 'Disco'
    : fm.mediaFileHashSha256Hex
      ? 'DB'
      : 'DB-B64';

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!primaryFallback) return;
    void navigator.clipboard?.writeText(primaryFallback).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    });
  };

  return (
    <div
      onClick={(e) => e.stopPropagation()}
      className={`mt-1.5 flex flex-wrap items-center justify-between gap-1.5 rounded-md px-2 py-1 font-mono text-[10px] ${
        isDivergent
          ? 'bg-red-500/15 text-[#d93025] dark:text-[#f28b82]'
          : isMissing
            ? 'bg-amber-500/15 text-[#b06000] dark:text-[#fdd663]'
            : 'bg-black/15 text-wa-textSecondary'
      }`}
    >
      <div className="flex min-w-0 items-center gap-1">
        {isDivergent || isMissing ? (
          <ShieldAlert className="h-3 w-3 shrink-0" />
        ) : (
          <ShieldCheck className={`h-3 w-3 shrink-0 ${isOk ? 'text-wa-green' : ''}`} />
        )}
        <span className="truncate" title={primaryFallback || fm.diskMediaStatus}>
          {primaryFallback ? (
            <>
              SHA-256 ({sourceLabel}): <span className="text-wa-textPrimary">{shortHash}</span>
              {isDivergent ? ' • DIVERGENTE DO DB' : ''}
            </>
          ) : (
            fm.diskMediaStatus
          )}
        </span>
      </div>

      {primaryFallback && (
        <button
          type="button"
          onClick={handleCopy}
          title={`Copiar SHA-256 completo: ${primaryFallback}`}
          className="inline-flex shrink-0 items-center gap-0.5 rounded px-1 py-0.5 text-[9.5px] hover:bg-white/10 hover:text-wa-textPrimary transition-colors"
        >
          {copied ? (
            <>
              <Check className="h-2.5 w-2.5 text-wa-green" />
              <span className="text-wa-green">Copiado</span>
            </>
          ) : (
            <>
              <Copy className="h-2.5 w-2.5" />
              <span>Copiar</span>
            </>
          )}
        </button>
      )}
    </div>
  );
};
