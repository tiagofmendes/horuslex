import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  Ban,
  Check,
  Copy,
  CornerUpRight,
  MapPin,
  Pencil,
  Phone,
  ShieldCheck,
  Star,
} from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { AudioViewer } from '../media/AudioViewer';
import { DocumentViewer } from '../media/DocumentViewer';
import { ImageViewer } from '../media/ImageViewer';
import { VideoViewer } from '../media/VideoViewer';
import { MessageStatus } from './MessageStatus';
import { MessageTimestamp } from './MessageTimestamp';
import { ReactionBar } from './ReactionBar';
import { ReplyPreview } from './ReplyPreview';

interface MessageBubbleProps {
  message: ForensicMessage;
  quotedOriginal?: ForensicMessage;
  isSelected: boolean;
  showInlineMetadata: boolean;
  onSelect: () => void;
}

export const MessageBubble: React.FC<MessageBubbleProps> = ({
  message,
  quotedOriginal,
  isSelected,
  showInlineMetadata,
  onSelect,
}) => {
  const [copiedHash, setCopiedHash] = useState(false);
  const fm = message.forensicMetadata;
  const isSystem = message.type === 'system';

  if (isSystem) {
    return (
      <div data-message-id={message.id} className="my-1.5 flex justify-center">
        <button
          type="button"
          onClick={onSelect}
          className={`rounded-lg border px-3 py-1 text-xs shadow-sm transition-colors ${
            isSelected
              ? 'border-wa-green bg-wa-panel text-wa-textPrimary'
              : 'border-wa-border bg-wa-panel/90 text-wa-textSecondary hover:bg-wa-panel'
          }`}
        >
          <span>{message.text || '[ Evento de sistema ]'}</span>
          <span className="ml-2 font-mono text-[10px] opacity-75">#{fm.rowId}</span>
        </button>
      </div>
    );
  }

  const isForwarded = fm.forwardScore > 0;
  const isEdited = Boolean(fm.editedTimestampUtc || fm.originalKeyId);
  const isRevoked = message.type === 'revoked' || Boolean(fm.revokeTimestampUtc);

  const hashStatusColor =
    fm.diskMediaStatus === 'HASH DIVERGENTE'
      ? 'text-[#d93025] dark:text-[#f28b82] font-semibold'
      : fm.diskMediaStatus === 'AUSENTE EM DISCO'
        ? 'text-[#b06000] dark:text-[#fdd663] font-semibold'
        : fm.diskMediaStatus === 'SHA-256 OK'
          ? 'text-[#008069] dark:text-[#25d366]'
          : 'text-wa-textSecondary';

  return (
    <motion.div
      data-message-id={message.id}
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.14 }}
      className={`flex w-full ${message.fromMe ? 'justify-end' : 'justify-start'}`}
    >
      <div className={`flex max-w-[78%] flex-col ${message.fromMe ? 'items-end' : 'items-start'}`}>
        <div
          role="button"
          tabIndex={0}
          onClick={onSelect}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              onSelect();
            }
          }}
          aria-pressed={isSelected}
          aria-label={`Mensagem ${fm.rowId}`}
          className={`relative rounded-[12px] px-3 pt-2 pb-1.5 shadow-xs transition-all cursor-pointer ${
            message.fromMe
              ? 'bg-wa-sent rounded-tr-[3px]'
              : 'bg-wa-received rounded-tl-[3px]'
          } ${
            isSelected
              ? 'ring-1 ring-wa-green/80'
              : 'hover:brightness-105'
          }`}
        >
          {/* Remetente em grupos ou via LID */}
          {!message.fromMe && (message.remoteResourceDisplayName || fm.senderLid) && (
            <div className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold text-wa-green">
              <span>{message.remoteResourceDisplayName || message.remoteResource}</span>
              {fm.senderLid && (
                <span className="font-mono font-normal text-[10px] text-wa-textSecondary">
                  ({fm.senderLid})
                </span>
              )}
            </div>
          )}

          {/* Indicador Encaminhada estilo WhatsApp */}
          {isForwarded && (
            <div className="mb-1 flex items-center gap-1 text-[11px] italic text-wa-textSecondary">
              <CornerUpRight className="h-3 w-3" />
              <span>
                {fm.forwardScore >= 5 ? 'Encaminhada com frequencia' : 'Encaminhada'}
              </span>
            </div>
          )}

          <ReplyPreview
            quotedMessageId={message.quotedMessageId}
            quotedTimestamp={message.quotedTimestamp}
            originalMessage={quotedOriginal}
          />

          {/* Mídias por tipo */}
          {(message.type === 'image' || message.type === 'sticker') && (
            <ImageViewer message={message} />
          )}
          {message.type === 'video' && <VideoViewer message={message} />}
          {message.type === 'audio' && <AudioViewer message={message} />}
          {message.type === 'file' && <DocumentViewer message={message} />}

          {message.type === 'location' && (
            <div className="mb-1 flex items-center gap-1.5 text-xs text-wa-green font-medium">
              <MapPin className="h-4 w-4 shrink-0" />
              <span>Localizacao: {message.location}</span>
            </div>
          )}

          {message.type === 'call' && (
            <div className="mb-1 flex items-center gap-1.5 text-xs text-wa-textPrimary font-medium">
              <Phone className="h-4 w-4 shrink-0 text-wa-green" />
              <span>{message.text || 'Chamada'}</span>
            </div>
          )}

          {/* Texto / Legenda / Apagada */}
          {isRevoked ? (
            <div className="flex items-center gap-1.5 text-[13.5px] italic text-wa-textSecondary">
              <Ban className="h-3.5 w-3.5 shrink-0" />
              <span>{message.text || 'Esta mensagem foi apagada'}</span>
            </div>
          ) : (
            (message.caption || message.text || message.link) && (
              <p className="whitespace-pre-wrap break-words text-[14px] leading-[1.42] text-wa-textPrimary">
                {message.caption || message.text || message.link}
              </p>
            )
          )}

          {/* Rodapé ultra-limpo fiel ao WhatsApp Web (alertas discretos e hash de não-repúdio) */}
          <div className="mt-1 flex items-center justify-end gap-1.5">
            {(fm.diskMediaStatus === 'HASH DIVERGENTE' || fm.diskMediaStatus === 'AUSENTE EM DISCO') && (
              <span
                title={`Status em disco: ${fm.diskMediaStatus}`}
                className={`inline-flex items-center gap-1 font-mono text-[10px] ${hashStatusColor}`}
              >
                <AlertTriangle className="h-3 w-3" />
                <span>{fm.diskMediaStatus}</span>
              </span>
            )}
            {showInlineMetadata && fm.diskMediaStatus === 'SHA-256 OK' && (
              <span className={`inline-flex items-center gap-1 font-mono text-[10px] ${hashStatusColor}`}>
                <ShieldCheck className="h-3 w-3" />
                <span>SHA-256 OK</span>
              </span>
            )}
            {fm.messageSha256Hex && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  void navigator.clipboard?.writeText(fm.messageSha256Hex || '').then(() => {
                    setCopiedHash(true);
                    window.setTimeout(() => setCopiedHash(false), 1500);
                  });
                }}
                title={`SHA-256 da mensagem: ${fm.messageSha256Hex} (clique para copiar)`}
                className="mr-auto inline-flex items-center gap-1 rounded px-1 py-0.5 font-mono text-[9.5px] text-wa-textSecondary/80 hover:bg-black/10 dark:hover:bg-white/10 hover:text-wa-textPrimary transition-colors"
              >
                {copiedHash ? (
                  <>
                    <Check className="h-2.5 w-2.5 text-wa-green" />
                    <span className="text-wa-green">Hash copiado</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-2.5 w-2.5 opacity-70" />
                    <span>SHA256:{fm.messageSha256Hex.slice(0, 10)}…</span>
                  </>
                )}
              </button>
            )}

            <div className="flex items-center gap-1 shrink-0">
              {fm.starred && <Star className="h-3 w-3 fill-amber-400 text-amber-400" />}
              {isEdited && (
                <span
                  title={`Editada em ${fm.editedTimestampUtc || ''}`}
                  className="inline-flex items-center gap-0.5 text-[10px] text-wa-textSecondary"
                >
                  <Pencil className="h-2.5 w-2.5" /> Editada
                </span>
              )}
              <MessageTimestamp
                timestamp={message.timestamp}
                localFallback={fm.timestampLocal}
              />
              <MessageStatus fromMe={message.fromMe} status={fm.status} />
            </div>
          </div>

          {/* Metadados Inline Expandíveis (Toggle pelo usuário) */}
          {showInlineMetadata && (
            <div className="mt-1.5 pt-1.5 border-t border-white/10 font-mono text-[10px] leading-relaxed text-wa-textSecondary space-y-0.5">
              <div>
                #{fm.rowId} | KeyID: {message.id} | Type: {fm.rawMessageType}
              </div>
              <div>
                UTC: {message.timestamp}
                {fm.readTimestampUtc ? ` | Lida: ${fm.readTimestampUtc}` : ''}
              </div>
              {fm.messageSha256Hex && (
                <div className="break-all text-wa-textPrimary/85">
                  SHA-256 Msg: {fm.messageSha256Hex}
                </div>
              )}
              {fm.mediaDiskSha256Hex && (
                <div className="break-all text-wa-textPrimary/85">
                  SHA-256 Midia Disco: {fm.mediaDiskSha256Hex}
                </div>
              )}
              {fm.mediaFileHashSha256Hex && (
                <div className="break-all text-wa-textPrimary/80">
                  SHA-256 Midia DB: {fm.mediaFileHashSha256Hex}
                </div>
              )}
            </div>
          )}
        </div>

        <ReactionBar reactions={message.reactions} />
      </div>
    </motion.div>
  );
};
