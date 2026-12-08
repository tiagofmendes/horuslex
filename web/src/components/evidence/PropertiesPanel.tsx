import React, { useState } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, FileWarning } from 'lucide-react';
import { DatabaseMetadata, ForensicChat, ForensicMessage } from '../../types/forensic';
import { formatByteSize } from '../../utils/formatters';

const CopyableHashRow: React.FC<{ label: string; value?: string }> = ({ label, value }) => {
  const [copied, setCopied] = useState(false);
  if (!value) return null;
  return (
    <div>
      <div className="flex items-center justify-between gap-2 text-wa-textSecondary">
        <span>{label}</span>
        <button
          type="button"
          onClick={() => {
            void navigator.clipboard?.writeText(value).then(() => {
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1500);
            });
          }}
          className="inline-flex items-center gap-0.5 rounded px-1 py-0.5 font-mono text-[9.5px] hover:bg-white/10 hover:text-wa-textPrimary transition-colors"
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
      </div>
      <div className="font-mono text-[10.5px] text-wa-textPrimary break-all select-all">
        {value}
      </div>
    </div>
  );
};

interface PropertiesPanelProps {
  chat?: ForensicChat;
  message?: ForensicMessage;
  databaseMetadata?: DatabaseMetadata;
}

export const PropertiesPanel: React.FC<PropertiesPanelProps> = ({
  chat,
  message,
  databaseMetadata,
}) => {
  const fm = message?.forensicMetadata;

  const renderMediaBadge = () => {
    if (!fm?.diskMediaStatus) return null;
    if (fm.diskMediaStatus === 'SHA-256 OK') {
      return (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>Integridade Confirmada: SHA-256 OK</span>
        </div>
      );
    }
    if (fm.diskMediaStatus === 'HASH DIVERGENTE') {
      return (
        <div className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-700 dark:text-red-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>Divergencia Detectada: HASH DIVERGENTE</span>
        </div>
      );
    }
    return (
      <div className="flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs font-semibold text-amber-700 dark:text-amber-300">
        <FileWarning className="h-4 w-4 shrink-0" />
        <span>Status em Disco: {fm.diskMediaStatus}</span>
      </div>
    );
  };

  return (
    <div className="space-y-3 text-[11.5px]">
      {chat && (
        <div className="rounded-xl bg-[#e9edef]/70 dark:bg-[#242626] px-3 py-2.5 space-y-1.5">
          <div>
            <div className="text-wa-textSecondary">Contato / JID</div>
            <div className="font-mono text-[11px] text-wa-textPrimary break-all">
              {chat.contactName} ({chat.key})
            </div>
          </div>
          {chat.chatRowIds && chat.chatRowIds.length > 0 && (
            <div>
              <div className="text-wa-textSecondary">ID da Conversa (msgstore.db)</div>
              <div className="font-mono text-[11px] text-wa-textPrimary">
                chat._id {chat.chatRowIds.map((id) => `#${id}`).join(', ')}
              </div>
            </div>
          )}
          <CopyableHashRow
            label="SHA-256 da Conversa (Cadeia DB)"
            value={chat.conversationSha256Hex}
          />
          {message?.remoteResource && (
            <div>
              <div className="text-wa-textSecondary">Remetente</div>
              <div className="font-mono text-[11px] text-wa-textPrimary break-all">
                {message.remoteResourceDisplayName || message.remoteResource}
              </div>
            </div>
          )}
          {fm?.senderLid && (
            <div>
              <div className="text-wa-textSecondary">Sender LID</div>
              <div className="font-mono text-[11px] text-wa-textPrimary break-all">
                {fm.senderLid}
              </div>
            </div>
          )}
          {chat.displayNameSource && (
            <div>
              <div className="text-wa-textSecondary">Origem do Nome</div>
              <div className="font-mono text-[10.5px] text-wa-textPrimary/90">
                {chat.displayNameSource}
              </div>
            </div>
          )}
          {chat.avatarSource && (
            <div>
              <div className="text-wa-textSecondary">Origem do Avatar</div>
              <div className="font-mono text-[10.5px] text-wa-textPrimary/90">
                {chat.avatarSource}
              </div>
            </div>
          )}
        </div>
      )}

      {message &&
        fm &&
        (message.filename ||
          fm.mimeType ||
          fm.mediaFileHashSha256Base64 ||
          fm.mediaFileHashSha256Hex ||
          fm.mediaDiskSha256Hex ||
          fm.diskMediaStatus) && (
          <div className="space-y-2">
            {renderMediaBadge()}
            <div className="rounded-xl bg-[#e9edef]/70 dark:bg-[#242626] px-3 py-2.5 space-y-1.5">
              {message.filename && (
                <div>
                  <div className="text-wa-textSecondary">Midia em Disco</div>
                  <div className="font-mono text-[10.5px] text-wa-textPrimary break-all">
                    {message.filename}
                  </div>
                </div>
              )}
              {fm.mimeType && (
                <div>
                  <div className="text-wa-textSecondary">MIME / Tamanho</div>
                  <div className="font-mono text-[10.5px] text-wa-textPrimary">
                    {fm.mimeType} ({formatByteSize(fm.mediaSize)})
                  </div>
                </div>
              )}
              <CopyableHashRow label="SHA-256 Midia — Disco (Hex)" value={fm.mediaDiskSha256Hex} />
              <CopyableHashRow label="SHA-256 Midia — Banco (Hex)" value={fm.mediaFileHashSha256Hex} />
              <CopyableHashRow
                label="SHA-256 Midia — Banco (Base64)"
                value={fm.mediaFileHashSha256Base64}
              />
            </div>
          </div>
        )}

      {fm?.aiTranscription && (
        <div className="rounded-xl bg-[#e9edef]/70 dark:bg-[#242626] px-3 py-2.5 space-y-1 font-mono text-[10.5px]">
          <div className="text-wa-green font-semibold">
            Auditoria ASR Offline (ISO 27042)
          </div>
          <div className="text-wa-textSecondary">
            Status:{' '}
            <span className="text-wa-textPrimary">{fm.aiTranscription.provenanceLabel}</span>
          </div>
          <div className="text-wa-textSecondary">
            Motor:{' '}
            <span className="text-wa-textPrimary">
              {fm.aiTranscription.engine} ({fm.aiTranscription.modelName} / {fm.aiTranscription.computeType})
            </span>
          </div>
          <div className="text-wa-textSecondary">
            Confianca:{' '}
            <span className="text-wa-textPrimary">
              {fm.aiTranscription.confidenceLevel} (logprob {fm.aiTranscription.avgLogprob})
            </span>
          </div>
          <div className="text-wa-textSecondary">Audio SHA-256:</div>
          <div className="break-all text-wa-textPrimary/90">
            {fm.aiTranscription.audioSha256Hex}
          </div>
          {fm.aiTranscription.reviewStatus === 'REVIEWED_BY_EXAMINER' && (
            <div className="pt-1 text-wa-textSecondary">
              Texto Bruto IA (preservado):{' '}
              <span className="text-wa-textPrimary/80">{fm.aiTranscription.rawAiText}</span>
            </div>
          )}
        </div>
      )}

      {databaseMetadata && (
        <div className="rounded-xl bg-[#e9edef]/70 dark:bg-[#242626] px-3 py-2.5 space-y-1 font-mono text-[10.5px]">
          <div className="text-wa-green font-semibold">
            {databaseMetadata.accessMode || 'READ-ONLY :RO'}
          </div>
          <div className="text-wa-textSecondary">SHA-256 ({databaseMetadata.filename || 'msgstore.db'}):</div>
          <div className="break-all text-wa-textPrimary/90">{databaseMetadata.sha256}</div>
          {databaseMetadata.mediaRootPath && (
            <div className="pt-1 text-wa-textSecondary break-all">
              Midias: {databaseMetadata.mediaRootPath}
            </div>
          )}
          {databaseMetadata.avatarFilesIndexed !== undefined && (
            <div className="text-wa-textSecondary">
              Fotos de Perfil em Disco:{' '}
              <span className="text-wa-textPrimary">{databaseMetadata.avatarFilesIndexed}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
