import React, { useState } from 'react';
import { Check, Copy, ShieldCheck } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { describeMessageStatus } from '../../utils/formatters';

interface MetadataPanelProps {
  message: ForensicMessage;
}

const MetaRow: React.FC<{ label: string; value?: string | number | boolean }> = ({
  label,
  value,
}) => {
  if (value === undefined || value === null || value === '') return null;
  const display = typeof value === 'boolean' ? (value ? 'Sim' : 'Nao') : String(value);
  return (
    <div className="flex items-start justify-between gap-3 py-1 text-[11.5px]">
      <span className="shrink-0 text-wa-textSecondary">{label}</span>
      <span className="text-right font-mono text-[11px] text-wa-textPrimary/90 break-all">
        {display}
      </span>
    </div>
  );
};

export const MetadataPanel: React.FC<MetadataPanelProps> = ({ message }) => {
  const [copiedMsgHash, setCopiedMsgHash] = useState(false);
  const fm = message.forensicMetadata;

  return (
    <div className="space-y-2.5">
      {fm.messageSha256Hex && (
        <div className="rounded-xl border border-wa-green/35 bg-[#e7fce3]/60 dark:bg-[#103529]/55 px-3 py-2 space-y-1">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-[#008069] dark:text-wa-green">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
              SHA-256 da Mensagem (Nao-Repudio)
            </span>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(fm.messageSha256Hex || '').then(() => {
                  setCopiedMsgHash(true);
                  window.setTimeout(() => setCopiedMsgHash(false), 1600);
                });
              }}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] text-wa-textSecondary hover:bg-black/10 dark:hover:bg-white/10 hover:text-wa-textPrimary transition-colors"
            >
              {copiedMsgHash ? (
                <>
                  <Check className="h-3 w-3 text-wa-green" />
                  <span className="text-wa-green">Copiado</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  <span>Copiar</span>
                </>
              )}
            </button>
          </div>
          <div className="break-all font-mono text-[10.5px] text-wa-textPrimary select-all">
            {fm.messageSha256Hex}
          </div>
          <div className="font-mono text-[9.5px] text-wa-textSecondary">
            Algoritmo: {fm.messageHashAlgorithm || 'SHA-256(canonical-utf8-json-v1)'}
          </div>
        </div>
      )}

      <div className="rounded-xl bg-[#e9edef]/70 dark:bg-[#242626] px-3 py-1.5">
        <MetaRow label="RowID" value={fm.rowId} />
        <MetaRow label="KeyID" value={message.id} />
        <MetaRow label="Tipo" value={`${message.type} (raw=${fm.rawMessageType})`} />
        <MetaRow label="Direcao" value={message.fromMe ? 'Enviada' : 'Recebida'} />
        <MetaRow label="Status" value={describeMessageStatus(fm.status, message.fromMe)} />
        <MetaRow label="Encaminhada" value={fm.forwardScore > 0 ? `Score ${fm.forwardScore}` : undefined} />
        <MetaRow label="Favoritada" value={fm.starred ? 'Sim' : undefined} />
        <MetaRow label="Transmissao" value={fm.broadcast ? 'Sim' : undefined} />
        <MetaRow label="Editada" value={fm.originalKeyId || undefined} />
        <MetaRow label="Revogada" value={fm.revokedKeyId || undefined} />
        <MetaRow label="Efemera" value={fm.ephemeralDuration ? `${fm.ephemeralDuration}s` : undefined} />
        <MetaRow label="View Once" value={fm.viewOnceState !== undefined && fm.viewOnceState >= 0 ? `state=${fm.viewOnceState}` : undefined} />
      </div>
    </div>
  );
};
