import React from 'react';
import { Clock } from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';

interface TimelinePanelProps {
  message: ForensicMessage;
}

interface TimelineStep {
  label: string;
  utc?: string;
}

export const TimelinePanel: React.FC<TimelinePanelProps> = ({ message }) => {
  const fm = message.forensicMetadata;
  const steps: TimelineStep[] = [
    { label: 'Criacao / Envio', utc: message.timestamp },
    { label: 'Recebida no Dispositivo', utc: fm.receivedTimestampUtc },
    { label: 'Confirmacao Servidor', utc: fm.receiptServerTimestampUtc },
    { label: 'Leitura (Read Receipt)', utc: fm.readTimestampUtc },
    { label: 'Reproducao (Played)', utc: fm.playedTimestampUtc },
    { label: 'Edicao Registrada', utc: fm.editedTimestampUtc },
    { label: 'Apagamento / Revogacao', utc: fm.revokeTimestampUtc },
  ].filter((s) => Boolean(s.utc));

  return (
    <div className="space-y-3">
      <div className="rounded-xl bg-[#e9edef]/70 dark:bg-[#242626] px-3 py-2 text-[11.5px]">
        <div className="text-wa-textSecondary">Horario Local</div>
        <div className="mt-0.5 font-mono text-[11px] font-medium text-wa-textPrimary">
          {fm.timestampLocal || message.timestamp}
        </div>
      </div>

      <div className="relative pl-4 border-l border-wa-green/40 space-y-2.5">
        {steps.map((step) => (
          <div key={step.label} className="relative">
            <span className="absolute -left-[20px] top-1 flex h-2 w-2 rounded-full bg-wa-green" />
            <div className="text-[11.5px] font-medium text-wa-textPrimary">{step.label}</div>
            <div className="flex items-center gap-1 font-mono text-[10.5px] text-wa-textSecondary">
              <Clock className="h-3 w-3 shrink-0" />
              <span>{step.utc}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
