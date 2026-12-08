import React from 'react';
import { motion } from 'framer-motion';
import { Clock, FileCode2, Shield, X } from 'lucide-react';
import { useForensicStore } from '../../stores/useForensicStore';
import { MetadataPanel } from './MetadataPanel';
import { PropertiesPanel } from './PropertiesPanel';
import { TimelinePanel } from './TimelinePanel';

interface ForensicSectionProps {
  title: string;
  icon: React.ReactNode;
  children: React.ReactNode;
}

const ForensicSection: React.FC<ForensicSectionProps> = ({ title, icon, children }) => (
  <section className="rounded-2xl bg-[#f5f6f6] dark:bg-[#1d1f1f] p-3.5">
    <div className="mb-2.5 flex items-center gap-2">
      <span className="text-wa-green">{icon}</span>
      <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-wa-textSecondary">
        {title}
      </h3>
    </div>
    {children}
  </section>
);

export const EvidencePanel: React.FC = () => {
  const {
    databaseMetadata,
    setEvidencePanelOpen,
    getActiveChat,
    getSelectedMessage,
  } = useForensicStore();

  const activeChat = getActiveChat();
  const selectedMessage = getSelectedMessage();

  return (
    <motion.aside
      initial={{ opacity: 0, x: 12 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: 12 }}
      transition={{ duration: 0.18 }}
      aria-label="Painel Forense de Evidencias"
      className="flex h-full w-full md:w-[348px] shrink-0 flex-col border-l border-wa-border/60 bg-wa-panel"
    >
      <header className="flex h-[58px] shrink-0 items-center justify-between bg-wa-panel px-4">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold text-wa-textPrimary">Dados Forenses</h2>
          <p className="truncate font-mono text-[11px] text-wa-textSecondary">
            {selectedMessage
              ? `RowID #${selectedMessage.forensicMetadata.rowId}`
              : 'Inspetor da conversa'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => setEvidencePanelOpen(false)}
          aria-label="Fechar painel forense"
          className="rounded-full p-2 text-wa-textSecondary hover:bg-black/5 dark:hover:bg-white/10"
        >
          <X className="h-4 w-4" />
        </button>
      </header>

      <div className="flex-1 overflow-y-auto px-3.5 pb-4 space-y-3">
        {selectedMessage ? (
          <>
            <ForensicSection
              title="Metadados"
              icon={<FileCode2 className="h-3.5 w-3.5" />}
            >
              <MetadataPanel message={selectedMessage} />
            </ForensicSection>

            <ForensicSection
              title="Linha Temporal (UTC)"
              icon={<Clock className="h-3.5 w-3.5" />}
            >
              <TimelinePanel message={selectedMessage} />
            </ForensicSection>

            <ForensicSection
              title="Participante, Midia & Custodia"
              icon={<Shield className="h-3.5 w-3.5" />}
            >
              <PropertiesPanel
                chat={activeChat}
                message={selectedMessage}
                databaseMetadata={databaseMetadata}
              />
            </ForensicSection>
          </>
        ) : (
          <>
            <div className="rounded-2xl bg-[#f5f6f6] dark:bg-[#1d1f1f] p-3.5 text-xs text-wa-textSecondary">
              Clique em qualquer mensagem a esquerda para inspecionar seus metadados, linha temporal
              UTC e verificacao SHA-256.
            </div>

            <ForensicSection
              title="Participante & Custodia"
              icon={<Shield className="h-3.5 w-3.5" />}
            >
              <PropertiesPanel chat={activeChat} databaseMetadata={databaseMetadata} />
            </ForensicSection>
          </>
        )}
      </div>
    </motion.aside>
  );
};
