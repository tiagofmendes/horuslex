import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { AlertCircle, CheckCircle2, Info, Upload, X } from 'lucide-react';
import { useForensicStore } from '../stores/useForensicStore';
import { ChatArea } from '../components/chat/ChatArea';
import { CaseOpenModal } from '../components/evidence/CaseOpenModal';
import { EvidencePanel } from '../components/evidence/EvidencePanel';
import { Sidebar } from '../components/sidebar/Sidebar';

export const ThreeColumnLayout: React.FC = () => {
  const [isDraggingJson, setIsDraggingJson] = useState(false);
  const sidebarOpen = useForensicStore((s) => s.sidebarOpen);
  const evidencePanelOpen = useForensicStore((s) => s.evidencePanelOpen);
  const lightboxSrc = useForensicStore((s) => s.lightboxSrc);
  const setLightboxSrc = useForensicStore((s) => s.setLightboxSrc);
  const importJsonBundle = useForensicStore((s) => s.importJsonBundle);
  const initBackend = useForensicStore((s) => s.initBackend);
  const toast = useForensicStore((s) => s.toast);
  const clearToast = useForensicStore((s) => s.clearToast);
  const showToast = useForensicStore((s) => s.showToast);

  useEffect(() => {
    void initBackend();
  }, [initBackend]);

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    if (e.dataTransfer.types.includes('Files')) {
      e.preventDefault();
      if (!isDraggingJson) setIsDraggingJson(true);
    }
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    if (e.currentTarget.contains(e.relatedTarget as Node)) return;
    setIsDraggingJson(false);
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDraggingJson(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      importJsonBundle(JSON.parse(text));
      showToast('success', 'Arquivo JSON importado', file.name);
    } catch (err) {
      showToast(
        'error',
        'Erro ao importar JSON forense',
        err instanceof Error ? err.message : undefined,
      );
    }
  };

  return (
    <div
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className="relative flex h-screen w-screen flex-col overflow-hidden bg-wa-background text-wa-textPrimary"
    >
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {sidebarOpen && <Sidebar />}
        <ChatArea />
        <AnimatePresence initial={false}>
          {evidencePanelOpen && <EvidencePanel />}
        </AnimatePresence>
      </div>

      {/* Toast Notification (Sucesso / Erro / Progresso) */}
      <AnimatePresence>
        {toast && (
          <motion.div
            key={toast.id}
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 12 }}
            role="status"
            aria-live="polite"
            className={`fixed bottom-5 right-5 z-50 flex max-w-sm items-start gap-2.5 rounded-2xl px-4 py-3 shadow-2xl border ${
              toast.kind === 'success'
                ? 'border-wa-green/40 bg-[#103529] text-[#e9f9ef]'
                : toast.kind === 'error'
                  ? 'border-red-500/40 bg-[#3a1618] text-red-100'
                  : 'border-wa-border bg-[#242626] text-wa-textPrimary'
            }`}
          >
            {toast.kind === 'success' ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-wa-green" />
            ) : toast.kind === 'error' ? (
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
            ) : (
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-wa-green" />
            )}
            <div className="min-w-0 flex-1">
              <div className="text-xs font-semibold">{toast.title}</div>
              {toast.detail && (
                <div className="mt-0.5 text-[11px] opacity-85 break-words">{toast.detail}</div>
              )}
            </div>
            <button
              type="button"
              onClick={clearToast}
              aria-label="Fechar notificacao"
              className="rounded-full p-0.5 opacity-70 hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </motion.div>
        )}
      </AnimatePresence>

      {isDraggingJson && (
        <div
          aria-live="polite"
          className="fixed inset-0 z-50 flex flex-col items-center justify-center gap-3 border-4 border-dashed border-wa-green bg-wa-green/15 backdrop-blur-sm"
        >
          <div className="rounded-full bg-wa-green p-4 text-white shadow-lg">
            <Upload className="h-8 w-8" />
          </div>
          <p className="rounded-lg bg-wa-panel/95 px-4 py-2 text-sm font-semibold text-wa-textPrimary shadow">
            Solte o arquivo .json forense para carregar as conversas no navegador
          </p>
        </div>
      )}

      <CaseOpenModal />

      {lightboxSrc && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Visualizacao ampliada da imagem"
          onClick={() => setLightboxSrc(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/90 p-6 cursor-zoom-out"
        >
          <button
            type="button"
            onClick={() => setLightboxSrc(null)}
            aria-label="Fechar visualizacao ampliada"
            className="absolute right-5 top-5 rounded-full bg-white/15 p-2 text-white hover:bg-white/25"
          >
            <X className="h-5 w-5" />
          </button>
          <img
            src={lightboxSrc}
            alt="Midia ampliada"
            className="max-h-[90vh] max-w-[92vw] rounded-lg shadow-2xl"
          />
        </div>
      )}
    </div>
  );
};
