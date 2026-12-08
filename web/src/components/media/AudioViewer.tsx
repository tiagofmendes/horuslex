import React, { useRef, useState } from 'react';
import {
  CheckCircle2,
  Edit3,
  Loader2,
  Mic,
  Pause,
  Play,
  Sparkles,
} from 'lucide-react';
import { ForensicMessage } from '../../types/forensic';
import { useForensicStore } from '../../stores/useForensicStore';
import { formatClockDuration } from '../../utils/formatters';
import { MediaHashFooter } from './MediaHashFooter';

interface AudioViewerProps {
  message: ForensicMessage;
}

function fmtSec(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(m).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

export const AudioViewer: React.FC<AudioViewerProps> = ({ message }) => {
  const audioRef = useRef<HTMLAudioElement>(null);
  const [simulatedPlaying, setSimulatedPlaying] = useState(false);
  const [editingReview, setEditingReview] = useState(false);
  const [draftText, setDraftText] = useState('');
  const [draftBy, setDraftBy] = useState('');
  const [draftNotes, setDraftNotes] = useState('');
  const [savingReview, setSavingReview] = useState(false);

  const resolveMediaUrl = useForensicStore((s) => s.resolveMediaUrl);
  const backendConnected = useForensicStore((s) => s.backendConnected);
  const isDemoData = useForensicStore((s) => s.isDemoData);
  const activeChatKey = useForensicStore((s) => s.activeChatKey);
  const transcribing = useForensicStore((s) => Boolean(s.transcribingMessageIds[message.id]));
  const transcribeSingleMessageAudio = useForensicStore((s) => s.transcribeSingleMessageAudio);
  const saveTranscriptionReview = useForensicStore((s) => s.saveTranscriptionReview);
  useForensicStore((s) => s.localMediaFileCount);

  const audioUri = resolveMediaUrl(message.filename, message.forensicMetadata.fileUri);
  const ai = message.forensicMetadata.aiTranscription;
  const canTranscribe = backendConnected && !isDemoData && Boolean(message.filename && activeChatKey);

  const seekAndPlay = (sec: number) => {
    const el = audioRef.current;
    if (!el) return;
    el.currentTime = sec;
    void el.play().catch(() => {});
  };

  const openReviewEditor = () => {
    if (!ai) return;
    setDraftText(ai.reviewedText || ai.rawAiText || '');
    setDraftBy(ai.reviewedBy || '');
    setDraftNotes(ai.reviewNotes || '');
    setEditingReview(true);
  };

  const handleSaveReview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ai || !draftText.trim()) return;
    setSavingReview(true);
    try {
      await saveTranscriptionReview({
        audioSha256Hex: ai.audioSha256Hex,
        reviewedText: draftText.trim(),
        reviewedBy: draftBy.trim(),
        reviewNotes: draftNotes.trim(),
      });
      setEditingReview(false);
    } finally {
      setSavingReview(false);
    }
  };

  const confColor =
    ai?.confidenceLevel === 'ALTA'
      ? 'text-wa-green'
      : ai?.confidenceLevel === 'MEDIA'
        ? 'text-amber-400'
        : 'text-red-400';

  return (
    <div
      className="mb-1.5 rounded-xl bg-black/[0.08] dark:bg-black/25 px-3 py-2"
      onClick={(e) => e.stopPropagation()}
    >
      <div className="flex flex-wrap items-center gap-2">
        {audioUri ? (
          <audio
            ref={audioRef}
            controls
            preload="metadata"
            src={audioUri}
            className="h-9 max-w-[295px]"
          />
        ) : (
          <>
            <button
              type="button"
              onClick={() => setSimulatedPlaying((p) => !p)}
              aria-label={simulatedPlaying ? 'Pausar audio' : 'Reproduzir audio'}
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-wa-green text-[#111b21] shadow-sm hover:opacity-90"
            >
              {simulatedPlaying ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4 ml-0.5" />}
            </button>
            <div className="flex-1 min-w-[150px]">
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-wa-textSecondary/25">
                <div
                  className={`h-full rounded-full bg-wa-green transition-all ${
                    simulatedPlaying ? 'w-2/3' : 'w-1/4'
                  }`}
                />
              </div>
              <div className="mt-1 flex items-center justify-between text-[11px] text-wa-textSecondary">
                <span className="inline-flex items-center gap-1">
                  <Mic className="h-3 w-3 text-wa-green" /> Audio PTT
                </span>
                <span className="font-mono">{formatClockDuration(message.duration)}</span>
              </div>
            </div>
          </>
        )}

        {canTranscribe && !ai && (
          <button
            type="button"
            disabled={transcribing}
            onClick={() => activeChatKey && void transcribeSingleMessageAudio(activeChatKey, message.id)}
            title="Transcrever este audio 100% offline (faster-whisper CPU int8)"
            className="inline-flex items-center gap-1.5 rounded-full bg-black/10 dark:bg-[#2e2f2f] hover:dark:bg-[#383a3a] px-2.5 py-1 text-[11px] font-medium text-wa-textPrimary transition-colors disabled:opacity-50"
          >
            {transcribing ? (
              <Loader2 className="h-3 w-3 animate-spin text-wa-green" />
            ) : (
              <Sparkles className="h-3 w-3 text-wa-green" />
            )}
            <span>{transcribing ? 'Transcrevendo...' : 'Transcrever'}</span>
          </button>
        )}
      </div>

      {/* Transcricao Nativa vinda diretamente do banco msgstore.db */}
      {message.forensicMetadata.transcription && (
        <div className="mt-2 rounded-lg bg-black/15 px-2.5 py-1.5 text-xs text-wa-textPrimary">
          <span className="font-mono text-[10px] font-semibold uppercase text-wa-green">
            Nativa (msgstore.db):{' '}
          </span>
          <span>{message.forensicMetadata.transcription}</span>
        </div>
      )}

      {/* Transcricao Offline (IA Local / Revisada pelo Perito) */}
      {ai && (
        <div className="mt-2 rounded-lg bg-black/20 px-2.5 py-2 text-xs text-wa-textPrimary space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px]">
            <span className="inline-flex items-center gap-1 font-mono font-semibold">
              {ai.reviewStatus === 'REVIEWED_BY_EXAMINER' ? (
                <span className="inline-flex items-center gap-1 text-wa-green">
                  <CheckCircle2 className="h-3 w-3" />
                  Revisada ({ai.reviewedBy || 'Perito'})
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-wa-textSecondary">
                  <Sparkles className="h-3 w-3 text-wa-green" />
                  IA Local ({ai.modelName} • nao revisada)
                </span>
              )}
            </span>

            <div className="flex items-center gap-2">
              <span className={`font-mono ${confColor}`}>Conf: {ai.confidenceLevel}</span>
              {canTranscribe && !editingReview && (
                <button
                  type="button"
                  onClick={openReviewEditor}
                  className="inline-flex items-center gap-0.5 text-wa-textSecondary hover:text-wa-green transition-colors"
                >
                  <Edit3 className="h-3 w-3" />
                  <span>{ai.reviewStatus === 'REVIEWED_BY_EXAMINER' ? 'Editar' : 'Validar'}</span>
                </button>
              )}
            </div>
          </div>

          {!editingReview ? (
            ai.reviewStatus === 'REVIEWED_BY_EXAMINER' && ai.reviewedText ? (
              <p className="leading-relaxed text-wa-textPrimary">{ai.reviewedText}</p>
            ) : ai.segments && ai.segments.length > 0 ? (
              <div className="space-y-1">
                {ai.segments.map((seg) => (
                  <div key={seg.id} className="flex items-start gap-1.5 leading-snug">
                    <button
                      type="button"
                      onClick={() => seekAndPlay(seg.start)}
                      title={`Ouvir a partir de ${fmtSec(seg.start)}`}
                      className="mt-0.5 shrink-0 rounded bg-white/10 hover:bg-wa-green/25 px-1 py-0.5 font-mono text-[9.5px] text-wa-green transition-colors"
                    >
                      {fmtSec(seg.start)}
                    </button>
                    <span className={seg.lowConfidence ? 'text-amber-200/90' : 'text-wa-textPrimary'}>
                      {seg.text}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="leading-relaxed text-wa-textPrimary">{ai.rawAiText}</p>
            )
          ) : (
            <form onSubmit={handleSaveReview} className="space-y-2 pt-1">
              <textarea
                rows={3}
                value={draftText}
                onChange={(e) => setDraftText(e.target.value)}
                className="w-full rounded-lg bg-[#161717] px-2.5 py-1.5 text-xs text-wa-textPrimary outline-none ring-1 ring-wa-border focus:ring-wa-green"
              />
              <div className="grid grid-cols-2 gap-1.5">
                <input
                  type="text"
                  value={draftBy}
                  onChange={(e) => setDraftBy(e.target.value)}
                  placeholder="Perito / Matricula"
                  className="rounded-lg bg-[#161717] px-2 py-1 text-[11px] text-wa-textPrimary outline-none ring-1 ring-wa-border focus:ring-wa-green"
                />
                <input
                  type="text"
                  value={draftNotes}
                  onChange={(e) => setDraftNotes(e.target.value)}
                  placeholder="Nota (opcional)"
                  className="rounded-lg bg-[#161717] px-2 py-1 text-[11px] text-wa-textPrimary outline-none ring-1 ring-wa-border focus:ring-wa-green"
                />
              </div>
              <div className="flex items-center justify-end gap-1.5">
                <button
                  type="button"
                  onClick={() => setEditingReview(false)}
                  className="rounded-full px-2.5 py-1 text-[11px] text-wa-textSecondary hover:text-wa-textPrimary"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={savingReview}
                  className="rounded-full bg-wa-green px-3 py-1 text-[11px] font-semibold text-[#111b21] hover:opacity-90 disabled:opacity-50"
                >
                  {savingReview ? 'Salvando...' : 'Validar Audicao Pericial'}
                </button>
              </div>
            </form>
          )}
        </div>
      )}
      <MediaHashFooter message={message} />
    </div>
  );
};
