import { create } from 'zustand';
import {
  ConversationFilter,
  DatabaseMetadata,
  EvidenceTab,
  ForensicBundle,
  ForensicChat,
  ForensicMessage,
  ThemeMode,
  ToastNotification,
} from '../types/forensic';
import {
  CaseProgress,
  GlobalSearchHit,
  TranscribeProgress,
  decryptCrypt15Api,
  fetchActiveCaseApi,
  fetchBackendHealth,
  fetchCaseProgressApi,
  fetchChatMessagesApi,
  fetchTranscribeProgressApi,
  openBackendCaseApi,
  saveTranscriptionReviewApi,
  transcribeAudioApi,
  transcribeChatAudiosApi,
  verifyMediaApi,
} from '../services/forensicApi';
import { DEMO_FORENSIC_BUNDLE, normalizeImportedBundle } from '../utils/demoDataset';

function normalizeMediaKey(raw: string): string {
  return raw
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
    .toLowerCase();
}

function revokeUrlMap(map: Record<string, string>) {
  const unique = new Set(Object.values(map));
  unique.forEach((url) => {
    if (url.startsWith('blob:')) {
      URL.revokeObjectURL(url);
    }
  });
}

interface ForensicStoreState {
  databaseMetadata?: DatabaseMetadata;
  chats: ForensicChat[];
  activeChatKey: string | null;
  selectedMessageId: string | null;
  searchQuery: string;
  inChatSearchQuery: string;
  conversationFilter: ConversationFilter;
  evidenceTab: EvidenceTab;
  showInlineMetadata: boolean;
  theme: ThemeMode;
  sidebarOpen: boolean;
  evidencePanelOpen: boolean;
  lightboxSrc: string | null;
  isDemoData: boolean;
  mediaUrlMap: Record<string, string>;
  localMediaFolderName: string | null;
  localMediaFileCount: number;
  backendConnected: boolean;
  backendEvidenceRoot: string | null;
  caseModalOpen: boolean;
  loadingChatKey: string | null;
  loadingOlderChatKey: string | null;
  caseProgress: CaseProgress;
  transcribeProgress: TranscribeProgress;
  whisperModel: string;
  transcribingMessageIds: Record<string, boolean>;
  toast: ToastNotification | null;

  setActiveChatKey: (key: string) => void;
  setSelectedMessageId: (id: string | null) => void;
  setSearchQuery: (q: string) => void;
  setInChatSearchQuery: (q: string) => void;
  setConversationFilter: (filter: ConversationFilter) => void;
  setEvidenceTab: (tab: EvidenceTab) => void;
  toggleInlineMetadata: () => void;
  toggleTheme: () => void;
  setSidebarOpen: (open: boolean) => void;
  setEvidencePanelOpen: (open: boolean) => void;
  setLightboxSrc: (src: string | null) => void;
  setCaseModalOpen: (open: boolean) => void;
  showToast: (kind: ToastNotification['kind'], title: string, detail?: string) => void;
  clearToast: () => void;
  importJsonBundle: (raw: unknown) => void;
  resetDemoBundle: () => void;
  initBackend: () => Promise<void>;
  openBackendCase: (payload: { dbPath: string; waDbPath?: string; mediaRootPath?: string }) => Promise<void>;
  decryptAndOpenCrypt15: (payload: {
    encryptedPath: string;
    keyInput: string;
    waDbPath?: string;
    mediaRootPath?: string;
  }) => Promise<void>;
  loadChatMessages: (key: string) => Promise<void>;
  loadOlderChatMessages: (key: string) => Promise<void>;
  jumpToGlobalSearchHit: (hit: GlobalSearchHit) => Promise<void>;
  verifyMessageMediaHash: (chatKey: string, messageId: string) => Promise<void>;
  setWhisperModel: (model: string) => void;
  transcribeSingleMessageAudio: (chatKey: string, messageId: string, force?: boolean) => Promise<void>;
  transcribeActiveChatAudios: (modelOverride?: string) => Promise<void>;
  saveTranscriptionReview: (payload: {
    audioSha256Hex: string;
    reviewedText: string;
    reviewedBy?: string;
    reviewNotes?: string;
  }) => Promise<void>;
  linkLocalMediaFiles: (files: FileList) => void;
  clearLocalMediaFiles: () => void;
  resolveMediaUrl: (filename?: string, fileUri?: string) => string | undefined;
  resolveAvatarUrl: (jidKey: string, existingAvatarUrl?: string) => string | undefined;

  getActiveChat: () => ForensicChat | undefined;
  getSelectedMessage: () => ForensicMessage | undefined;
}

export const useForensicStore = create<ForensicStoreState>((set, get) => ({
  databaseMetadata: DEMO_FORENSIC_BUNDLE.databaseMetadata,
  chats: DEMO_FORENSIC_BUNDLE.chats,
  activeChatKey: DEMO_FORENSIC_BUNDLE.chats[0]?.key ?? null,
  selectedMessageId: DEMO_FORENSIC_BUNDLE.chats[0]?.messages[1]?.id ?? null,
  searchQuery: '',
  inChatSearchQuery: '',
  conversationFilter: 'all',
  evidenceTab: 'metadata',
  showInlineMetadata: false,
  theme: 'dark',
  sidebarOpen: true,
  evidencePanelOpen: true,
  lightboxSrc: null,
  isDemoData: true,
  mediaUrlMap: {},
  localMediaFolderName: null,
  localMediaFileCount: 0,
  backendConnected: false,
  backendEvidenceRoot: null,
  caseModalOpen: false,
  loadingChatKey: null,
  loadingOlderChatKey: null,
  caseProgress: { active: false, percent: 0, stage: '', detail: '' },
  transcribeProgress: {
    active: false,
    percent: 0,
    current: 0,
    total: 0,
    currentFile: '',
    doneCount: 0,
    skippedCached: 0,
    errorCount: 0,
  },
  whisperModel: 'small',
  transcribingMessageIds: {},
  toast: null,

  setWhisperModel: (model) => set({ whisperModel: model }),

  showToast: (kind, title, detail) => {
    const id = Date.now();
    set({ toast: { id, kind, title, detail } });
    window.setTimeout(() => {
      if (get().toast?.id === id) {
        set({ toast: null });
      }
    }, 5500);
  },
  clearToast: () => set({ toast: null }),

  setActiveChatKey: (key) => {
    set((state) => {
      const chat = state.chats.find((c) => c.key === key);
      const lastMsg = chat?.messages[chat.messages.length - 1];
      return {
        activeChatKey: key,
        selectedMessageId: lastMsg?.id ?? null,
        inChatSearchQuery: '',
      };
    });
    const state = get();
    const target = state.chats.find((c) => c.key === key);
    if (state.backendConnected && !state.isDemoData && target && !target.messagesLoaded) {
      void get().loadChatMessages(key);
    }
  },
  setSelectedMessageId: (id) => {
    set({ selectedMessageId: id, evidencePanelOpen: true });
    const state = get();
    if (id && state.backendConnected && !state.isDemoData && state.activeChatKey) {
      void get().verifyMessageMediaHash(state.activeChatKey, id);
    }
  },
  setSearchQuery: (q) => set({ searchQuery: q }),
  setInChatSearchQuery: (q) => set({ inChatSearchQuery: q }),
  setConversationFilter: (filter) => set({ conversationFilter: filter }),
  setEvidenceTab: (tab) => set({ evidenceTab: tab }),
  toggleInlineMetadata: () =>
    set((state) => ({ showInlineMetadata: !state.showInlineMetadata })),
  toggleTheme: () =>
    set((state) => ({ theme: state.theme === 'light' ? 'dark' : 'light' })),
  setSidebarOpen: (open) => set({ sidebarOpen: open }),
  setEvidencePanelOpen: (open) => set({ evidencePanelOpen: open }),
  setLightboxSrc: (src) => set({ lightboxSrc: src }),
  setCaseModalOpen: (open) => set({ caseModalOpen: open }),

  initBackend: async () => {
    const health = await fetchBackendHealth();
    if (!health) {
      set({ backendConnected: false });
      return;
    }
    set({
      backendConnected: true,
      backendEvidenceRoot: health.evidenceRoot,
    });
    if (health.hasActiveCase) {
      try {
        const data = await fetchActiveCaseApi();
        const firstKey = data.chats[0]?.key ?? null;
        set({
          databaseMetadata: data.databaseMetadata,
          chats: data.chats,
          activeChatKey: firstKey,
          selectedMessageId: null,
          isDemoData: false,
        });
        if (firstKey) {
          await get().loadChatMessages(firstKey);
        }
      } catch {
        // Keep demo until user opens a case
      }
    }
  },

  openBackendCase: async (payload) => {
    set({
      caseProgress: {
        active: true,
        percent: 5,
        stage: 'Conectando ao motor forense',
        detail: `Abrindo ${payload.dbPath}...`,
      },
    });
    const timer = window.setInterval(async () => {
      const p = await fetchCaseProgressApi();
      if (p && p.active) {
        set({ caseProgress: p });
      }
    }, 250);
    try {
      const data = await openBackendCaseApi(payload);
      window.clearInterval(timer);
      const firstKey = data.chats[0]?.key ?? null;
      set({
        databaseMetadata: data.databaseMetadata,
        chats: data.chats,
        activeChatKey: firstKey,
        selectedMessageId: null,
        searchQuery: '',
        inChatSearchQuery: '',
        isDemoData: false,
        caseProgress: {
          active: false,
          percent: 100,
          stage: 'Caso aberto',
          detail: `${data.chats.length} conversas carregadas`,
        },
      });
      get().showToast(
        'success',
        `Caso carregado com sucesso (${data.chats.length} conversas)`,
        `SHA-256: ${data.databaseMetadata.sha256.slice(0, 16)}... • Modo somente-leitura`,
      );
      if (firstKey) {
        await get().loadChatMessages(firstKey);
      }
    } catch (err) {
      window.clearInterval(timer);
      const msg = err instanceof Error ? err.message : 'Erro ao abrir caso.';
      set({
        caseProgress: { active: false, percent: 0, stage: 'Erro', detail: '', error: msg },
      });
      get().showToast('error', 'Erro ao abrir evidencia', msg);
      throw err;
    }
  },

  decryptAndOpenCrypt15: async (payload) => {
    set({
      caseProgress: {
        active: true,
        percent: 8,
        stage: 'Descriptografando .crypt15',
        detail: 'Derivando chave HKDF-SHA256 e decifrando AES-256-GCM...',
      },
    });
    const timer = window.setInterval(async () => {
      const p = await fetchCaseProgressApi();
      if (p && p.active) {
        set({ caseProgress: p });
      }
    }, 250);
    try {
      const res = await decryptCrypt15Api({ ...payload, autoOpen: true });
      window.clearInterval(timer);
      if (res.case) {
        const firstKey = res.case.chats[0]?.key ?? null;
        set({
          databaseMetadata: res.case.databaseMetadata,
          chats: res.case.chats,
          activeChatKey: firstKey,
          selectedMessageId: null,
          searchQuery: '',
          inChatSearchQuery: '',
          isDemoData: false,
          caseProgress: {
            active: false,
            percent: 100,
            stage: 'Descriptografia concluida',
            detail: `${res.case.chats.length} conversas abertas`,
          },
        });
        get().showToast(
          'success',
          `.crypt15 descriptografado e aberto (${res.case.chats.length} conversas)`,
          'Arquivo derivado gravado em /workspace/decrypted; evidencia original intacta.',
        );
        if (firstKey) {
          await get().loadChatMessages(firstKey);
        }
      }
    } catch (err) {
      window.clearInterval(timer);
      const msg = err instanceof Error ? err.message : 'Falha na descriptografia .crypt15.';
      set({
        caseProgress: { active: false, percent: 0, stage: 'Erro', detail: '', error: msg },
      });
      get().showToast('error', 'Erro ao descriptografar .crypt15', msg);
      throw err;
    }
  },

  loadChatMessages: async (key) => {
    set({ loadingChatKey: key });
    try {
      const res = await fetchChatMessagesApi(key, 500, 0, true);
      const lastMsg = res.messages[res.messages.length - 1];
      set((state) => ({
        loadingChatKey: state.loadingChatKey === key ? null : state.loadingChatKey,
        chats: state.chats.map((c) =>
          c.key === key
            ? {
                ...c,
                chatRowIds: res.chat?.chatRowIds ?? c.chatRowIds,
                conversationSha256Hex:
                  res.conversationSha256Hex ?? res.chat?.conversationSha256Hex ?? c.conversationSha256Hex,
                messages: res.messages,
                messagesLoaded: true,
                totalMessages: res.totalMessages,
                hasMoreMessages: res.hasMore,
              }
            : c,
        ),
        selectedMessageId:
          state.activeChatKey === key ? (lastMsg?.id ?? null) : state.selectedMessageId,
      }));
    } catch (err) {
      set((state) => ({
        loadingChatKey: state.loadingChatKey === key ? null : state.loadingChatKey,
      }));
      get().showToast(
        'error',
        'Erro ao carregar mensagens',
        err instanceof Error ? err.message : undefined,
      );
    }
  },

  loadOlderChatMessages: async (key) => {
    const chat = get().chats.find((c) => c.key === key);
    if (!chat || get().loadingOlderChatKey === key) return;
    set({ loadingOlderChatKey: key });
    try {
      const res = await fetchChatMessagesApi(key, 500, chat.messages.length, true);
      set((state) => ({
        loadingOlderChatKey: state.loadingOlderChatKey === key ? null : state.loadingOlderChatKey,
        chats: state.chats.map((c) => {
          if (c.key !== key) return c;
          const existingIds = new Set(c.messages.map((m) => m.id));
          const older = res.messages.filter((m) => !existingIds.has(m.id));
          const merged = [...older, ...c.messages];
          return {
            ...c,
            messages: merged,
            totalMessages: res.totalMessages,
            hasMoreMessages: merged.length < res.totalMessages && older.length > 0,
          };
        }),
      }));
    } catch {
      set((state) => ({
        loadingOlderChatKey: state.loadingOlderChatKey === key ? null : state.loadingOlderChatKey,
      }));
    }
  },

  jumpToGlobalSearchHit: async (hit) => {
    const state = get();
    set({
      activeChatKey: hit.chatKey,
      inChatSearchQuery: '',
      evidencePanelOpen: true,
    });

    const existingChat = state.chats.find((c) => c.key === hit.chatKey);
    const alreadyLoaded = existingChat?.messages.find(
      (m) => m.id === hit.messageId || m.forensicMetadata.rowId === hit.rowId,
    );

    if (alreadyLoaded) {
      set({ selectedMessageId: alreadyLoaded.id });
      if (state.backendConnected && !state.isDemoData) {
        void get().verifyMessageMediaHash(hit.chatKey, alreadyLoaded.id);
      }
      return;
    }

    if (!state.backendConnected || state.isDemoData) {
      return;
    }

    set({ loadingChatKey: hit.chatKey });
    try {
      const res = await fetchChatMessagesApi(hit.chatKey, 500, 0, false, hit.rowId);
      const targetMsg =
        res.messages.find(
          (m) => m.id === hit.messageId || m.forensicMetadata.rowId === hit.rowId,
        ) ?? res.messages[res.messages.length - 1];

      set((s) => ({
        loadingChatKey: s.loadingChatKey === hit.chatKey ? null : s.loadingChatKey,
        chats: s.chats.map((c) =>
          c.key === hit.chatKey
            ? {
                ...c,
                chatRowIds: res.chat?.chatRowIds ?? c.chatRowIds,
                conversationSha256Hex:
                  res.conversationSha256Hex ?? res.chat?.conversationSha256Hex ?? c.conversationSha256Hex,
                messages: res.messages,
                messagesLoaded: true,
                totalMessages: res.totalMessages,
                hasMoreMessages: res.hasMore,
              }
            : c,
        ),
        selectedMessageId: targetMsg?.id ?? null,
      }));
      if (targetMsg) {
        void get().verifyMessageMediaHash(hit.chatKey, targetMsg.id);
      }
    } catch (err) {
      set((s) => ({
        loadingChatKey: s.loadingChatKey === hit.chatKey ? null : s.loadingChatKey,
      }));
      get().showToast(
        'error',
        'Erro ao abrir mensagem localizada',
        err instanceof Error ? err.message : undefined,
      );
    }
  },

  verifyMessageMediaHash: async (chatKey, messageId) => {
    const chat = get().chats.find((c) => c.key === chatKey);
    const msg = chat?.messages.find((m) => m.id === messageId);
    if (!msg || !msg.filename) return;
    const status = msg.forensicMetadata.diskMediaStatus;
    if (
      status === 'AUSENTE EM DISCO' ||
      (msg.forensicMetadata.mediaDiskSha256Hex &&
        (status === 'SHA-256 OK' || status === 'HASH DIVERGENTE'))
    ) {
      return;
    }
    try {
      const res = await verifyMediaApi(
        msg.filename,
        msg.forensicMetadata.mediaFileHashSha256Base64 || '',
      );
      set((state) => ({
        chats: state.chats.map((c) =>
          c.key !== chatKey
            ? c
            : {
                ...c,
                messages: c.messages.map((m) =>
                  m.id !== messageId
                    ? m
                    : {
                        ...m,
                        forensicMetadata: {
                          ...m.forensicMetadata,
                          diskMediaStatus: res.diskMediaStatus,
                          resolvedDiskPath: res.resolvedDiskPath || m.forensicMetadata.resolvedDiskPath,
                          mediaDiskSha256Base64:
                            res.actualSha256Base64 || m.forensicMetadata.mediaDiskSha256Base64,
                          mediaDiskSha256Hex:
                            res.actualSha256Hex || m.forensicMetadata.mediaDiskSha256Hex,
                          mediaFileHashSha256Hex:
                            res.expectedSha256Hex || m.forensicMetadata.mediaFileHashSha256Hex,
                        },
                      },
                ),
              },
        ),
      }));
    } catch {
      // Non-blocking verification
    }
  },

  transcribeSingleMessageAudio: async (chatKey, messageId, force = false) => {
    const state = get();
    const chat = state.chats.find((c) => c.key === chatKey);
    const msg = chat?.messages.find((m) => m.id === messageId);
    if (!msg || !msg.filename) return;
    if (state.transcribingMessageIds[messageId]) return;

    set((s) => ({
      transcribingMessageIds: { ...s.transcribingMessageIds, [messageId]: true },
    }));
    state.showToast(
      'info',
      `Transcrevendo audio offline (${state.whisperModel})...`,
      '100% local (CPU int8 + Silero VAD). Na 1a execucao o modelo e baixado para /workspace/models.',
    );

    try {
      const res = await transcribeAudioApi({
        path: msg.filename,
        model: state.whisperModel,
        language: 'pt',
        force,
      });
      const rec = res.transcription;
      set((s) => {
        const nextFlags = { ...s.transcribingMessageIds };
        delete nextFlags[messageId];
        return {
          transcribingMessageIds: nextFlags,
          chats: s.chats.map((c) => ({
            ...c,
            messages: c.messages.map((m) =>
              m.filename === msg.filename
                ? {
                    ...m,
                    forensicMetadata: {
                      ...m.forensicMetadata,
                      aiTranscription: rec,
                    },
                  }
                : m,
            ),
          })),
        };
      });
      get().showToast(
        'success',
        res.cached ? 'Transcricao recuperada do cache SHA-256' : 'Audio transcrito com sucesso',
        `Modelo: ${rec.modelName} • Confianca: ${rec.confidenceLevel}`,
      );
    } catch (err) {
      set((s) => {
        const nextFlags = { ...s.transcribingMessageIds };
        delete nextFlags[messageId];
        return { transcribingMessageIds: nextFlags };
      });
      get().showToast(
        'error',
        'Erro na transcricao offline',
        err instanceof Error ? err.message : 'Erro desconhecido.',
      );
    }
  },

  transcribeActiveChatAudios: async (modelOverride) => {
    const state = get();
    const chatKey = state.activeChatKey;
    if (!chatKey || !state.backendConnected || state.isDemoData) return;
    const chosenModel = modelOverride || state.whisperModel;
    if (modelOverride) set({ whisperModel: modelOverride });

    set({
      transcribeProgress: {
        active: true,
        percent: 5,
        current: 0,
        total: 0,
        currentFile: 'Preparando motor faster-whisper (CPU int8)...',
        doneCount: 0,
        skippedCached: 0,
        errorCount: 0,
      },
    });
    state.showToast(
      'info',
      `Transcrevendo audios da conversa (${chosenModel})...`,
      'Processamento 100% local em CPU int8. Acompanhe o progresso na barra superior.',
    );

    const timer = window.setInterval(async () => {
      const p = await fetchTranscribeProgressApi();
      if (p && p.active) {
        set({ transcribeProgress: p });
      }
    }, 350);

    try {
      const res = await transcribeChatAudiosApi(chatKey, {
        model: chosenModel,
        language: 'pt',
      });
      window.clearInterval(timer);
      const map = res.transcriptionsByMessageId || {};
      set((s) => ({
        transcribeProgress: {
          active: false,
          percent: 100,
          current: res.totalAudios,
          total: res.totalAudios,
          currentFile: '',
          doneCount: res.transcribedNow,
          skippedCached: res.fromCache,
          errorCount: res.errorCount,
        },
        chats: s.chats.map((c) =>
          c.key !== chatKey
            ? c
            : {
                ...c,
                messages: c.messages.map((m) =>
                  map[m.id]
                    ? {
                        ...m,
                        forensicMetadata: {
                          ...m.forensicMetadata,
                          aiTranscription: map[m.id],
                        },
                      }
                    : m,
                ),
              },
        ),
      }));
      get().showToast(
        res.errorCount > 0 && res.transcribedNow === 0 && res.fromCache === 0 ? 'error' : 'success',
        `Transcricao concluida: ${res.transcribedNow} novos, ${res.fromCache} em cache`,
        res.errorCount > 0
          ? `${res.errorCount} audios indisponiveis/com erro.`
          : `Total de ${res.totalAudios} audios processados em modo offline.`,
      );
    } catch (err) {
      window.clearInterval(timer);
      set((s) => ({
        transcribeProgress: { ...s.transcribeProgress, active: false },
      }));
      get().showToast(
        'error',
        'Falha na transcricao em lote',
        err instanceof Error ? err.message : 'Erro desconhecido.',
      );
    }
  },

  saveTranscriptionReview: async (payload) => {
    try {
      const res = await saveTranscriptionReviewApi(payload);
      const updated = res.transcription;
      set((s) => ({
        chats: s.chats.map((c) => ({
          ...c,
          messages: c.messages.map((m) =>
            m.forensicMetadata.aiTranscription?.audioSha256Hex === updated.audioSha256Hex
              ? {
                  ...m,
                  forensicMetadata: {
                    ...m.forensicMetadata,
                    aiTranscription: updated,
                  },
                }
              : m,
          ),
        })),
      }));
      get().showToast(
        'success',
        'Revisao pericial registrada (Human-in-the-Loop)',
        `Validado por ${updated.reviewedBy || 'Perito'}. Texto bruto IA preservado na auditoria.`,
      );
    } catch (err) {
      get().showToast(
        'error',
        'Erro ao salvar revisao pericial',
        err instanceof Error ? err.message : 'Erro desconhecido.',
      );
    }
  },

  importJsonBundle: (raw) => {
    const bundle: ForensicBundle = normalizeImportedBundle(raw);
    const firstChat = bundle.chats[0];
    set({
      databaseMetadata: bundle.databaseMetadata,
      chats: bundle.chats,
      activeChatKey: firstChat?.key ?? null,
      selectedMessageId: firstChat?.messages[0]?.id ?? null,
      searchQuery: '',
      inChatSearchQuery: '',
      isDemoData: false,
    });
  },

  resetDemoBundle: () =>
    set({
      databaseMetadata: DEMO_FORENSIC_BUNDLE.databaseMetadata,
      chats: DEMO_FORENSIC_BUNDLE.chats,
      activeChatKey: DEMO_FORENSIC_BUNDLE.chats[0]?.key ?? null,
      selectedMessageId: DEMO_FORENSIC_BUNDLE.chats[0]?.messages[0]?.id ?? null,
      isDemoData: true,
    }),

  linkLocalMediaFiles: (files) => {
    const prevMap = get().mediaUrlMap;
    revokeUrlMap(prevMap);

    const nextMap: Record<string, string> = {};
    const fileArray = Array.from(files);
    if (fileArray.length === 0) {
      set({ mediaUrlMap: {}, localMediaFolderName: null, localMediaFileCount: 0 });
      return;
    }

    const firstRel = (fileArray[0] as File & { webkitRelativePath?: string }).webkitRelativePath || '';
    const folderName = firstRel.includes('/') ? firstRel.split('/')[0] : 'Pasta de Midias';

    for (const file of fileArray) {
      const relRaw = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      const rel = normalizeMediaKey(relRaw);
      const url = URL.createObjectURL(file);

      nextMap[rel] = url;

      const firstSlash = rel.indexOf('/');
      if (firstSlash >= 0) {
        const withoutRoot = rel.slice(firstSlash + 1);
        if (withoutRoot) {
          nextMap[withoutRoot] = url;
          if (!withoutRoot.startsWith('media/')) {
            nextMap[`media/${withoutRoot}`] = url;
          }
        }
      }

      const mediaIdx = rel.indexOf('media/');
      if (mediaIdx >= 0) {
        nextMap[rel.slice(mediaIdx)] = url;
      }

      const base = rel.split('/').pop();
      if (base && !nextMap[`__base__/${base}`]) {
        nextMap[`__base__/${base}`] = url;
      }
    }

    set({
      mediaUrlMap: nextMap,
      localMediaFolderName: folderName,
      localMediaFileCount: fileArray.length,
    });
  },

  clearLocalMediaFiles: () => {
    revokeUrlMap(get().mediaUrlMap);
    set({
      mediaUrlMap: {},
      localMediaFolderName: null,
      localMediaFileCount: 0,
    });
  },

  resolveMediaUrl: (filename, fileUri) => {
    const map = get().mediaUrlMap;

    if (filename) {
      const norm = normalizeMediaKey(filename);
      if (map[norm]) return map[norm];
      if (norm.startsWith('media/') && map[norm.slice(6)]) {
        return map[norm.slice(6)];
      }
      const base = norm.split('/').pop();
      if (base && map[`__base__/${base}`]) {
        return map[`__base__/${base}`];
      }
    }

    if (fileUri) {
      try {
        const decoded = decodeURIComponent(fileUri);
        const base = normalizeMediaKey(decoded).split('/').pop();
        if (base && map[`__base__/${base}`]) {
          return map[`__base__/${base}`];
        }
      } catch {
        // Ignore malformed URI
      }

      const isBrowserSafeUri =
        fileUri.startsWith('/api/') ||
        fileUri.startsWith('blob:') ||
        fileUri.startsWith('data:') ||
        fileUri.startsWith('http://') ||
        fileUri.startsWith('https://') ||
        (typeof window !== 'undefined' && window.location.protocol === 'file:');

      if (isBrowserSafeUri) {
        return fileUri;
      }
    }

    return undefined;
  },

  resolveAvatarUrl: (jidKey, existingAvatarUrl) => {
    if (existingAvatarUrl) return existingAvatarUrl;
    const map = get().mediaUrlMap;
    if (!jidKey || Object.keys(map).length === 0) return undefined;

    const lowerJid = jidKey.toLowerCase();
    const userPart = lowerJid.includes('@') ? lowerJid.split('@')[0] : lowerJid;
    const names = userPart && userPart !== lowerJid ? [lowerJid, userPart] : [lowerJid];
    const exts = ['.jpg', '.jpeg', '.png', '.webp', '.j'];
    const prefixes = [
      'whatsapp profile photos/',
      'media/whatsapp profile photos/',
      'avatars/',
      'files/avatars/',
      'databases/avatars/',
      '__base__/',
    ];

    for (const prefix of prefixes) {
      for (const name of names) {
        for (const ext of exts) {
          const candidate = map[`${prefix}${name}${ext}`];
          if (candidate) return candidate;
        }
      }
    }

    return undefined;
  },

  getActiveChat: () => {
    const { chats, activeChatKey } = get();
    return chats.find((c) => c.key === activeChatKey);
  },

  getSelectedMessage: () => {
    const chat = get().getActiveChat();
    if (!chat) return undefined;
    return chat.messages.find((m) => m.id === get().selectedMessageId);
  },
}));
