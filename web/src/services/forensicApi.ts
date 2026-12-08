import {
  AiTranscriptionRecord,
  DatabaseMetadata,
  ForensicChat,
  ForensicMessage,
} from '../types/forensic';

export interface BackendHealth {
  status: string;
  version: string;
  accessMode: string;
  evidenceRoot: string;
  hasActiveCase: boolean;
  activeDatabase?: DatabaseMetadata | null;
}

export interface BrowseEntry {
  name: string;
  relativePath: string;
  isDir: boolean;
  sizeBytes: number;
  ext: string;
}

export interface BrowseResponse {
  evidenceRoot: string;
  hostEvidenceDir?: string;
  currentPath: string;
  entries: BrowseEntry[];
  decryptedFiles: { name: string; path: string; sizeBytes: number }[];
}

export interface DiscoverResponse {
  evidenceRoot: string;
  hostEvidenceDir?: string;
  databases: { name: string; relativePath: string; sizeBytes: number }[];
  waDatabases: { name: string; relativePath: string; sizeBytes: number }[];
  encryptedFiles: { name: string; relativePath: string; sizeBytes: number }[];
  mediaDirs: { name: string; relativePath: string }[];
  workspaceFiles: { name: string; path: string; source: string; sizeBytes: number }[];
}

export async function discoverEvidenceApi(): Promise<DiscoverResponse> {
  const res = await fetch('/api/evidence/discover');
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Erro ao detectar arquivos na pasta de evidencias.');
  }
  return (await res.json()) as DiscoverResponse;
}

export async function uploadWorkspaceFileApi(file: File): Promise<{
  name: string;
  path: string;
  sizeBytes: number;
  ext: string;
}> {
  const form = new FormData();
  form.append('file', file);
  const res = await fetch('/api/evidence/upload', {
    method: 'POST',
    body: form,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha ao enviar arquivo para /workspace/uploads.');
  }
  return await res.json();
}

export interface CaseResponse {
  databaseMetadata: DatabaseMetadata;
  totalChats: number;
  chats: ForensicChat[];
}

export async function fetchBackendHealth(): Promise<BackendHealth | null> {
  try {
    const res = await fetch('/api/health');
    if (!res.ok) return null;
    return (await res.json()) as BackendHealth;
  } catch {
    return null;
  }
}

export async function browseEvidence(path = ''): Promise<BrowseResponse> {
  const qs = path ? `?path=${encodeURIComponent(path)}` : '';
  const res = await fetch(`/api/evidence/browse${qs}`);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Erro ao navegar na pasta de evidencias.');
  }
  return (await res.json()) as BrowseResponse;
}

export async function openBackendCaseApi(payload: {
  dbPath: string;
  waDbPath?: string;
  mediaRootPath?: string;
}): Promise<CaseResponse> {
  const res = await fetch('/api/case/open', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha ao abrir banco de dados.');
  }
  return (await res.json()) as CaseResponse;
}

export async function decryptCrypt15Api(payload: {
  encryptedPath: string;
  keyInput: string;
  outputFilename?: string;
  autoOpen?: boolean;
  waDbPath?: string;
  mediaRootPath?: string;
}): Promise<{ decryptionAudit: Record<string, unknown>; case: CaseResponse | null }> {
  const res = await fetch('/api/case/decrypt15', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha ao descriptografar .crypt15.');
  }
  return await res.json();
}

export async function fetchActiveCaseApi(): Promise<CaseResponse> {
  const res = await fetch('/api/case');
  if (!res.ok) {
    throw new Error('Nenhum caso ativo no backend.');
  }
  return (await res.json()) as CaseResponse;
}

export interface CaseProgress {
  active: boolean;
  percent: number;
  stage: string;
  detail: string;
  error?: string;
}

export async function fetchCaseProgressApi(): Promise<CaseProgress | null> {
  try {
    const res = await fetch('/api/case/progress');
    if (!res.ok) return null;
    return (await res.json()) as CaseProgress;
  } catch {
    return null;
  }
}

export async function fetchChatMessagesApi(
  chatKey: string,
  limit = 500,
  offset = 0,
  latest = true,
  aroundRowId?: number,
): Promise<{
  chat: ForensicChat;
  conversationSha256Hex?: string;
  count: number;
  totalMessages: number;
  hasMore: boolean;
  messages: ForensicMessage[];
}> {
  const aroundParam = aroundRowId !== undefined ? `&around_row_id=${aroundRowId}` : '';
  const res = await fetch(
    `/api/chats/${encodeURIComponent(chatKey)}/messages?limit=${limit}&offset=${offset}&latest=${latest ? 'true' : 'false'}${aroundParam}`,
  );
  if (!res.ok) {
    throw new Error('Falha ao carregar mensagens da conversa.');
  }
  return await res.json();
}

export interface GlobalSearchHit {
  rowId: number;
  messageId: string;
  chatKey: string;
  chatName: string;
  fromMe: boolean;
  timestampUtc: string;
  snippet: string;
}

export async function searchGlobalApi(
  query: string,
  limit = 50,
): Promise<{ query: string; count: number; results: GlobalSearchHit[] }> {
  const res = await fetch(
    `/api/search?q=${encodeURIComponent(query)}&limit=${limit}`,
  );
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha na busca global.');
  }
  return await res.json();
}

export async function verifyMediaApi(
  path: string,
  expectedHash = '',
): Promise<{
  diskMediaStatus: string;
  resolvedDiskPath: string;
  diskSizeBytes?: number;
  actualSha256Base64?: string;
  actualSha256Hex?: string;
  expectedSha256Hex?: string;
}> {
  const qs = `path=${encodeURIComponent(path)}&expected_hash=${encodeURIComponent(expectedHash)}`;
  const res = await fetch(`/api/media/verify?${qs}`);
  if (!res.ok) {
    throw new Error('Falha ao verificar hash da midia.');
  }
  return await res.json();
}

export interface ForensicMethodology {
  toolVersion: string;
  license: string;
  licenseUrl: string;
  openSourceNotice: string;
  testedCompatibility?: {
    upstreamOrigin: string;
    whatsappAndroidVersion: string;
    androidOsVersion: string;
    androidSecurityPatch: string;
    encryptionVersion: string;
    supportedSchemas: string;
  };
  standards: string[];
  runtimeEnvironment: {
    pythonVersion: string;
    sqliteVersion: string;
    sqliteAccessMode: string;
    containerIsolation: string;
  };
  chainOfCustodyVerification?: {
    databaseFilename?: string;
    initialSha256?: string;
    postExportSha256?: string;
    integrityPreserved?: boolean | null;
    md5?: string;
  };
  extractionAndProvenanceRules: {
    schemaDetection: string;
    identityProvenance: string;
    mediaIntegrity: string;
    mediaLinkingPolicy?: string;
    imageExportPolicy: string;
  };
  cryptographicAlgorithms: {
    hashes: string;
    messageRecordHash?: string;
    conversationChainHash?: string;
    crypt15Decryption: string;
  };
  asrOfflineMethodology: {
    engine: string;
    deterministicParameters: Record<string, unknown>;
    probativeRule: string;
  };
  reproducibilityCommands: string[];
}

export async function fetchMethodologyApi(): Promise<ForensicMethodology | null> {
  try {
    const res = await fetch('/api/methodology');
    if (!res.ok) return null;
    return (await res.json()) as ForensicMethodology;
  } catch {
    return null;
  }
}

export function getChatExportUrl(
  chatKey: string,
  format: 'pdf' | 'html' | 'json' | 'txt',
): string {
  return `/api/chats/${encodeURIComponent(chatKey)}/export/${format}`;
}

export function getReportDownloadUrl(format: 'html' | 'md' | 'json', fullHash = false): string {
  return `/api/report/${format}${fullHash ? '?fullHash=true' : ''}`;
}

export interface TranscribeProgress {
  active: boolean;
  percent: number;
  current: number;
  total: number;
  currentFile: string;
  doneCount: number;
  skippedCached: number;
  errorCount: number;
}

export async function fetchTranscribeProgressApi(): Promise<TranscribeProgress | null> {
  try {
    const res = await fetch('/api/transcribe/progress');
    if (!res.ok) return null;
    return (await res.json()) as TranscribeProgress;
  } catch {
    return null;
  }
}

export async function transcribeAudioApi(payload: {
  path: string;
  model?: string;
  language?: string;
  force?: boolean;
}): Promise<{ cached: boolean; transcription: AiTranscriptionRecord }> {
  const res = await fetch('/api/transcribe/audio', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha ao transcrever audio offline.');
  }
  return await res.json();
}

export async function transcribeChatAudiosApi(
  chatKey: string,
  payload: { model?: string; language?: string; force?: boolean },
): Promise<{
  chatKey: string;
  totalAudios: number;
  transcribedNow: number;
  fromCache: number;
  errorCount: number;
  errors: string[];
  transcriptionsByMessageId: Record<string, AiTranscriptionRecord>;
}> {
  const res = await fetch(`/api/chats/${encodeURIComponent(chatKey)}/transcribe`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha na transcricao em lote da conversa.');
  }
  return await res.json();
}

export async function saveTranscriptionReviewApi(payload: {
  audioSha256Hex: string;
  reviewedText: string;
  reviewedBy?: string;
  reviewNotes?: string;
}): Promise<{ transcription: AiTranscriptionRecord }> {
  const res = await fetch('/api/transcribe/review', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || 'Falha ao salvar revisao pericial.');
  }
  return await res.json();
}
