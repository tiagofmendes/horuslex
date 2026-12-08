export type ThemeMode = 'light' | 'dark';

export type ConversationFilter = 'all' | 'unread' | 'media' | 'alerts';

export type EvidenceTab = 'metadata' | 'timeline' | 'properties';

export type MessageKind =
  | 'text'
  | 'link'
  | 'image'
  | 'sticker'
  | 'audio'
  | 'video'
  | 'file'
  | 'contact'
  | 'location'
  | 'call'
  | 'system'
  | 'revoked'
  | 'poll';

export interface AiTranscriptionSegment {
  id: number;
  start: number;
  end: number;
  text: string;
  avgLogprob?: number;
  noSpeechProb?: number;
  lowConfidence?: boolean;
}

export interface AiTranscriptionRecord {
  audioSha256Hex: string;
  audioFilename: string;
  audioSizeBytes?: number;
  durationSeconds?: number;
  engine: string;
  modelName: string;
  device?: string;
  computeType?: string;
  parameters?: Record<string, unknown>;
  detectedLanguage?: string;
  languageProbability?: number;
  transcribedUtc: string;
  rawAiText: string;
  segments: AiTranscriptionSegment[];
  confidenceLevel: 'ALTA' | 'MEDIA' | 'BAIXA' | 'SEM FALA DETECTADA' | string;
  avgLogprob?: number;
  provenanceLabel: string;
  reviewStatus: 'UNREVIEWED_AI' | 'REVIEWED_BY_EXAMINER';
  reviewedText?: string | null;
  reviewedBy?: string | null;
  reviewedUtc?: string | null;
  reviewNotes?: string | null;
}

export interface ForensicMetadata {
  rowId: number;
  sortId: number;
  rawMessageType: number;
  status: number;
  starred: boolean;
  broadcast: boolean;
  forwardScore: number;
  messageSha256Hex?: string;
  messageHashAlgorithm?: string;
  receivedTimestampUtc?: string;
  receiptServerTimestampUtc?: string;
  readTimestampUtc?: string;
  playedTimestampUtc?: string;
  editedTimestampUtc?: string;
  revokeTimestampUtc?: string;
  ephemeralDuration?: number;
  viewOnceState?: number;
  senderLid?: string;
  mimeType?: string;
  mediaSize?: number;
  mediaFileHashSha256Base64?: string;
  mediaFileHashSha256Hex?: string;
  mediaDiskSha256Base64?: string;
  mediaDiskSha256Hex?: string;
  mediaEncHashBase64?: string;
  diskMediaStatus?: 'SHA-256 OK' | 'HASH DIVERGENTE' | 'PRESENTE' | 'AUSENTE EM DISCO' | string;
  resolvedDiskPath?: string;
  fileUri?: string;
  transcription?: string;
  aiTranscription?: AiTranscriptionRecord;
  originalKeyId?: string;
  revokedKeyId?: string;
  timestampLocal?: string;
}

export interface ForensicMessage {
  id: string;
  timestamp: string;
  fromMe: boolean;
  type: MessageKind;
  text?: string;
  caption?: string;
  link?: string;
  name?: string;
  filename?: string;
  image?: string;
  duration?: number;
  location?: string;
  remoteResource?: string;
  remoteResourceDisplayName?: string;
  quotedTimestamp?: string;
  quotedMessageId?: string;
  reactions?: string[];
  forensicMetadata: ForensicMetadata;
}

export interface ForensicChat {
  key: string;
  chatRowIds?: number[];
  conversationSha256Hex?: string;
  contactName: string;
  subject?: string;
  lastMessageTimestampUtc?: string;
  messagesSent?: number;
  messagesReceived?: number;
  mediaCount?: number;
  mediaAlertCount?: number;
  avatarColorHex?: string;
  avatarInitials?: string;
  avatarUrl?: string;
  displayNameSource?: string;
  avatarSource?: string;
  messagesLoaded?: boolean;
  totalMessages?: number;
  hasMoreMessages?: boolean;
  messages: ForensicMessage[];
}

export interface ToastNotification {
  id: number;
  kind: 'success' | 'error' | 'info';
  title: string;
  detail?: string;
}

export interface DatabaseMetadata {
  sha256: string;
  md5: string;
  fileSizeBytes: number;
  ownerPushName: string;
  schemaVersion: string;
  modernSchema: boolean;
  filename?: string;
  accessMode?: string;
  mediaRootPath?: string;
  mediaFilesIndexed?: number;
  waDbFilename?: string;
  avatarFilesIndexed?: number;
}

export interface ForensicBundle {
  databaseMetadata?: DatabaseMetadata;
  chats: ForensicChat[];
}
