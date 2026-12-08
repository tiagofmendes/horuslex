import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  FileCode2,
  Lock,
  Scale,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { fetchMethodologyApi, ForensicMethodology } from '../../services/forensicApi';
import { useForensicStore } from '../../stores/useForensicStore';

interface MethodologyModalProps {
  open: boolean;
  onClose: () => void;
}

const FALLBACK_METHODOLOGY: ForensicMethodology = {
  toolVersion: 'HorusLex v2.2.3-forensic (WhatsApp Forensic Edition)',
  license: 'MIT License',
  licenseUrl: 'https://opensource.org/licenses/MIT',
  openSourceNotice:
    'Versao evoluida e aprimorada (Forensic Edition) do projeto open-source original WhatsApp Viewer (andreas-mausch/whatsapp-viewer v1.15, 2021), licenciada sob MIT License com codigo-fonte 100% auditavel por peritos e assistentes tecnicos.',
  testedCompatibility: {
    upstreamOrigin: 'Versao melhorada do projeto original andreas-mausch/whatsapp-viewer (v1.15, 2021, MIT)',
    whatsappAndroidVersion: '2.26.46.82',
    androidOsVersion: 'Android 14 (UP1A.231005.007)',
    androidSecurityPatch: '2024-10-01',
    encryptionVersion: 'Crypt 15 (.crypt15 — Protobuf + HKDF-SHA256 + AES-256-GCM + Zlib) + legado .crypt5-.crypt14',
    supportedSchemas: 'Schema Moderno (chat/message/jid/jid_map) e Schema Legado (chat_list/messages)',
  },
  standards: [
    'ISO/IEC 27037:2012 (Identificacao, Coleta, Aquisicao e Preservacao)',
    'ISO/IEC 27042:2015 (Analise e Interpretacao de Evidencias Digitais)',
    'ISO/IEC 27043:2015 (Principios e Processos de Investigacao de Incidentes)',
    'NIST SP 800-86 (Integrating Forensic Techniques into Incident Response)',
    'SWGDE Best Practices for Digital Audio/Evidence Examination',
    'CPP Brasil arts. 158-A a 158-F (Cadeia de Custodia e Integridade)',
  ],
  runtimeEnvironment: {
    pythonVersion: '3.12+ (Container Docker :ro)',
    sqliteVersion: '3.x Read-Only',
    sqliteAccessMode: 'SQLITE_OPEN_READONLY + URI mode=ro&immutable=1 + PRAGMA query_only=ON',
    containerIsolation: 'Volume de evidencia montado com :ro a nivel de kernel; artefatos derivados isolados em /workspace',
  },
  extractionAndProvenanceRules: {
    schemaDetection:
      'Deteccao automatica dual-schema (legado: messages/chat_list; moderno 2023-2026+: message/chat/jid/jid_map) com unificacao entre @lid e @s.whatsapp.net.',
    identityProvenance:
      'Precedencia explicita: (1) wa.db (wa_contacts / wa_vnames), (2) msgstore.db (lid_display_name / message_vcard), (3) chat.subject, (4) formatacao visual do JID.',
    mediaIntegrity:
      'Conferencia em disco comparando SHA-256 Base64 calculado sobre o arquivo fisico contra message_media.file_hash; divergencias sempre expostas como HASH DIVERGENTE.',
    mediaLinkingPolicy:
      'O banco msgstore.db armazena apenas miniaturas (message_thumbnail/media_hash_thumbnail) e ponteiros/hashes (message_media.file_path/file_hash). Audios, videos e fotos originais ficam na pasta externa Media/, vinculada apenas na mesma evidencia /evidence:ro ou via caminho explicito (sem mistura em /workspace/uploads).',
    imageExportPolicy:
      'Imagens presentes em Media/ sao lidas em RAM e redimensionadas proporcionalmente apenas para visualizacao A4 (PDF/HTML), preservando originais inalterados.',
  },
  cryptographicAlgorithms: {
    hashes: 'SHA-256 (FIPS 180-4) + MD5 (comparativo)',
    messageRecordHash:
      'SHA-256(canonical-utf8-json-v1) sobre campos imutaveis da mensagem no SQLite para integridade e nao-repudio.',
    conversationChainHash:
      'SHA-256 cronologico sobre os hashes de todas as mensagens da conversa em ordem temporal.',
    crypt15Decryption:
      'Protobuf + RFC 5869 HKDF-SHA256 (info="backup encryption") + AES-256-GCM + Zlib em /workspace/decrypted.',
  },
  asrOfflineMethodology: {
    engine: 'faster-whisper (CTranslate2, CPU int8 — 100% offline)',
    deterministicParameters: {
      temperature: 0.0,
      beamSize: 5,
      vadFilter: true,
      conditionOnPreviousText: false,
    },
    probativeRule:
      'Transcricoes de IA constituem apoio analitico indexado por SHA-256. A revisao humana (Human-in-the-Loop) registra validacao pericial mantendo rawAiText preservado.',
  },
  reproducibilityCommands: [
    'sha256sum msgstore.db',
    'certutil -hashfile msgstore.db SHA256',
    'sqlite3 -readonly "file:msgstore.db?mode=ro&immutable=1" "SELECT COUNT(*) FROM message;"',
  ],
};

export const MethodologyModal: React.FC<MethodologyModalProps> = ({ open, onClose }) => {
  const backendConnected = useForensicStore((s) => s.backendConnected);
  const databaseMetadata = useForensicStore((s) => s.databaseMetadata);
  const [data, setData] = useState<ForensicMethodology>(FALLBACK_METHODOLOGY);

  useEffect(() => {
    if (!open || !backendConnected) return;
    let cancelled = false;
    void fetchMethodologyApi().then((res) => {
      if (!cancelled && res) {
        setData(res);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [open, backendConnected, databaseMetadata?.sha256]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Metodologia Forense, Reprodutibilidade e Licenca Open Source"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
    >
      <div className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-wa-border bg-[#161717] shadow-2xl">
        <header className="flex items-center justify-between bg-[#1d1f1f] px-5 py-3.5 border-b border-wa-border/60">
          <div className="flex items-center gap-2.5 min-w-0">
            <Scale className="h-5 w-5 shrink-0 text-wa-green" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-wa-textPrimary">
                Transparência Científica, Metodologia &amp; Licença Open Source
              </h2>
              <p className="truncate font-mono text-[11px] text-wa-textSecondary">
                {data.toolVersion} • {data.license}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fechar metodologia"
            className="rounded-full p-1.5 text-wa-textSecondary hover:bg-white/10"
          >
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs text-wa-textPrimary">
          {data.chainOfCustodyVerification?.initialSha256 && (
            <section className="rounded-xl bg-[#103529]/55 border border-wa-green/40 p-3.5 space-y-1">
              <div className="flex items-center gap-2 font-semibold text-wa-green">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>Cadeia de Custodia Verificada em Tempo Real</span>
              </div>
              <div className="font-mono text-[11px] text-wa-textSecondary break-all">
                Banco: <span className="text-wa-textPrimary">{data.chainOfCustodyVerification.databaseFilename}</span>
                <br />
                SHA-256 Abertura: <span className="text-wa-textPrimary">{data.chainOfCustodyVerification.initialSha256}</span>
                <br />
                SHA-256 Atual: <span className="text-wa-textPrimary">{data.chainOfCustodyVerification.postExportSha256}</span>
              </div>
            </section>
          )}

          <section className="rounded-xl bg-[#1d1f1f] p-3.5 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-wa-green">
              <ShieldCheck className="h-4 w-4" />
              <span>Normas Técnicas e Legais Aplicadas</span>
            </div>
            <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11.5px] text-wa-textSecondary">
              {data.standards.map((st) => (
                <li key={st} className="rounded-lg bg-[#242626] px-2.5 py-1.5 text-wa-textPrimary">
                  {st}
                </li>
              ))}
            </ul>
          </section>

          {data.testedCompatibility && (
            <section className="rounded-xl bg-[#1d1f1f] p-3.5 space-y-2">
              <div className="flex items-center gap-2 font-semibold text-wa-green">
                <CheckCircle2 className="h-4 w-4" />
                <span>Ambiente Testado &amp; Origem Open Source</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11.5px]">
                <div className="sm:col-span-2 rounded-lg bg-[#242626] px-2.5 py-2 text-wa-textSecondary">
                  <strong className="text-wa-textPrimary">Linhagem:</strong>{' '}
                  {data.testedCompatibility.upstreamOrigin}
                </div>
                <div className="rounded-lg bg-[#242626] px-2.5 py-2 text-wa-textSecondary">
                  <strong className="text-wa-textPrimary">WhatsApp Android:</strong>{' '}
                  <span className="font-mono text-wa-green">
                    {data.testedCompatibility.whatsappAndroidVersion}
                  </span>
                </div>
                <div className="rounded-lg bg-[#242626] px-2.5 py-2 text-wa-textSecondary">
                  <strong className="text-wa-textPrimary">Android OS:</strong>{' '}
                  <span className="font-mono text-wa-textPrimary">
                    {data.testedCompatibility.androidOsVersion}
                  </span>
                </div>
                <div className="rounded-lg bg-[#242626] px-2.5 py-2 text-wa-textSecondary">
                  <strong className="text-wa-textPrimary">Patch de Segurança:</strong>{' '}
                  <span className="font-mono text-wa-textPrimary">
                    {data.testedCompatibility.androidSecurityPatch}
                  </span>
                </div>
                <div className="rounded-lg bg-[#242626] px-2.5 py-2 text-wa-textSecondary">
                  <strong className="text-wa-textPrimary">Criptografia Validada:</strong>{' '}
                  <span className="text-wa-textPrimary">
                    {data.testedCompatibility.encryptionVersion}
                  </span>
                </div>
              </div>
            </section>
          )}

          <section className="rounded-xl bg-[#1d1f1f] p-3.5 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-wa-green">
              <Lock className="h-4 w-4" />
              <span>Garantias Somente-Leitura &amp; Ambiente de Execução</span>
            </div>
            <div className="space-y-1.5 font-mono text-[11px] text-wa-textSecondary">
              <div>
                Acesso SQLite: <span className="text-wa-textPrimary">{data.runtimeEnvironment.sqliteAccessMode}</span>
              </div>
              <div>
                Isolamento: <span className="text-wa-textPrimary">{data.runtimeEnvironment.containerIsolation}</span>
              </div>
              <div>
                Runtime: <span className="text-wa-textPrimary">Python {data.runtimeEnvironment.pythonVersion} • SQLite {data.runtimeEnvironment.sqliteVersion}</span>
              </div>
            </div>
          </section>

          <section className="rounded-xl bg-[#1d1f1f] p-3.5 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-wa-green">
              <FileCode2 className="h-4 w-4" />
              <span>Regras de Extração, Proveniência, Imagens &amp; Criptografia</span>
            </div>
            <div className="space-y-2 text-[11.5px] text-wa-textSecondary leading-relaxed">
              <p><strong className="text-wa-textPrimary">Schema Dual:</strong> {data.extractionAndProvenanceRules.schemaDetection}</p>
              <p><strong className="text-wa-textPrimary">Proveniência de Nomes:</strong> {data.extractionAndProvenanceRules.identityProvenance}</p>
              <p><strong className="text-wa-textPrimary">Integridade de Mídia:</strong> {data.extractionAndProvenanceRules.mediaIntegrity}</p>
              {data.extractionAndProvenanceRules.mediaLinkingPolicy && (
                <p><strong className="text-wa-textPrimary">Separação Banco vs. Mídia (Media/):</strong> {data.extractionAndProvenanceRules.mediaLinkingPolicy}</p>
              )}
              <p><strong className="text-wa-textPrimary">Exportação de Imagens (PDF/HTML A4):</strong> {data.extractionAndProvenanceRules.imageExportPolicy}</p>
              <p><strong className="text-wa-textPrimary">Criptografia (.crypt15 / Hashes):</strong> {data.cryptographicAlgorithms.hashes} — {data.cryptographicAlgorithms.crypt15Decryption}</p>
              {data.cryptographicAlgorithms.messageRecordHash && (
                <p><strong className="text-wa-textPrimary">Hash por Mensagem:</strong> {data.cryptographicAlgorithms.messageRecordHash}</p>
              )}
              {data.cryptographicAlgorithms.conversationChainHash && (
                <p><strong className="text-wa-textPrimary">Hash da Conversa (Cadeia):</strong> {data.cryptographicAlgorithms.conversationChainHash}</p>
              )}
            </div>
          </section>

          <section className="rounded-xl bg-[#1d1f1f] p-3.5 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-wa-green">
              <Cpu className="h-4 w-4" />
              <span>Transcrição Offline de Áudios (ASR + Human-in-the-Loop)</span>
            </div>
            <div className="space-y-1.5 text-[11.5px] text-wa-textSecondary leading-relaxed">
              <p><strong className="text-wa-textPrimary">Motor:</strong> {data.asrOfflineMethodology.engine}</p>
              <p>
                <strong className="text-wa-textPrimary">Parâmetros Determinísticos:</strong>{' '}
                <code className="font-mono text-wa-textPrimary">
                  {JSON.stringify(data.asrOfflineMethodology.deterministicParameters)}
                </code>
              </p>
              <p><strong className="text-wa-textPrimary">Regra Probatória:</strong> {data.asrOfflineMethodology.probativeRule}</p>
            </div>
          </section>

          <section className="rounded-xl bg-[#1d1f1f] p-3.5 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-wa-green">
              <Terminal className="h-4 w-4" />
              <span>Reprodutibilidade Independente (Contraprova por Outro Perito)</span>
            </div>
            <div className="rounded-lg bg-[#0d0e0e] p-2.5 font-mono text-[10.5px] text-wa-green space-y-1 overflow-x-auto">
              {data.reproducibilityCommands.map((cmd) => (
                <div key={cmd}>$ {cmd}</div>
              ))}
            </div>
          </section>

          <section className="rounded-xl bg-[#242626] p-3.5 text-[11.5px] text-wa-textSecondary">
            <strong className="text-wa-textPrimary">Licenciamento Open Source ({data.license}):</strong>{' '}
            {data.openSourceNotice}
          </section>
        </div>
      </div>
    </div>
  );
};
