import React, { useEffect, useRef, useState } from 'react';
import {
  ChevronRight,
  Database,
  FileKey2,
  Folder,
  FolderOpen,
  FolderUp,
  HardDrive,
  Home,
  Loader2,
  Lock,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import {
  browseEvidence,
  BrowseEntry,
  discoverEvidenceApi,
  DiscoverResponse,
  uploadWorkspaceFileApi,
} from '../../services/forensicApi';
import { useForensicStore } from '../../stores/useForensicStore';
import { formatByteSize } from '../../utils/formatters';

export const CaseOpenModal: React.FC = () => {
  const uploadInputRef = useRef<HTMLInputElement>(null);
  const {
    caseModalOpen,
    setCaseModalOpen,
    backendEvidenceRoot,
    caseProgress,
    openBackendCase,
    decryptAndOpenCrypt15,
    showToast,
  } = useForensicStore();

  const [tab, setTab] = useState<'open' | 'crypt15'>('open');
  const [explorerMode, setExplorerMode] = useState<'discover' | 'browse'>('discover');
  const [hostDir, setHostDir] = useState('');
  const [currentPath, setCurrentPath] = useState('');
  const [entries, setEntries] = useState<BrowseEntry[]>([]);
  const [discovered, setDiscovered] = useState<DiscoverResponse | null>(null);
  const [dbPath, setDbPath] = useState('');
  const [waDbPath, setWaDbPath] = useState('');
  const [mediaRootPath, setMediaRootPath] = useState('');
  const [encPath, setEncPath] = useState('');
  const [cryptKey, setCryptKey] = useState('');
  const [loading, setLoading] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDir = async (dirPath: string) => {
    setBrowsing(true);
    setError(null);
    try {
      const res = await browseEvidence(dirPath);
      setCurrentPath(res.currentPath);
      setEntries(res.entries);
      if (res.hostEvidenceDir) setHostDir(res.hostEvidenceDir);
      if (!mediaRootPath && res.currentPath === '') {
        const mediaDir = res.entries.find(
          (entry) => entry.isDir && entry.name.toLowerCase() === 'media',
        );
        if (mediaDir) {
          setMediaRootPath(mediaDir.relativePath);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao listar evidencias.');
    } finally {
      setBrowsing(false);
    }
  };

  const loadDiscover = async () => {
    setBrowsing(true);
    setError(null);
    try {
      const res = await discoverEvidenceApi();
      setDiscovered(res);
      if (res.hostEvidenceDir) setHostDir(res.hostEvidenceDir);
      if (!mediaRootPath && res.mediaDirs.length > 0) {
        setMediaRootPath(res.mediaDirs[0].relativePath);
      }
      if (
        res.databases.length === 0 &&
        res.encryptedFiles.length === 0 &&
        res.workspaceFiles.length === 0
      ) {
        setExplorerMode('browse');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao detectar evidencias.');
    } finally {
      setBrowsing(false);
    }
  };

  useEffect(() => {
    if (caseModalOpen) {
      void loadDiscover();
      void loadDir(currentPath);
    }
  }, [caseModalOpen]);

  if (!caseModalOpen) return null;

  const breadcrumbs = currentPath.split('/').filter(Boolean);

  const goParent = () => {
    if (!currentPath) return;
    const parts = currentPath.split('/').filter(Boolean);
    parts.pop();
    void loadDir(parts.join('/'));
  };

  const handleSelectDiscoveredDb = (relPath: string) => {
    setDbPath(relPath);
    setTab('open');
    if (discovered) {
      const folder = relPath.includes('/') ? relPath.slice(0, relPath.lastIndexOf('/')) : '';
      const siblingWa = discovered.waDatabases.find((w) => {
        const wFolder = w.relativePath.includes('/')
          ? w.relativePath.slice(0, w.relativePath.lastIndexOf('/'))
          : '';
        return wFolder === folder;
      });
      if (siblingWa) {
        setWaDbPath(siblingWa.relativePath);
      }
      if (discovered.mediaDirs.length > 0) {
        // Prefer closest Media folder sharing common ancestor
        const bestMedia =
          discovered.mediaDirs.find((m) => {
            const mParent = m.relativePath.includes('/')
              ? m.relativePath.slice(0, m.relativePath.lastIndexOf('/'))
              : '';
            return !mParent || relPath.startsWith(mParent + '/');
          }) || discovered.mediaDirs[0];
        setMediaRootPath(bestMedia.relativePath);
      }
    }
  };

  const handleUploadSingleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const uploaded = await uploadWorkspaceFileApi(file);
      const low = uploaded.name.toLowerCase();
      if (low.endsWith('.crypt15')) {
        setEncPath(uploaded.path);
        setMediaRootPath('');
        setTab('crypt15');
        showToast(
          'info',
          'Arquivo .crypt15 enviado para /workspace/uploads',
          `${uploaded.name} — pasta Media/ limpa para evitar mistura entre casos; informe manualmente se necessario.`,
        );
      } else if (low.includes('wa.db')) {
        setWaDbPath(uploaded.path);
        showToast('success', 'wa.db enviado para /workspace/uploads', uploaded.name);
      } else if (low.endsWith('.db')) {
        setDbPath(uploaded.path);
        setMediaRootPath('');
        setTab('open');
        showToast(
          'info',
          'Banco enviado para /workspace/uploads',
          `${uploaded.name} — pasta Media/ nao vinculada automaticamente para evitar mistura entre casos.`,
        );
      } else {
        setCryptKey(uploaded.path);
        setTab('crypt15');
        showToast('success', 'Arquivo enviado para /workspace/uploads', uploaded.name);
      }
      await loadDiscover();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro no envio do arquivo.');
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  const handleSubmitOpen = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dbPath.trim()) {
      setError('Selecione um arquivo msgstore.db primeiro.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await openBackendCase({
        dbPath: dbPath.trim(),
        waDbPath: waDbPath.trim() || undefined,
        mediaRootPath: mediaRootPath.trim() || undefined,
      });
      setCaseModalOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao abrir caso.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmitDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!encPath.trim() || !cryptKey.trim()) {
      setError('Selecione o arquivo .crypt15 e informe a chave de 64 hex ou caminho do keyfile.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await decryptAndOpenCrypt15({
        encryptedPath: encPath.trim(),
        keyInput: cryptKey.trim(),
        waDbPath: waDbPath.trim() || undefined,
        mediaRootPath: mediaRootPath.trim() || undefined,
      });
      setCaseModalOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro na descriptografia .crypt15.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Abrir Evidencia Forense"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
    >
      <div className="flex max-h-[92vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-wa-border bg-[#161717] shadow-2xl">
        <header className="flex items-center justify-between bg-[#1d1f1f] px-5 py-3.5">
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldCheck className="h-5 w-5 shrink-0 text-wa-green" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-wa-textPrimary">
                Selecionar Evidencia Forense (Somente Leitura :RO)
              </h2>
              <p className="truncate font-mono text-[11px] text-wa-textSecondary">
                {hostDir
                  ? `Host: ${hostDir}  →  ${backendEvidenceRoot || '/evidence'} (:ro)`
                  : `Raiz montada (:ro): ${backendEvidenceRoot || '/evidence'}`}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setCaseModalOpen(false)}
            aria-label="Fechar janela"
            className="rounded-full p-1.5 text-wa-textSecondary hover:bg-white/10"
          >
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="flex items-center justify-between bg-[#1d1f1f] px-5 pb-2.5 border-b border-wa-border/60">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setTab('open')}
              className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-colors ${
                tab === 'open'
                  ? 'bg-[#103529] text-wa-green'
                  : 'bg-[#242626] text-wa-textSecondary hover:text-wa-textPrimary'
              }`}
            >
              <Database className="h-3.5 w-3.5" /> Abrir msgstore.db
            </button>
            <button
              type="button"
              onClick={() => setTab('crypt15')}
              className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-colors ${
                tab === 'crypt15'
                  ? 'bg-[#103529] text-wa-green'
                  : 'bg-[#242626] text-wa-textSecondary hover:text-wa-textPrimary'
              }`}
            >
              <FileKey2 className="h-3.5 w-3.5" /> Descriptografar .crypt15
            </button>
          </div>

          <button
            type="button"
            onClick={() => {
              void loadDiscover();
              void loadDir(currentPath);
            }}
            disabled={browsing}
            title="Recarregar pastas do disco"
            className="inline-flex items-center gap-1 rounded-full bg-[#242626] px-2.5 py-1 text-[11px] text-wa-textSecondary hover:text-wa-green transition-colors"
          >
            <RefreshCw className={`h-3 w-3 ${browsing ? 'animate-spin text-wa-green' : ''}`} />
            Atualizar
          </button>
        </div>

        <div className="grid flex-1 grid-cols-1 gap-4 overflow-y-auto p-5 md:grid-cols-2">
          {/* Coluna Esquerda: Auto-Descoberta + Explorador Dinamico */}
          <div className="flex flex-col rounded-2xl bg-[#1d1f1f] overflow-hidden">
            {/* Sub-seletor Detectados vs Explorar Pastas */}
            <div className="flex items-center justify-between gap-2 bg-[#242626] px-3 py-2">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setExplorerMode('discover')}
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium transition-colors ${
                    explorerMode === 'discover'
                      ? 'bg-[#103529] text-wa-green'
                      : 'text-wa-textSecondary hover:text-wa-textPrimary'
                  }`}
                >
                  <Sparkles className="h-3 w-3" /> Detectados
                </button>
                <button
                  type="button"
                  onClick={() => setExplorerMode('browse')}
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium transition-colors ${
                    explorerMode === 'browse'
                      ? 'bg-[#103529] text-wa-green'
                      : 'text-wa-textSecondary hover:text-wa-textPrimary'
                  }`}
                >
                  <FolderOpen className="h-3 w-3" /> Explorar Pastas
                </button>
              </div>

              <input
                ref={uploadInputRef}
                type="file"
                accept=".db,.crypt15,.key,*"
                onChange={handleUploadSingleFile}
                className="hidden"
              />
              <button
                type="button"
                disabled={uploading}
                onClick={() => uploadInputRef.current?.click()}
                title="Enviar um arquivo .db, .crypt15 ou key de outra pasta do PC para /workspace/uploads"
                className="inline-flex items-center gap-1 rounded-full bg-[#2e2f2f] hover:bg-[#383a3a] px-2.5 py-1 text-[10.5px] font-medium text-wa-textPrimary transition-colors disabled:opacity-50"
              >
                {uploading ? (
                  <Loader2 className="h-3 w-3 animate-spin text-wa-green" />
                ) : (
                  <Upload className="h-3 w-3 text-wa-green" />
                )}
                Enviar do PC
              </button>
            </div>

            {explorerMode === 'discover' ? (
              <div className="max-h-[340px] flex-1 overflow-y-auto p-3 space-y-3">
                {discovered && discovered.databases.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                      Bancos msgstore.db ({discovered.databases.length}) — clique para preencher tudo
                    </div>
                    {discovered.databases.map((db) => (
                      <button
                        key={db.relativePath}
                        type="button"
                        onClick={() => handleSelectDiscoveredDb(db.relativePath)}
                        className={`flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-left text-xs transition-colors ${
                          dbPath === db.relativePath
                            ? 'bg-[#103529] text-wa-green'
                            : 'bg-[#242626] text-wa-textPrimary hover:bg-[#2e2f2f]'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-medium">{db.name}</div>
                          <div className="truncate font-mono text-[10px] text-wa-textSecondary">
                            {db.relativePath}
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[10px] text-wa-textSecondary">
                          {formatByteSize(db.sizeBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {discovered && discovered.waDatabases.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                      Bancos de Contatos wa.db ({discovered.waDatabases.length})
                    </div>
                    {discovered.waDatabases.map((wa) => (
                      <button
                        key={wa.relativePath}
                        type="button"
                        onClick={() => setWaDbPath(wa.relativePath)}
                        className={`flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-left text-xs transition-colors ${
                          waDbPath === wa.relativePath
                            ? 'bg-[#103529] text-wa-green'
                            : 'bg-[#242626] text-wa-textPrimary hover:bg-[#2e2f2f]'
                        }`}
                      >
                        <span className="truncate font-mono text-[11px]">{wa.relativePath}</span>
                        <span className="shrink-0 font-mono text-[10px] text-wa-textSecondary">
                          {formatByteSize(wa.sizeBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {discovered && discovered.encryptedFiles.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                      Backups Criptografados .crypt15 ({discovered.encryptedFiles.length})
                    </div>
                    {discovered.encryptedFiles.map((enc) => (
                      <button
                        key={enc.relativePath}
                        type="button"
                        onClick={() => {
                          setEncPath(enc.relativePath);
                          setTab('crypt15');
                        }}
                        className={`flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-left text-xs transition-colors ${
                          encPath === enc.relativePath
                            ? 'bg-[#103529] text-wa-green'
                            : 'bg-[#242626] text-wa-textPrimary hover:bg-[#2e2f2f]'
                        }`}
                      >
                        <span className="truncate font-mono text-[11px]">{enc.relativePath}</span>
                        <span className="shrink-0 font-mono text-[10px] text-wa-textSecondary">
                          {formatByteSize(enc.sizeBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {discovered && discovered.mediaDirs.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                      Pastas Media/ Detectadas ({discovered.mediaDirs.length})
                    </div>
                    {discovered.mediaDirs.map((m) => (
                      <button
                        key={m.relativePath}
                        type="button"
                        onClick={() => setMediaRootPath(m.relativePath)}
                        className={`flex w-full items-center gap-2 rounded-xl px-2.5 py-1.5 text-left text-xs transition-colors ${
                          mediaRootPath === m.relativePath
                            ? 'bg-[#103529] text-wa-green'
                            : 'bg-[#242626] text-wa-textPrimary hover:bg-[#2e2f2f]'
                        }`}
                      >
                        <Folder className="h-3.5 w-3.5 shrink-0 text-wa-green" />
                        <span className="truncate font-mono text-[11px]">{m.relativePath}</span>
                      </button>
                    ))}
                  </div>
                )}

                {discovered && discovered.workspaceFiles.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-wa-textSecondary">
                      Workspace (/workspace — descriptografados e enviados)
                    </div>
                    {discovered.workspaceFiles.map((wf) => (
                      <button
                        key={wf.path}
                        type="button"
                        onClick={() => {
                          if (wf.name.toLowerCase().endsWith('.crypt15')) {
                            setEncPath(wf.path);
                            setTab('crypt15');
                          } else if (wf.name.toLowerCase().includes('wa.db')) {
                            setWaDbPath(wf.path);
                          } else {
                            setDbPath(wf.path);
                            setTab('open');
                          }
                        }}
                        className="flex w-full items-center justify-between gap-2 rounded-xl bg-[#242626] hover:bg-[#2e2f2f] px-2.5 py-1.5 text-left text-xs text-wa-green"
                      >
                        <span className="truncate font-mono text-[11px]">
                          [{wf.source}] {wf.name}
                        </span>
                        <span className="shrink-0 font-mono text-[10px] text-wa-textSecondary">
                          {formatByteSize(wf.sizeBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {(!discovered ||
                  (discovered.databases.length === 0 &&
                    discovered.encryptedFiles.length === 0 &&
                    discovered.workspaceFiles.length === 0)) && (
                  <div className="py-6 text-center text-xs text-wa-textSecondary">
                    Nenhum arquivo .db/.crypt15 detectado automaticamente. Use a aba{' '}
                    <button
                      type="button"
                      onClick={() => setExplorerMode('browse')}
                      className="text-wa-green underline"
                    >
                      Explorar Pastas
                    </button>{' '}
                    ou clique em <strong>Enviar do PC</strong>.
                  </div>
                )}
              </div>
            ) : (
              <>
                {/* Breadcrumbs clicaveis para navegacao dinamica */}
                <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-wa-border/50">
                  <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto font-mono text-[11px]">
                    <button
                      type="button"
                      onClick={() => void loadDir('')}
                      className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-wa-green hover:bg-[#242626]"
                    >
                      <Home className="h-3 w-3" />
                      <span>/evidence</span>
                    </button>
                    {breadcrumbs.map((seg, idx) => {
                      const partial = breadcrumbs.slice(0, idx + 1).join('/');
                      return (
                        <React.Fragment key={partial}>
                          <ChevronRight className="h-3 w-3 shrink-0 text-wa-textSecondary" />
                          <button
                            type="button"
                            onClick={() => void loadDir(partial)}
                            className="shrink-0 rounded px-1 py-0.5 text-wa-textPrimary hover:bg-[#242626] hover:text-wa-green"
                          >
                            {seg}
                          </button>
                        </React.Fragment>
                      );
                    })}
                  </div>
                  <button
                    type="button"
                    onClick={goParent}
                    disabled={!currentPath || browsing}
                    className="inline-flex shrink-0 items-center gap-1 rounded-full bg-[#242626] px-2 py-0.5 text-[10.5px] text-wa-green hover:bg-[#2e2f2f] disabled:opacity-35"
                  >
                    <FolderUp className="h-3 w-3" /> Subir
                  </button>
                </div>

                <div className="max-h-[300px] flex-1 overflow-y-auto p-1.5 space-y-0.5">
                  {entries.map((item) => (
                    <div
                      key={item.relativePath}
                      className="flex items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-xs hover:bg-[#242626] transition-colors"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          if (item.isDir) {
                            void loadDir(item.relativePath);
                          } else if (item.ext === '.crypt15') {
                            setEncPath(item.relativePath);
                            setTab('crypt15');
                          } else if (item.name.toLowerCase().includes('wa.db')) {
                            setWaDbPath(item.relativePath);
                          } else if (item.ext === '.db') {
                            setDbPath(item.relativePath);
                            setTab('open');
                          }
                        }}
                        className="flex min-w-0 flex-1 items-center gap-2 text-left"
                      >
                        {item.isDir ? (
                          <Folder className="h-4 w-4 shrink-0 text-wa-green" />
                        ) : (
                          <HardDrive className="h-4 w-4 shrink-0 text-wa-textSecondary" />
                        )}
                        <span className="truncate text-wa-textPrimary">{item.name}</span>
                        {item.isDir && (
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-wa-textSecondary/60" />
                        )}
                      </button>

                      {item.isDir ? (
                        <button
                          type="button"
                          onClick={() => setMediaRootPath(item.relativePath)}
                          className="shrink-0 rounded-full bg-[#103529] px-2 py-0.5 text-[10px] font-medium text-wa-green hover:brightness-110"
                        >
                          Media/
                        </button>
                      ) : (
                        <div className="flex shrink-0 items-center gap-1">
                          {item.ext === '.db' && (
                            <>
                              <button
                                type="button"
                                onClick={() => {
                                  setDbPath(item.relativePath);
                                  setTab('open');
                                }}
                                className="rounded-full bg-[#103529] px-2 py-0.5 text-[10px] text-wa-green"
                              >
                                msgstore
                              </button>
                              <button
                                type="button"
                                onClick={() => setWaDbPath(item.relativePath)}
                                className="rounded-full bg-[#2e2f2f] px-2 py-0.5 text-[10px] text-wa-textPrimary"
                              >
                                wa.db
                              </button>
                            </>
                          )}
                          <span className="font-mono text-[10px] text-wa-textSecondary">
                            {formatByteSize(item.sizeBytes)}
                          </span>
                        </div>
                      )}
                    </div>
                  ))}
                  {entries.length === 0 && !browsing && (
                    <div className="p-4 text-center text-xs text-wa-textSecondary">
                      Diretorio vazio.
                    </div>
                  )}
                </div>
              </>
            )}

            <div className="bg-[#242626]/70 px-3 py-2 text-[10.5px] text-wa-textSecondary">
              No Docker, o container enxerga apenas a pasta montada em <code>-EvidenceDir</code>.
              Para navegar entre varios casos, monte a pasta-mae (ex.:{' '}
              <code>-EvidenceDir &quot;C:\evidencias\caso-01&quot;</code>).
            </div>
          </div>

          {/* Coluna Direita: Formulario de abertura / crypt15 */}
          {tab === 'open' ? (
            <form onSubmit={handleSubmitOpen} className="flex flex-col justify-between space-y-3">
              <div className="space-y-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-wa-textPrimary">
                    Banco msgstore.db *
                  </label>
                  <input
                    type="text"
                    value={dbPath}
                    onChange={(e) => setDbPath(e.target.value)}
                    placeholder="Selecione ao lado ou cole o caminho"
                    className="w-full rounded-xl bg-[#242626] px-3 py-2 font-mono text-xs text-wa-textPrimary outline-none ring-1 ring-transparent focus:ring-wa-green"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-wa-textPrimary">
                    wa.db (opcional — autodetectado na mesma pasta)
                  </label>
                  <input
                    type="text"
                    value={waDbPath}
                    onChange={(e) => setWaDbPath(e.target.value)}
                    placeholder="Opcional: wa.db ou wa.db.crypt15.db"
                    className="w-full rounded-xl bg-[#242626] px-3 py-2 font-mono text-xs text-wa-textPrimary outline-none ring-1 ring-transparent focus:ring-wa-green"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-wa-textPrimary">
                    Pasta Media/ ou Avatars/ (opcional)
                  </label>
                  <input
                    type="text"
                    value={mediaRootPath}
                    onChange={(e) => setMediaRootPath(e.target.value)}
                    placeholder="Ex.: Media ou caminho da pasta montada"
                    className="w-full rounded-xl bg-[#242626] px-3 py-2 font-mono text-xs text-wa-textPrimary outline-none ring-1 ring-transparent focus:ring-wa-green"
                  />
                </div>

                <div className="flex items-start gap-2 rounded-xl bg-[#103529]/60 p-2.5 text-[11px] text-wa-textPrimary">
                  <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-wa-green" />
                  <span>
                    Abertura estritamente somente-leitura (<code>mode=ro&amp;immutable=1</code>).
                    Mídias são lidas por streaming direto do servidor sem travar o navegador.
                  </span>
                </div>

                {loading && (
                  <div className="rounded-xl bg-[#242626] p-3 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-medium text-wa-green">
                        {caseProgress.stage || 'Processando evidencia...'}
                      </span>
                      <span className="font-mono text-wa-textSecondary">
                        {caseProgress.percent || 15}%
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-[#161717]">
                      <div
                        className="h-full rounded-full bg-wa-green transition-all duration-300"
                        style={{ width: `${Math.max(10, caseProgress.percent || 15)}%` }}
                      />
                    </div>
                    {caseProgress.detail && (
                      <p className="truncate font-mono text-[10px] text-wa-textSecondary">
                        {caseProgress.detail}
                      </p>
                    )}
                  </div>
                )}

                {error && (
                  <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                    {error}
                  </div>
                )}
              </div>

              <button
                type="submit"
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-full bg-wa-green px-4 py-2.5 text-xs font-semibold text-[#111b21] hover:brightness-110 disabled:opacity-50 transition-all"
              >
                {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                Abrir Evidencia em Modo Somente-Leitura
              </button>
            </form>
          ) : (
            <form onSubmit={handleSubmitDecrypt} className="flex flex-col justify-between space-y-3">
              <div className="space-y-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-wa-textPrimary">
                    Arquivo .crypt15 *
                  </label>
                  <input
                    type="text"
                    value={encPath}
                    onChange={(e) => setEncPath(e.target.value)}
                    placeholder="Selecione o arquivo .crypt15 ao lado"
                    className="w-full rounded-xl bg-[#242626] px-3 py-2 font-mono text-xs text-wa-textPrimary outline-none ring-1 ring-transparent focus:ring-wa-green"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-wa-textPrimary">
                    Chave de Recuperacao (64 digitos hex) ou caminho do arquivo key *
                  </label>
                  <input
                    type="password"
                    value={cryptKey}
                    onChange={(e) => setCryptKey(e.target.value)}
                    placeholder="64 caracteres hexadecimais (espacos aceitos)"
                    className="w-full rounded-xl bg-[#242626] px-3 py-2 font-mono text-xs text-wa-textPrimary outline-none ring-1 ring-transparent focus:ring-wa-green"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-wa-textPrimary">
                    Pasta Media/ associada (opcional)
                  </label>
                  <input
                    type="text"
                    value={mediaRootPath}
                    onChange={(e) => setMediaRootPath(e.target.value)}
                    placeholder="Opcional"
                    className="w-full rounded-xl bg-[#242626] px-3 py-2 font-mono text-xs text-wa-textPrimary outline-none ring-1 ring-transparent focus:ring-wa-green"
                  />
                </div>
                <p className="text-[11px] text-wa-textSecondary">
                  O banco descriptografado sera salvo exclusivamente em{' '}
                  <code>/workspace/decrypted</code>, preservando o <code>.crypt15</code> original
                  intacto.
                </p>
                {loading && (
                  <div className="rounded-xl bg-[#242626] p-3 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-medium text-wa-green">
                        {caseProgress.stage || 'Descriptografando .crypt15...'}
                      </span>
                      <span className="font-mono text-wa-textSecondary">
                        {caseProgress.percent || 15}%
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-[#161717]">
                      <div
                        className="h-full rounded-full bg-wa-green transition-all duration-300"
                        style={{ width: `${Math.max(10, caseProgress.percent || 15)}%` }}
                      />
                    </div>
                  </div>
                )}
                {error && (
                  <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                    {error}
                  </div>
                )}
              </div>

              <button
                type="submit"
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-full bg-wa-green px-4 py-2.5 text-xs font-semibold text-[#111b21] hover:brightness-110 disabled:opacity-50 transition-all"
              >
                {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                Descriptografar (.crypt15) e Abrir Caso
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
