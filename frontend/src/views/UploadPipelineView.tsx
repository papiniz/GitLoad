import React, { useEffect, useState } from 'react';
import {
  FilePlus2,
  FolderPlus,
  UploadCloud,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Trash2,
  RotateCcw,
  Undo2
} from 'lucide-react';
import { formatBytes, onEvent, rpc, sendDroppedFiles } from '../bridge/api';
import { type CertSummary } from '../components/CertFilterPanel';
import { DiffViewer, type DiffLine } from '../components/DiffViewer';
import {
  SecurityCleanerWorkspace,
  type LargeFileItem,
  type ScanResponse,
  type StagingStats
} from '../components/SecurityCleanerWorkspace';

interface Mapping {
  local_path: string;
  dest_prefix: string;
  is_directory: boolean;
  is_zip?: boolean;
  extract_zip?: boolean;
  default_folder_name?: string;
}

interface DiffReport {
  summary: {
    files_selected: number;
    files_included: number;
    files_excluded: number;
    files_modified: number;
    sensitive_findings: number;
    secrets_sanitized: number;
    unnecessary_files_excluded: number;
    files_deleted_remotely: number;
    total_original_size: number;
    final_publishing_size: number;
  };
  certificate_summary: CertSummary;
  file_diffs: Array<{
    original_path: string;
    destination_path: string;
    original_size: number;
    final_size: number;
    operation: string;
    reason: string;
    status: string;
    lines: DiffLine[];
  }>;
  plan: {
    owner: string;
    repo: string;
    branch: string;
    mode: string;
    files_to_add: string[];
    files_to_modify: string[];
    files_to_delete: string[];
    estimated_size: number;
    requires_git_lfs: boolean;
  };
}

interface GateReport {
  passed: boolean;
  blocked: boolean;
  unresolved_criticals: number;
  checks: Array<{ name: string; passed: boolean; detail: string }>;
  cert_summary: CertSummary;
  plan: DiffReport['plan'];
}

interface Props {
  repos: Array<{ owner: string; name: string; full_name: string; default_branch: string }>;
  initialOwner: string;
  initialRepo: string;
  initialBranch: string;
  defaultCertMode: string;
  onOpenInExplorer?: (repoPath: string) => void;
}

export const UploadPipelineView: React.FC<Props> = ({
  repos,
  initialOwner,
  initialRepo,
  initialBranch,
  defaultCertMode,
  onOpenInExplorer
}) => {
  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5>(1);
  const [owner, setOwner] = useState(initialOwner);
  const [repo, setRepo] = useState(initialRepo);
  const [branch, setBranch] = useState(initialBranch || 'main');
  const [mode, setMode] = useState('preserve_existing');
  const [syncDir, setSyncDir] = useState('');
  const [mappings, setMappings] = useState<Mapping[]>([]);
  const [dragging, setDragging] = useState(false);

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');
  const [progress, setProgress] = useState({ pct: 0, stage: '' });

  const [scanData, setScanData] = useState<ScanResponse | null>(null);
  const [stats, setStats] = useState<StagingStats | null>(null);
  const [certMode, setCertMode] = useState(defaultCertMode || 'manual_review');
  const [largeFiles, setLargeFiles] = useState<LargeFileItem[]>([]);
  const [includeDist, setIncludeDist] = useState(false);

  const [diffReport, setDiffReport] = useState<DiffReport | null>(null);
  const [selectedDiffIdx, setSelectedDiffIdx] = useState(0);
  const [gateReport, setGateReport] = useState<GateReport | null>(null);
  const [commitMsg, setCommitMsg] = useState('Publish updates via GitLoad');
  const [confirmDestructive, setConfirmDestructive] = useState(false);
  const [overrideCriticals, setOverrideCriticals] = useState(false);
  const [publishResult, setPublishResult] = useState<{ commit_sha: string; commit_url: string; remote_verified: boolean } | null>(null);

  useEffect(() => {
    if (initialOwner) setOwner(initialOwner);
    if (initialRepo) setRepo(initialRepo);
    if (initialBranch) setBranch(initialBranch);
  }, [initialOwner, initialRepo, initialBranch]);

  useEffect(() => {
    const offDrop = onEvent('files_dropped', (data) => {
      const items = data as Mapping[];
      setMappings((prev) => {
        const seen = new Set(prev.map((p) => p.local_path));
        return [...prev, ...items.filter((i) => !seen.has(i.local_path))];
      });
    });
    const offProg = onEvent('upload_progress', (data) => {
      const p = data as { percent: number; stage: string };
      setProgress({ pct: p.percent, stage: p.stage });
    });
    return () => { offDrop(); offProg(); };
  }, []);

  const pickFiles = async (folders: boolean) => {
    try {
      const picked = await rpc<Mapping[]>('files.pick', { folders });
      setMappings((prev) => {
        const seen = new Set(prev.map((p) => p.local_path));
        return [...prev, ...picked.filter((i) => !seen.has(i.local_path))];
      });
    } catch (e) { setErr((e as Error).message); }
  };

  const runScan = async () => {
    setErr(''); setNotice('');
    if (!mappings.length) { setErr('Select at least one file or folder.'); return; }
    setBusy(true);
    try {
      const res = await rpc<ScanResponse & { large_files: LargeFileItem[] }>('scan.run', {
        mappings: mappings.map((m) => ({
          local_path: m.local_path,
          dest_prefix: m.dest_prefix,
          is_directory: m.is_directory,
          extract_zip: Boolean(m.extract_zip)
        })),
        owner, repo, branch, mode, sync_remote_dir: syncDir, cert_mode: certMode, create_staging: true
      });
      setScanData(res);
      setStats(res.stats || null);
      setLargeFiles(res.large_files || []);
      setStep(2);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const fileAction = async (action: string, repoPath: string, extra: Record<string, unknown> = {}) => {
    try {
      const res = await rpc<{ ok: boolean; stats?: StagingStats }>('sanitizer.file_action', { action, repo_path: repoPath, ...extra });
      if (res.stats) setStats(res.stats);
      setNotice(`Updated ${repoPath}.`);
      if (step === 3) await generateDiff();
    } catch (e) { setErr((e as Error).message); }
  };

  const generateDiff = async () => {
    setErr(''); setBusy(true);
    try {
      const res = await rpc<DiffReport>('diff.generate', { owner, repo, branch, mode, sync_remote_dir: syncDir });
      setDiffReport(res);
      setSelectedDiffIdx(0);
      setStep(3);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const runFinalGate = async (overrideTarget?: { owner: string; repo: string; branch: string }) => {
    setErr(''); setBusy(true);
    const nextOwner = overrideTarget?.owner ?? owner;
    const nextRepo = overrideTarget?.repo ?? repo;
    const nextBranch = overrideTarget?.branch ?? branch;
    try {
      const res = await rpc<GateReport>('gate.run', {
        owner: nextOwner,
        repo: nextRepo,
        branch: nextBranch,
        mode,
        sync_remote_dir: syncDir
      });
      setGateReport(res);
      if (!overrideTarget) {
        setConfirmDestructive(false);
        setOverrideCriticals(false);
      }
      setStep(4);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const publishNow = async () => {
    setErr(''); setBusy(true);
    setProgress({ pct: 3, stage: 'Initializing publish...' });
    try {
      const res = await rpc<{ commit_sha: string; commit_url: string; remote_verified: boolean }>('upload.publish', {
        commit_message: commitMsg,
        confirm_destructive: confirmDestructive,
        override_criticals: overrideCriticals
      });
      setPublishResult(res);
      setStep(5);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  return (
    <div className="flex flex-col gap-4 max-w-[1320px]">
      <div className="flex items-center gap-1.5 flex-wrap">
        {[
          { n: 1, label: '1. Select & Map' },
          { n: 2, label: '2. Scan & Clean' },
          { n: 3, label: '3. Diff Report' },
          { n: 4, label: '4. Final Approval' },
          { n: 5, label: '5. Published' }
        ].map((s) => (
          <button
            key={s.n}
            onClick={() => { if (s.n <= step) setStep(s.n as 1|2|3|4|5); }}
            className={`px-3 py-1.5 rounded-[6px] text-[12px] font-medium border transition-colors ${
              step === s.n
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                : step > s.n
                ? 'border-[rgba(34,197,94,0.3)] bg-[var(--success-soft)] text-[#86efac]'
                : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-muted)]'
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>

      {err && <div className="gl-alert gl-alert-danger">{err}</div>}
      {notice && <div className="gl-alert gl-alert-success">{notice}</div>}

      {step === 1 && (
        <div className="flex flex-col gap-4">
          <div className="gl-surface p-4 flex flex-col gap-3">
            <div className="text-[13px] font-semibold">Destination &amp; Publishing Mode</div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="flex flex-col gap-1">
                <label className="text-[11.5px] text-[var(--text-secondary)]">Repository</label>
                <select className="gl-select" value={owner && repo ? `${owner}/${repo}` : ''} onChange={(e) => {
                  const f = repos.find((r) => r.full_name === e.target.value);
                  if (f) { setOwner(f.owner); setRepo(f.name); setBranch(f.default_branch || 'main'); }
                }}>
                  <option value="">Select repository...</option>
                  {repos.map((r) => <option key={r.full_name} value={r.full_name}>{r.full_name}</option>)}
                </select>
              </div>
              <div className="flex flex-col gap-1">
                <label className="text-[11.5px] text-[var(--text-secondary)]">Branch</label>
                <input className="gl-input font-mono-ui" value={branch} onChange={(e) => setBranch(e.target.value)} />
              </div>
              <div className="flex flex-col gap-1">
                <label className="text-[11.5px] text-[var(--text-secondary)]">Publishing Mode</label>
                <select className="gl-select" value={mode} onChange={(e) => setMode(e.target.value)}>
                  <option value="preserve_existing">A. Preserve Existing Files</option>
                  <option value="replace_matching">B. Replace Matching Files</option>
                  <option value="sync_directory">C. Synchronize Selected Directory</option>
                  <option value="replace_repository">D. Replace Repository Contents</option>
                </select>
              </div>
            </div>
            {mode === 'sync_directory' && (
              <div className="flex items-center gap-2">
                <label className="text-[12px] text-[var(--text-secondary)]">Remote directory:</label>
                <input className="gl-input font-mono-ui w-[220px]" placeholder="docs" value={syncDir} onChange={(e) => setSyncDir(e.target.value)} />
              </div>
            )}
            {(!owner || !repo) && (
              <div className="gl-alert gl-alert-warning">
                <AlertTriangle size={14} className="shrink-0" />
                No target repository selected yet. You can scan locally now and pick a repository before Final Approval.
              </div>
            )}
            {mode === 'replace_repository' && (
              <div className="gl-alert gl-alert-danger">
                <AlertTriangle size={14} /> Destructive mode: remote files missing from staging will be deleted from <span className="font-mono-ui">{branch}</span>.
              </div>
            )}
          </div>

          <div className="gl-surface p-4 flex flex-col gap-3">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="text-[13px] font-semibold">Source Files &amp; Folders</div>
              <div className="flex items-center gap-2">
                <button className="gl-btn" onClick={() => pickFiles(false)}><FilePlus2 size={13} /> Add Files</button>
                <button className="gl-btn" onClick={() => pickFiles(true)}><FolderPlus size={13} /> Add Folders</button>
                {mappings.length > 0 && <button className="gl-btn gl-btn-ghost gl-btn-sm" onClick={() => setMappings([])}>Clear</button>}
              </div>
            </div>

            <div
              className="gl-dropzone"
              data-drag={dragging ? 'true' : 'false'}
              onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                if (e.dataTransfer.files?.length) sendDroppedFiles(e.dataTransfer.files);
              }}
            >
              <UploadCloud size={22} className="mx-auto mb-2 text-[var(--text-muted)]" />
              <div className="text-[12.5px] text-[var(--text-secondary)]">Drop files or folders here, or use the pickers above.</div>
            </div>

            {mappings.length > 0 && (
              <div className="overflow-x-auto">
                <table className="gl-table">
                  <thead>
                    <tr>
                      <th>Local Path</th>
                      <th>Type</th>
                      <th>Structure</th>
                      <th>Destination Prefix</th>
                      <th>Repo Target</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {mappings.map((m, idx) => {
                      const isZip = Boolean(m.is_zip || (!m.is_directory && m.local_path.toLowerCase().endsWith('.zip')));
                      const cleanPrefix = m.dest_prefix.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
                      const baseName = m.local_path.split(/[\\/]/).pop() || m.local_path;
                      const fallbackFolder = m.default_folder_name || (isZip ? baseName.replace(/\.zip$/i, '') : baseName);
                      const repoTarget = m.is_directory
                        ? (cleanPrefix ? `${cleanPrefix}/...` : '/ (root contents)')
                        : (isZip && m.extract_zip)
                        ? (cleanPrefix ? `${cleanPrefix}/... (unpacked)` : '/... (unpacked)')
                        : (cleanPrefix ? `${cleanPrefix}/${baseName}` : baseName);

                      return (
                        <tr key={m.local_path}>
                          <td className="font-mono-ui selectable max-w-[280px] truncate" title={m.local_path}>{m.local_path}</td>
                          <td>
                            <span className={`gl-badge ${m.is_directory ? 'gl-badge-accent' : isZip ? 'gl-badge-warning' : ''}`}>
                              {m.is_directory ? 'Folder' : isZip ? 'ZIP Archive' : 'File'}
                            </span>
                          </td>
                          <td>
                            {m.is_directory ? (
                              <button
                                className="gl-btn gl-btn-sm"
                                onClick={() => {
                                  const copy = [...mappings];
                                  copy[idx] = {
                                    ...copy[idx],
                                    dest_prefix: cleanPrefix ? '' : fallbackFolder
                                  };
                                  setMappings(copy);
                                }}
                              >
                                {cleanPrefix ? 'Flatten to root' : `Keep folder (${fallbackFolder}/)`}
                              </button>
                            ) : isZip ? (
                              <button
                                className={`gl-btn gl-btn-sm ${m.extract_zip ? 'gl-btn-primary' : ''}`}
                                onClick={() => {
                                  const nextExtract = !m.extract_zip;
                                  const copy = [...mappings];
                                  copy[idx] = {
                                    ...copy[idx],
                                    is_zip: true,
                                    extract_zip: nextExtract,
                                    dest_prefix: nextExtract ? (cleanPrefix || fallbackFolder) : ''
                                  };
                                  setMappings(copy);
                                }}
                              >
                                {m.extract_zip ? 'Unpack as folder' : 'Keep .zip file'}
                              </button>
                            ) : (
                              <span className="text-[11.5px] text-[var(--text-muted)]">Direct file</span>
                            )}
                          </td>
                          <td>
                            <input
                              className="gl-input !h-[26px] font-mono-ui w-[170px]"
                              placeholder="(repo root)"
                              value={m.dest_prefix}
                              onChange={(e) => {
                                const copy = [...mappings];
                                copy[idx] = { ...copy[idx], dest_prefix: e.target.value };
                                setMappings(copy);
                              }}
                            />
                          </td>
                          <td className="font-mono-ui text-[11.5px] text-[#93c5fd] whitespace-nowrap">{repoTarget}</td>
                          <td>
                            <button className="gl-btn gl-btn-ghost gl-btn-sm text-[#fca5a5]" onClick={() => setMappings(mappings.filter((_, i) => i !== idx))}>
                              <Trash2 size={12} />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="flex items-center justify-between">
            <span className="text-[12px] text-[var(--text-muted)]">Original local files remain untouched; cleaning occurs in isolated staging.</span>
            <button className="gl-btn gl-btn-primary" disabled={busy || !mappings.length} onClick={runScan}>
              <ShieldCheck size={14} /> {busy ? 'Scanning...' : 'Run Security Scan'}
            </button>
          </div>
        </div>
      )}

      {step === 2 && scanData && (
        <div className="flex flex-col gap-3">
          <SecurityCleanerWorkspace
            scan={scanData}
            stats={stats}
            certMode={certMode}
            includeDist={includeDist}
            largeFiles={largeFiles}
            onOpenInExplorer={onOpenInExplorer}
            onNotify={(msg, isErr) => {
              if (isErr) { setErr(msg); }
              else { setErr(''); setNotice(msg); }
            }}
            onScanUpdate={(patch) => {
              if (patch.stats) setStats(patch.stats);
              if (patch.cert_mode) setCertMode(patch.cert_mode);
              if (typeof patch.include_dist === 'boolean') setIncludeDist(patch.include_dist);
              setScanData((prev) => prev ? {
                ...prev,
                cert_findings: patch.cert_findings ?? prev.cert_findings,
                cert_summary: patch.cert_summary ?? prev.cert_summary,
                findings: patch.findings ?? prev.findings
              } : prev);
            }}
          />

          <div className="flex justify-between">
            <button className="gl-btn" onClick={() => setStep(1)}>Back</button>
            <button className="gl-btn gl-btn-primary" disabled={busy} onClick={generateDiff}>Review Diff Report</button>
          </div>
        </div>
      )}

      {step === 3 && diffReport && (
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="gl-surface px-4 py-3"><div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">Included / Selected</div><div className="font-display text-[17px] font-semibold mt-0.5">{diffReport.summary.files_included} / {diffReport.summary.files_selected}</div></div>
            <div className="gl-surface px-4 py-3"><div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">Excluded</div><div className="font-display text-[17px] font-semibold mt-0.5">{diffReport.summary.files_excluded}</div></div>
            <div className="gl-surface px-4 py-3"><div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">Modified / Sanitized</div><div className="font-display text-[17px] font-semibold mt-0.5">{diffReport.summary.files_modified} / {diffReport.summary.secrets_sanitized}</div></div>
            <div className="gl-surface px-4 py-3"><div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">Final Size</div><div className="font-display text-[17px] font-semibold mt-0.5 font-mono-ui">{formatBytes(diffReport.summary.final_publishing_size)}</div></div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-[minmax(300px,42%)_minmax(0,1fr)] gap-3 items-start">
            <div className="gl-surface max-h-[420px] overflow-y-auto">
              <table className="gl-table">
                <thead><tr><th>Path</th><th>Operation</th><th></th></tr></thead>
                <tbody>
                  {diffReport.file_diffs.map((fd, i) => (
                    <tr
                      key={`${fd.destination_path}_${i}`}
                      data-selected={selectedDiffIdx === i ? 'true' : undefined}
                      onClick={() => setSelectedDiffIdx(i)}
                      className="cursor-pointer"
                    >
                      <td className="font-mono-ui text-[11.5px]">{fd.destination_path}</td>
                      <td>
                        <span className={`gl-badge ${fd.operation === 'sanitized' ? 'gl-badge-accent' : fd.operation === 'excluded' ? 'gl-badge-warning' : fd.operation === 'remote_delete' ? 'gl-badge-danger' : ''}`}>
                          {fd.operation}
                        </span>
                      </td>
                      <td>
                        {fd.operation === 'excluded' && (
                          <button className="gl-btn gl-btn-sm" onClick={(e) => { e.stopPropagation(); fileAction('restore', fd.destination_path); }}><RotateCcw size={11} /> Restore</button>
                        )}
                        {(fd.operation === 'sanitized' || fd.operation === 'modified') && (
                          <button className="gl-btn gl-btn-sm" onClick={(e) => { e.stopPropagation(); fileAction('undo', fd.destination_path); }}><Undo2 size={11} /> Undo</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="gl-surface p-4">
              {diffReport.file_diffs[selectedDiffIdx] && (
                <div className="flex flex-col gap-2">
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    <strong className="text-[var(--text-primary)]">Reason:</strong> {diffReport.file_diffs[selectedDiffIdx].reason}
                  </div>
                  <DiffViewer
                    path={diffReport.file_diffs[selectedDiffIdx].destination_path}
                    lines={diffReport.file_diffs[selectedDiffIdx].lines}
                  />
                </div>
              )}
            </div>
          </div>

          <div className="flex justify-between">
            <button className="gl-btn" onClick={() => setStep(2)}>Back</button>
            <button className="gl-btn gl-btn-primary" disabled={busy} onClick={() => runFinalGate()}>Run Final Security Gate</button>
          </div>
        </div>
      )}

      {step === 4 && gateReport && (() => {
        const missingRepo = !gateReport.plan.owner || !gateReport.plan.repo;
        const missingMsg = !commitMsg.trim();
        const needsDestrConfirm = gateReport.plan.mode === 'replace_repository' && !confirmDestructive;
        const needsOverride = gateReport.blocked && !overrideCriticals;
        const blockerReason = missingRepo
          ? 'Select a target repository before publishing.'
          : missingMsg
          ? 'Enter a commit message.'
          : needsDestrConfirm
          ? 'Confirm destructive deletion of remote files.'
          : needsOverride
          ? 'Resolve failed gate checks or explicitly override remaining warnings.'
          : '';
        const publishDisabled = busy || Boolean(blockerReason);

        return (
        <div className="flex flex-col gap-3">
          <div className={`gl-alert ${gateReport.passed ? 'gl-alert-success' : 'gl-alert-danger'}`}>
            {gateReport.passed
              ? 'Second security scan passed on the exact final staging files.'
              : `Final security gate blocked (${gateReport.unresolved_criticals} unresolved critical finding(s)).`}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 items-start">
            <div className="gl-surface overflow-hidden">
              <table className="gl-table">
                <thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>
                <tbody>
                  {gateReport.checks.map((c) => (
                    <tr key={c.name}>
                      <td className="font-medium">{c.name}</td>
                      <td><span className={`gl-badge ${c.passed ? 'gl-badge-success' : 'gl-badge-danger'}`}>{c.passed ? 'PASS' : 'BLOCK'}</span></td>
                      <td className="text-[var(--text-secondary)]">{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="gl-surface p-4 flex flex-col gap-2.5 text-[12.5px]">
              <div className="font-semibold text-[13px]">Final Publishing Summary</div>
              <div className="grid grid-cols-1 sm:grid-cols-[1fr_140px] gap-2">
                <div className="flex flex-col gap-1">
                  <label className="text-[11.5px] text-[var(--text-secondary)]">Target Repository</label>
                  <select
                    className={`gl-select ${missingRepo ? '!border-[rgba(245,158,11,0.55)]' : ''}`}
                    value={owner && repo ? `${owner}/${repo}` : ''}
                    disabled={busy}
                    onChange={(e) => {
                      const f = repos.find((r) => r.full_name === e.target.value);
                      if (f) {
                        const nb = f.default_branch || 'main';
                        setOwner(f.owner);
                        setRepo(f.name);
                        setBranch(nb);
                        runFinalGate({ owner: f.owner, repo: f.name, branch: nb });
                      } else {
                        setOwner('');
                        setRepo('');
                        runFinalGate({ owner: '', repo: '', branch });
                      }
                    }}
                  >
                    <option value="">Select repository...</option>
                    {repos.map((r) => <option key={r.full_name} value={r.full_name}>{r.full_name}</option>)}
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label className="text-[11.5px] text-[var(--text-secondary)]">Branch</label>
                  <input
                    className="gl-input font-mono-ui"
                    value={branch}
                    disabled={busy}
                    onChange={(e) => setBranch(e.target.value)}
                    onBlur={() => {
                      if (owner && repo && branch.trim() && branch !== gateReport.plan.branch) {
                        runFinalGate({ owner, repo, branch: branch.trim() });
                      }
                    }}
                  />
                </div>
              </div>
              <div>Changes: +{gateReport.plan.files_to_add.length} added, ~{gateReport.plan.files_to_modify.length} modified, -{gateReport.plan.files_to_delete.length} deleted</div>
              <div>Size: <span className="font-mono-ui">{formatBytes(gateReport.plan.estimated_size)}</span></div>
              <label className="text-[11.5px] text-[var(--text-secondary)] mt-1">Commit Message</label>
              <input className="gl-input" value={commitMsg} onChange={(e) => setCommitMsg(e.target.value)} />
              {gateReport.plan.mode === 'replace_repository' && (
                <label className="flex items-center gap-2 text-[#fca5a5] text-[12px] cursor-pointer">
                  <input type="checkbox" checked={confirmDestructive} onChange={(e) => setConfirmDestructive(e.target.checked)} />
                  Confirm deletion of {gateReport.plan.files_to_delete.length} remote file(s).
                </label>
              )}
              {gateReport.blocked && (
                <label className="flex items-center gap-2 text-[#fcd34d] text-[12px] cursor-pointer">
                  <input type="checkbox" checked={overrideCriticals} onChange={(e) => setOverrideCriticals(e.target.checked)} />
                  Explicitly override remaining gate warnings (logged).
                </label>
              )}
            </div>
          </div>

          {busy && (
            <div className="gl-surface p-3 flex flex-col gap-1.5">
              <div className="flex justify-between text-[12px]"><span className="text-[var(--text-secondary)]">{progress.stage}</span><span className="font-mono-ui">{progress.pct}%</span></div>
              <div className="gl-progress"><div className="gl-progress-fill" style={{ width: `${progress.pct}%` }} /></div>
            </div>
          )}

          <div className="flex items-center justify-between gap-3 flex-wrap">
            <button className="gl-btn" disabled={busy} onClick={() => setStep(3)}>Back</button>
            <div className="flex items-center gap-3 flex-wrap">
              {blockerReason && (
                <span className="text-[12px] text-[#fcd34d] flex items-center gap-1.5">
                  <AlertTriangle size={13} className="shrink-0" /> {blockerReason}
                </span>
              )}
              <button
                className="gl-btn gl-btn-primary"
                disabled={publishDisabled}
                onClick={publishNow}
              >
                {busy ? 'Publishing...' : 'Approve & Publish'}
              </button>
            </div>
          </div>
        </div>
        );
      })()}

      {step === 5 && publishResult && (
        <div className="gl-surface p-6 flex flex-col gap-3 max-w-[560px]">
          <div className="flex items-center gap-2 text-[#86efac] font-display text-[16px] font-semibold">
            <CheckCircle2 size={18} /> Published Successfully
          </div>
          <div className="text-[12.5px] font-mono-ui text-[var(--text-secondary)] selectable">Commit: {publishResult.commit_sha}</div>
          <div className="flex items-center gap-2 mt-2">
            {publishResult.commit_url && (
              <button className="gl-btn gl-btn-primary" onClick={() => rpc('shell.open_url', { url: publishResult.commit_url })}>
                <ExternalLink size={13} /> Open on GitHub
              </button>
            )}
            <button className="gl-btn" onClick={() => { setStep(1); setMappings([]); setPublishResult(null); }}>
              New Upload
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
