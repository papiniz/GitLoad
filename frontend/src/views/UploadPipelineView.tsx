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
import { CertFilterPanel, type CertFinding, type CertSummary } from '../components/CertFilterPanel';
import { DiffViewer, type DiffLine } from '../components/DiffViewer';

interface Mapping {
  local_path: string;
  dest_prefix: string;
  is_directory: boolean;
}

interface SecurityFinding {
  id: string;
  repo_path: string;
  category: string;
  severity: string;
  confidence_label?: string;
  rule_name: string;
  description: string;
  line: number;
  redacted_snippet: string;
  suggested_action: string;
  suggested_placeholder: string;
}

interface LargeFile {
  repo_path: string;
  size_formatted: string;
  requires_lfs: boolean;
  recommended_method: string;
  limitation_note: string;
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
}

const EMPTY_CERT: CertSummary = {
  detected_certificate_files: 0, detected_private_key_files: 0,
  included_files: 0, excluded_files: 0, manually_approved_files: 0,
  unknown_crypto_files: 0, pending_review_files: 0
};

export const UploadPipelineView: React.FC<Props> = ({ repos, initialOwner, initialRepo, initialBranch, defaultCertMode }) => {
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

  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [certFindings, setCertFindings] = useState<CertFinding[]>([]);
  const [certSummary, setCertSummary] = useState<CertSummary>(EMPTY_CERT);
  const [certMode, setCertMode] = useState(defaultCertMode || 'manual_review');
  const [largeFiles, setLargeFiles] = useState<LargeFile[]>([]);
  const [projectType, setProjectType] = useState('');
  const [insideGitRepo, setInsideGitRepo] = useState(false);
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
      const res = await rpc<{
        findings: SecurityFinding[];
        cert_findings: CertFinding[];
        cert_summary: CertSummary;
        large_files: LargeFile[];
        inferred_project_type: string;
        inside_git_repo: boolean;
      }>('scan.run', {
        mappings, owner, repo, branch, mode, sync_remote_dir: syncDir, cert_mode: certMode, create_staging: true
      });
      setFindings(res.findings || []);
      setCertFindings(res.cert_findings || []);
      setCertSummary(res.cert_summary || EMPTY_CERT);
      setLargeFiles(res.large_files || []);
      setProjectType(res.inferred_project_type || '');
      setInsideGitRepo(Boolean(res.inside_git_repo));
      setStep(2);
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const applyPolicy = async (policy: 'safe' | 'recommended' | 'manual') => {
    setErr(''); setBusy(true);
    try {
      const res = await rpc<{ files_excluded: number; secrets_sanitized: number; git_history_revocation_warning: boolean }>(
        'sanitizer.apply_policy', { policy }
      );
      setNotice(`Applied: ${res.files_excluded} excluded, ${res.secrets_sanitized} sanitized.` +
        (res.git_history_revocation_warning ? ' Revoke previously committed credentials.' : ''));
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const applyBuild = async (inc: boolean) => {
    setIncludeDist(inc);
    try {
      const res = await rpc<{ included_distributables: number; excluded_artifacts: number; logs_kept_excluded: number }>(
        'sanitizer.apply_build_filter', { include_distributables: inc }
      );
      setNotice(`Build filter: ${res.included_distributables} distributable(s) included, ${res.excluded_artifacts} excluded (${res.logs_kept_excluded} log(s) kept excluded).`);
    } catch (e) { setErr((e as Error).message); }
  };

  const fileAction = async (action: string, repoPath: string, extra: Record<string, unknown> = {}) => {
    try {
      await rpc('sanitizer.file_action', { action, repo_path: repoPath, ...extra });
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

  const runFinalGate = async () => {
    setErr(''); setBusy(true);
    try {
      const res = await rpc<GateReport>('gate.run');
      setGateReport(res);
      setConfirmDestructive(false);
      setOverrideCriticals(false);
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
              <table className="gl-table">
                <thead><tr><th>Local Path</th><th>Type</th><th>Destination Prefix</th><th></th></tr></thead>
                <tbody>
                  {mappings.map((m, idx) => (
                    <tr key={m.local_path}>
                      <td className="font-mono-ui selectable">{m.local_path}</td>
                      <td className="text-[var(--text-muted)]">{m.is_directory ? 'Folder' : 'File'}</td>
                      <td>
                        <input
                          className="gl-input !h-[26px] font-mono-ui w-[200px]"
                          placeholder="(repo root)"
                          value={m.dest_prefix}
                          onChange={(e) => {
                            const copy = [...mappings];
                            copy[idx] = { ...copy[idx], dest_prefix: e.target.value };
                            setMappings(copy);
                          }}
                        />
                      </td>
                      <td>
                        <button className="gl-btn gl-btn-ghost gl-btn-sm text-[#fca5a5]" onClick={() => setMappings(mappings.filter((_, i) => i !== idx))}>
                          <Trash2 size={12} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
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

      {step === 2 && (
        <div className="flex flex-col gap-3">
          <div className="gl-surface px-4 py-3 flex items-center justify-between flex-wrap gap-2">
            <div className="flex items-center gap-2">
              <span className="text-[13px] font-semibold">Scan &amp; Cleanup</span>
              <span className="gl-badge gl-badge-accent">{projectType || 'general'}</span>
              <span className="gl-badge">{findings.length} finding(s)</span>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <label className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)] mr-2 cursor-pointer">
                <input type="checkbox" className="accent-[#3b82f6]" checked={includeDist} onChange={(e) => applyBuild(e.target.checked)} />
                Include distributables (logs excluded)
              </label>
              <button className="gl-btn gl-btn-sm" disabled={busy} onClick={() => applyPolicy('safe')}>Safe Exclusions</button>
              <button className="gl-btn gl-btn-sm gl-btn-primary" disabled={busy} onClick={() => applyPolicy('recommended')}>Recommended Cleanup</button>
              <button className="gl-btn gl-btn-sm" disabled={busy} onClick={() => applyPolicy('manual')}>Manual</button>
            </div>
          </div>

          {insideGitRepo && (
            <div className="gl-alert gl-alert-warning">
              <AlertTriangle size={14} className="shrink-0" />
              Removing a secret from the next commit does not erase it from prior Git history. Revoke exposed credentials.
            </div>
          )}

          {largeFiles.length > 0 && (
            <div className="gl-surface overflow-hidden">
              <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] text-[12.5px] font-semibold">Large Files &amp; Git LFS</div>
              <table className="gl-table">
                <thead><tr><th>Path</th><th>Size</th><th>Recommended</th><th>Note</th><th></th></tr></thead>
                <tbody>
                  {largeFiles.map((lf) => (
                    <tr key={lf.repo_path}>
                      <td className="font-mono-ui">{lf.repo_path}</td>
                      <td>{lf.size_formatted}</td>
                      <td><span className="gl-badge gl-badge-warning">{lf.recommended_method}</span></td>
                      <td className="text-[var(--text-secondary)]">{lf.limitation_note}</td>
                      <td><button className="gl-btn gl-btn-sm" onClick={() => fileAction('set_lfs', lf.repo_path, { enabled: true })}>Track LFS</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <CertFilterPanel
            mode={certMode}
            findings={certFindings}
            summary={certSummary}
            onModeChange={async (m) => {
              setCertMode(m);
              const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary }>('sanitizer.apply_cert_filter', { mode: m });
              setCertFindings(res.cert_findings); setCertSummary(res.cert_summary);
            }}
            onDecisionChange={async (rp, d) => {
              const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary }>('sanitizer.apply_cert_filter', { mode: certMode, overrides: { [rp]: d } });
              setCertFindings(res.cert_findings); setCertSummary(res.cert_summary);
            }}
          />

          <div className="gl-surface overflow-hidden">
            <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] text-[12.5px] font-semibold">Findings</div>
            {findings.length === 0 ? (
              <div className="p-4 text-[var(--text-muted)]">No findings detected.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="gl-table">
                  <thead><tr><th>Severity</th><th>File</th><th>Rule</th><th>Snippet</th><th>Actions</th></tr></thead>
                  <tbody>
                    {findings.slice(0, 150).map((f) => (
                      <tr key={f.id}>
                        <td><span className={`gl-badge gl-badge-${f.severity}`}>{f.severity}</span></td>
                        <td className="font-mono-ui">{f.repo_path}{f.line > 0 ? `:${f.line}` : ''}</td>
                        <td>
                          <div className="font-medium">{f.rule_name}</div>
                          <div className="text-[11px] text-[var(--text-muted)]">{f.description}</div>
                        </td>
                        <td className="font-mono-ui text-[11px] text-[var(--text-muted)]">{f.redacted_snippet || '—'}</td>
                        <td>
                          <div className="flex items-center gap-1">
                            {f.suggested_action === 'replace_secret' && f.line > 0 && (
                              <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={() => fileAction('replace_secret', f.repo_path, { line: f.line, placeholder: f.suggested_placeholder })}>Sanitize</button>
                            )}
                            <button className="gl-btn gl-btn-sm" onClick={() => fileAction('exclude', f.repo_path, { reason: f.description })}>Exclude</button>
                            <button className="gl-btn gl-btn-sm gl-btn-ghost" onClick={() => fileAction('keep', f.repo_path)}>Keep</button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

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
            <button className="gl-btn gl-btn-primary" disabled={busy} onClick={runFinalGate}>Run Final Security Gate</button>
          </div>
        </div>
      )}

      {step === 4 && gateReport && (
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
              <div>Repository: <span className="font-mono-ui">{gateReport.plan.owner}/{gateReport.plan.repo}</span></div>
              <div>Branch: <span className="font-mono-ui">{gateReport.plan.branch}</span></div>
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

          <div className="flex justify-between">
            <button className="gl-btn" disabled={busy} onClick={() => setStep(3)}>Back</button>
            <button
              className="gl-btn gl-btn-primary"
              disabled={busy || !commitMsg.trim() || !gateReport.plan.owner || !gateReport.plan.repo ||
                (gateReport.blocked && !overrideCriticals) || (gateReport.plan.mode === 'replace_repository' && !confirmDestructive)}
              onClick={publishNow}
            >
              {busy ? 'Publishing...' : 'Approve & Publish'}
            </button>
          </div>
        </div>
      )}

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
