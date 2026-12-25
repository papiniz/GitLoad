import React, { useEffect, useState } from 'react';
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
  confidence: string;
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
  rescan_counts: { total_files: number; critical: number; high: number; medium: number; low: number; cert_files: number };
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

const EMPTY_CERT_SUMMARY: CertSummary = {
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
  const [progress, setProgress] = useState<{ pct: number; stage: string }>({ pct: 0, stage: '' });

  // Scan state
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [certFindings, setCertFindings] = useState<CertFinding[]>([]);
  const [certSummary, setCertSummary] = useState<CertSummary>(EMPTY_CERT_SUMMARY);
  const [certMode, setCertMode] = useState(defaultCertMode || 'manual_review');
  const [largeFiles, setLargeFiles] = useState<LargeFile[]>([]);
  const [projectType, setProjectType] = useState('');
  const [insideGitRepo, setInsideGitRepo] = useState(false);

  // Diff & Gate & Publish state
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
    } catch (e) {
      setErr((e as Error).message);
    }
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
      setCertSummary(res.cert_summary || EMPTY_CERT_SUMMARY);
      setLargeFiles(res.large_files || []);
      setProjectType(res.inferred_project_type || '');
      setInsideGitRepo(Boolean(res.inside_git_repo));
      setStep(2);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const applyPolicy = async (policy: 'safe' | 'recommended' | 'manual') => {
    setErr(''); setBusy(true);
    try {
      const res = await rpc<{ files_excluded: number; secrets_sanitized: number; notes: string[]; git_history_revocation_warning: boolean }>(
        'sanitizer.apply_policy', { policy }
      );
      setNotice(`Policy applied: ${res.files_excluded} file(s) excluded, ${res.secrets_sanitized} secret(s) sanitized.` +
        (res.git_history_revocation_warning ? ' Warning: revoke previously committed secrets!' : ''));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const applyCertMode = async (newMode: string) => {
    setCertMode(newMode);
    try {
      const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary }>(
        'sanitizer.apply_cert_filter', { mode: newMode }
      );
      setCertFindings(res.cert_findings);
      setCertSummary(res.cert_summary);
    } catch (e) { setErr((e as Error).message); }
  };

  const setCertDecision = async (repoPath: string, decision: string) => {
    try {
      const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary }>(
        'sanitizer.apply_cert_filter', { mode: certMode, overrides: { [repoPath]: decision } }
      );
      setCertFindings(res.cert_findings);
      setCertSummary(res.cert_summary);
    } catch (e) { setErr((e as Error).message); }
  };

  const fileAction = async (action: string, repoPath: string, extra: Record<string, unknown> = {}) => {
    try {
      await rpc('sanitizer.file_action', { action, repo_path: repoPath, ...extra });
      setNotice(`Applied '${action}' on ${repoPath}`);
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
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const runFinalGate = async () => {
    setErr(''); setBusy(true);
    try {
      const res = await rpc<GateReport>('gate.run');
      setGateReport(res);
      setConfirmDestructive(false);
      setOverrideCriticals(false);
      setStep(4);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const publishNow = async () => {
    setErr(''); setBusy(true);
    setProgress({ pct: 2, stage: 'Starting publish...' });
    try {
      const res = await rpc<{ commit_sha: string; commit_url: string; remote_verified: boolean }>('upload.publish', {
        commit_message: commitMsg,
        confirm_destructive: confirmDestructive,
        override_criticals: overrideCriticals
      });
      setPublishResult(res);
      setStep(5);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const onSelectRepoCombo = (full: string) => {
    const found = repos.find((r) => r.full_name === full);
    if (found) {
      setOwner(found.owner);
      setRepo(found.name);
      setBranch(found.default_branch || 'main');
    }
  };

  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="stepper">
        {[
          { n: 1, label: '1. Select & Map' },
          { n: 2, label: '2. Scan & Clean' },
          { n: 3, label: '3. Diff Report' },
          { n: 4, label: '4. Final Approval' },
          { n: 5, label: '5. Published' }
        ].map((s) => (
          <button
            key={s.n}
            className={`step-pill ${step === s.n ? 'active' : step > s.n ? 'done' : ''}`}
            onClick={() => { if (s.n <= step) setStep(s.n as 1|2|3|4|5); }}
          >
            {s.label}
          </button>
        ))}
      </div>

      {err && <div className="alert alert-danger">{err}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      {/* STEP 1: Select & Map */}
      {step === 1 && (
        <div className="col" style={{ gap: 12 }}>
          <div className="panel">
            <div className="panel-title" style={{ marginBottom: 8 }}>Target Repository &amp; Publishing Mode</div>
            <div className="grid-3">
              <div className="col" style={{ gap: 4 }}>
                <label className="muted">Repository</label>
                <select className="select" value={owner && repo ? `${owner}/${repo}` : ''} onChange={(e) => onSelectRepoCombo(e.target.value)}>
                  <option value="">Select repository...</option>
                  {repos.map((r) => <option key={r.full_name} value={r.full_name}>{r.full_name}</option>)}
                </select>
              </div>
              <div className="col" style={{ gap: 4 }}>
                <label className="muted">Branch</label>
                <input className="input mono" value={branch} onChange={(e) => setBranch(e.target.value)} />
              </div>
              <div className="col" style={{ gap: 4 }}>
                <label className="muted">Publishing Mode</label>
                <select className="select" value={mode} onChange={(e) => setMode(e.target.value)}>
                  <option value="preserve_existing">A. Preserve Existing Files</option>
                  <option value="replace_matching">B. Replace Matching Files</option>
                  <option value="sync_directory">C. Synchronize Selected Directory</option>
                  <option value="replace_repository">D. Replace Repository Contents (Destructive)</option>
                </select>
              </div>
            </div>
            {mode === 'sync_directory' && (
              <div className="row" style={{ marginTop: 8 }}>
                <label className="muted">Remote directory to sync:</label>
                <input className="input mono" placeholder="e.g. docs" value={syncDir} onChange={(e) => setSyncDir(e.target.value)} />
              </div>
            )}
            {mode === 'replace_repository' && (
              <div className="alert alert-danger" style={{ marginTop: 8 }}>
                Destructive mode: remote files not present in the staged selection will be deleted from branch <span className="mono">{branch}</span>. Explicit confirmation will be required.
              </div>
            )}
          </div>

          <div className="panel">
            <div className="panel-header">
              <div className="panel-title">Local Files &amp; Folders</div>
              <div className="row">
                <button className="btn" onClick={() => pickFiles(false)}>Add Files</button>
                <button className="btn" onClick={() => pickFiles(true)}>Add Folders</button>
                {mappings.length > 0 && <button className="btn btn-sm" onClick={() => setMappings([])}>Clear</button>}
              </div>
            </div>

            <div
              className={`dropzone ${dragging ? 'dragging' : ''}`}
              onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                if (e.dataTransfer.files?.length) sendDroppedFiles(e.dataTransfer.files);
              }}
            >
              <div className="muted">Drag and drop files or folders here, or use Add Files / Add Folders.</div>
            </div>

            {mappings.length > 0 && (
              <table className="table" style={{ marginTop: 10 }}>
                <thead>
                  <tr><th>Local Path</th><th>Type</th><th>Destination Path Prefix</th><th></th></tr>
                </thead>
                <tbody>
                  {mappings.map((m, idx) => (
                    <tr key={m.local_path}>
                      <td className="mono">{m.local_path}</td>
                      <td className="muted">{m.is_directory ? 'Folder' : 'File'}</td>
                      <td>
                        <input
                          className="input mono"
                          style={{ height: 26, width: 200 }}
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
                        <button className="btn btn-sm btn-danger" onClick={() => setMappings(mappings.filter((_, i) => i !== idx))}>
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="row-between">
            <span className="muted">Original local files are never modified. All cleaning happens in an isolated staging workspace.</span>
            <button className="btn btn-primary" disabled={busy || !mappings.length} onClick={runScan}>
              {busy ? 'Scanning...' : 'Run Security Scan'}
            </button>
          </div>
        </div>
      )}

      {/* STEP 2: Scan & Clean + Optional Certificate & Signing Files */}
      {step === 2 && (
        <div className="col" style={{ gap: 12 }}>
          <div className="panel">
            <div className="row-between">
              <div className="row">
                <div className="panel-title">Project Analysis</div>
                <span className="badge badge-accent">type: {projectType || 'general'}</span>
                <span className="badge">{findings.length} finding(s)</span>
              </div>
              <div className="row">
                <button className="btn btn-sm" disabled={busy} onClick={() => applyPolicy('safe')}>Auto Safe Exclusions</button>
                <button className="btn btn-sm btn-accent" disabled={busy} onClick={() => applyPolicy('recommended')}>Recommended Cleanup</button>
                <button className="btn btn-sm" disabled={busy} onClick={() => applyPolicy('manual')}>Manual Only</button>
              </div>
            </div>
            {insideGitRepo && (
              <div className="alert alert-warning" style={{ marginTop: 8, marginBottom: 0 }}>
                Source belongs to a local Git repository. Removing a secret from the next upload does not erase it from prior Git history — revoke any previously committed credentials.
              </div>
            )}
          </div>

          {largeFiles.length > 0 && (
            <div className="panel">
              <div className="panel-title" style={{ marginBottom: 6 }}>Large Files &amp; Git LFS Assessment</div>
              <table className="table">
                <thead><tr><th>Path</th><th>Size</th><th>Recommended</th><th>Notes</th><th>LFS</th></tr></thead>
                <tbody>
                  {largeFiles.map((lf) => (
                    <tr key={lf.repo_path}>
                      <td className="mono">{lf.repo_path}</td>
                      <td>{lf.size_formatted}</td>
                      <td><span className="badge badge-warning">{lf.recommended_method}</span></td>
                      <td className="muted">{lf.limitation_note}</td>
                      <td>
                        <button className="btn btn-sm" onClick={() => fileAction('set_lfs', lf.repo_path, { enabled: true })}>
                          Track LFS
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Dedicated OPTIONAL Certificate & Signing Files section */}
          <CertFilterPanel
            mode={certMode}
            findings={certFindings}
            summary={certSummary}
            onModeChange={applyCertMode}
            onDecisionChange={setCertDecision}
          />

          <div className="panel">
            <div className="panel-title" style={{ marginBottom: 8 }}>Security, Privacy &amp; Unnecessary File Findings</div>
            {findings.length === 0 ? (
              <div className="muted">No security, privacy, or unnecessary file issues detected.</div>
            ) : (
              <table className="table">
                <thead>
                  <tr><th>Severity</th><th>File</th><th>Rule</th><th>Snippet (Redacted)</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {findings.slice(0, 150).map((f) => (
                    <tr key={f.id}>
                      <td><span className={`badge badge-${f.severity}`}>{f.severity}</span></td>
                      <td className="mono">{f.repo_path}{f.line > 0 ? `:${f.line}` : ''}</td>
                      <td>
                        <div>{f.rule_name}</div>
                        <div className="dim" style={{ fontSize: 11 }}>{f.description}</div>
                      </td>
                      <td className="mono muted">{f.redacted_snippet || '—'}</td>
                      <td>
                        <div className="row">
                          {f.suggested_action === 'replace_secret' && f.line > 0 && (
                            <button className="btn btn-sm btn-accent" onClick={() => fileAction('replace_secret', f.repo_path, { line: f.line, placeholder: f.suggested_placeholder })}>
                              Sanitize
                            </button>
                          )}
                          {f.line > 0 && (
                            <button className="btn btn-sm" onClick={() => fileAction('remove_line', f.repo_path, { line: f.line })}>
                              Rm Line
                            </button>
                          )}
                          <button className="btn btn-sm" onClick={() => fileAction('exclude', f.repo_path, { reason: f.description })}>
                            Exclude
                          </button>
                          <button className="btn btn-sm" onClick={() => fileAction('keep', f.repo_path)}>
                            Keep
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="row-between">
            <button className="btn" onClick={() => setStep(1)}>Back</button>
            <button className="btn btn-primary" disabled={busy} onClick={generateDiff}>
              Generate Before/After Diff Report
            </button>
          </div>
        </div>
      )}

      {/* STEP 3: Before/After Diff Report */}
      {step === 3 && diffReport && (
        <div className="col" style={{ gap: 12 }}>
          <div className="grid-4">
            <div className="stat-box"><div className="stat-label">Selected / Included</div><div className="stat-val">{diffReport.summary.files_selected} / {diffReport.summary.files_included}</div></div>
            <div className="stat-box"><div className="stat-label">Excluded / Unnecessary</div><div className="stat-val">{diffReport.summary.files_excluded} / {diffReport.summary.unnecessary_files_excluded}</div></div>
            <div className="stat-box"><div className="stat-label">Modified / Sanitized</div><div className="stat-val">{diffReport.summary.files_modified} / {diffReport.summary.secrets_sanitized}</div></div>
            <div className="stat-box"><div className="stat-label">Publishing Size</div><div className="stat-val">{formatBytes(diffReport.summary.final_publishing_size)}</div><div className="dim" style={{ fontSize: 11 }}>was {formatBytes(diffReport.summary.total_original_size)}</div></div>
          </div>

          <div className="panel">
            <div className="panel-title" style={{ marginBottom: 6 }}>CERTIFICATE &amp; SIGNING FILES</div>
            <div className="row">
              <span className="badge">Detected: {diffReport.certificate_summary.detected_certificate_files}</span>
              <span className="badge badge-critical">Private keys: {diffReport.certificate_summary.detected_private_key_files}</span>
              <span className="badge badge-success">Included: {diffReport.certificate_summary.included_files}</span>
              <span className="badge badge-warning">Excluded: {diffReport.certificate_summary.excluded_files}</span>
              <span className="badge badge-accent">Manually approved: {diffReport.certificate_summary.manually_approved_files}</span>
              <span className="badge">Unknown crypto: {diffReport.certificate_summary.unknown_crypto_files}</span>
            </div>
          </div>

          <div className="grid-2" style={{ alignItems: 'start' }}>
            <div className="panel" style={{ maxHeight: 420, overflowY: 'auto' }}>
              <div className="panel-title" style={{ marginBottom: 8 }}>File-Level Diff ({diffReport.file_diffs.length})</div>
              <table className="table">
                <thead><tr><th>Path</th><th>Op</th><th>Size</th><th></th></tr></thead>
                <tbody>
                  {diffReport.file_diffs.map((fd, i) => (
                    <tr key={`${fd.destination_path}_${i}`} onClick={() => setSelectedDiffIdx(i)} style={{ cursor: 'pointer', background: selectedDiffIdx === i ? '#1c2128' : undefined }}>
                      <td className="mono">{fd.destination_path}</td>
                      <td>
                        <span className={`badge ${fd.operation === 'sanitized' ? 'badge-accent' : fd.operation === 'excluded' ? 'badge-warning' : fd.operation === 'remote_delete' ? 'badge-danger' : ''}`}>
                          {fd.operation}
                        </span>
                      </td>
                      <td className="muted">{formatBytes(fd.final_size)}</td>
                      <td>
                        {fd.operation === 'excluded' && (
                          <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); fileAction('restore', fd.destination_path); }}>Restore</button>
                        )}
                        {(fd.operation === 'sanitized' || fd.operation === 'modified') && (
                          <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); fileAction('undo', fd.destination_path); }}>Undo</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="panel">
              <div className="panel-title" style={{ marginBottom: 6 }}>Content Diff (Secrets Redacted)</div>
              {diffReport.file_diffs[selectedDiffIdx] && (
                <div className="col">
                  <div className="muted">
                    <strong>Reason:</strong> {diffReport.file_diffs[selectedDiffIdx].reason} — {diffReport.file_diffs[selectedDiffIdx].status}
                  </div>
                  <DiffViewer
                    path={diffReport.file_diffs[selectedDiffIdx].destination_path}
                    lines={diffReport.file_diffs[selectedDiffIdx].lines}
                  />
                </div>
              )}
            </div>
          </div>

          <div className="row-between">
            <button className="btn" onClick={() => setStep(2)}>Back to Scan</button>
            <button className="btn btn-primary" disabled={busy} onClick={runFinalGate}>
              Run Final Security Scan &amp; Continue
            </button>
          </div>
        </div>
      )}

      {/* STEP 4: Final Security Gate & Approval */}
      {step === 4 && gateReport && (
        <div className="col" style={{ gap: 12 }}>
          <div className={`alert ${gateReport.passed ? 'alert-success' : 'alert-danger'}`}>
            {gateReport.passed
              ? 'Second security scan PASSED on exact final staging files.'
              : `Final Security Gate BLOCKED (${gateReport.unresolved_criticals} unresolved critical finding(s)).`}
          </div>

          <div className="grid-2" style={{ alignItems: 'start' }}>
            <div className="panel">
              <div className="panel-title" style={{ marginBottom: 8 }}>Final Security Gate Checks</div>
              <table className="table">
                <thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>
                <tbody>
                  {gateReport.checks.map((c) => (
                    <tr key={c.name}>
                      <td>{c.name}</td>
                      <td><span className={`badge ${c.passed ? 'badge-success' : 'badge-danger'}`}>{c.passed ? 'PASS' : 'BLOCK'}</span></td>
                      <td className="muted">{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="panel">
              <div className="panel-title" style={{ marginBottom: 8 }}>Publishing Summary &amp; Final Approval</div>
              <div className="col" style={{ fontSize: 12 }}>
                <div><strong>Repository:</strong> <span className="mono">{gateReport.plan.owner}/{gateReport.plan.repo}</span></div>
                <div><strong>Branch:</strong> <span className="mono">{gateReport.plan.branch}</span></div>
                <div><strong>Mode:</strong> {gateReport.plan.mode}</div>
                <div><strong>Files Added:</strong> {gateReport.plan.files_to_add.length}</div>
                <div><strong>Files Modified:</strong> {gateReport.plan.files_to_modify.length}</div>
                <div><strong>Files Deleted Remotely:</strong> {gateReport.plan.files_to_delete.length}</div>
                <div><strong>Estimated Size:</strong> {formatBytes(gateReport.plan.estimated_size)} {gateReport.plan.requires_git_lfs ? '(Git LFS)' : ''}</div>
                <label className="muted" style={{ marginTop: 6 }}>Commit Message</label>
                <input className="input" value={commitMsg} onChange={(e) => setCommitMsg(e.target.value)} />

                {gateReport.plan.mode === 'replace_repository' && (
                  <label className="row" style={{ color: '#ff7b72', marginTop: 6 }}>
                    <input type="checkbox" checked={confirmDestructive} onChange={(e) => setConfirmDestructive(e.target.checked)} />
                    <span>I understand this will delete {gateReport.plan.files_to_delete.length} remote file(s).</span>
                  </label>
                )}

                {gateReport.blocked && (
                  <label className="row" style={{ color: '#e3b341', marginTop: 6 }}>
                    <input type="checkbox" checked={overrideCriticals} onChange={(e) => setOverrideCriticals(e.target.checked)} />
                    <span>Explicitly override remaining gate warnings (logged).</span>
                  </label>
                )}
              </div>
            </div>
          </div>

          {busy && (
            <div className="panel">
              <div className="row-between" style={{ marginBottom: 6 }}>
                <span className="muted">{progress.stage}</span>
                <span className="mono">{progress.pct}%</span>
              </div>
              <div className="progress-bar"><div className="progress-fill" style={{ width: `${progress.pct}%` }} /></div>
            </div>
          )}

          <div className="row-between">
            <button className="btn" disabled={busy} onClick={() => setStep(3)}>Back to Diff</button>
            <button
              className="btn btn-primary"
              disabled={
                busy ||
                !commitMsg.trim() ||
                !gateReport.plan.owner ||
                !gateReport.plan.repo ||
                (gateReport.blocked && !overrideCriticals) ||
                (gateReport.plan.mode === 'replace_repository' && !confirmDestructive)
              }
              onClick={publishNow}
            >
              {busy ? 'Publishing...' : 'Approve & Publish to GitHub'}
            </button>
          </div>
        </div>
      )}

      {/* STEP 5: Published Result */}
      {step === 5 && publishResult && (
        <div className="panel">
          <div className="panel-title" style={{ color: '#56d364', marginBottom: 8 }}>Published Successfully</div>
          <div className="col">
            <div>Commit SHA: <span className="mono">{publishResult.commit_sha}</span></div>
            <div>Remote Verified: <span className={`badge ${publishResult.remote_verified ? 'badge-success' : 'badge-warning'}`}>{publishResult.remote_verified ? 'Verified' : 'Pending'}</span></div>
            <div className="row" style={{ marginTop: 10 }}>
              {publishResult.commit_url && (
                <button className="btn btn-accent" onClick={() => rpc('shell.open_url', { url: publishResult.commit_url })}>
                  View Commit on GitHub
                </button>
              )}
              <button className="btn" onClick={() => { setStep(1); setMappings([]); setPublishResult(null); }}>
                Start New Upload
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
