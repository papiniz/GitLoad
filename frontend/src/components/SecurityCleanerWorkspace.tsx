import React, { useMemo, useState } from 'react';
import {
  Sparkles,
  ShieldCheck,
  Eraser,
  Trash2,
  FolderMinus,
  MapPinOff,
  Copy,
  FileCode2,
  RotateCcw,
  Undo2,
  CheckCircle2,
  Flag,
  ChevronDown,
  ChevronRight,
  Search,
  AlertTriangle,
  FilePlus2,
  Ban,
  PlusCircle,
  Cpu
} from 'lucide-react';
import { formatBytes, rpc } from '../bridge/api';
import { CertFilterPanel, type CertFinding, type CertSummary } from './CertFilterPanel';

export interface PeMetadata {
  is_pe: boolean;
  is_64bit: boolean;
  machine_arch: string;
  subsystem_name: string;
  timestamp: number;
  timestamp_iso: string;
  section_count: number;
  has_authenticode: boolean;
  authenticode_size: number;
  has_debug_directory: boolean;
  pdb_path: string;
  pdb_leaks_local_path: boolean;
}

export interface DetailedFinding {
  id: string;
  repo_path: string;
  file_name: string;
  category: string;
  severity: string;
  confidence: string;
  confidence_label: string;
  detection_method: string;
  rule_name: string;
  description: string;
  classification_reason: string;
  recommended_action_text: string;
  upload_status: string;
  line: number;
  redacted_snippet: string;
  suggested_action: string;
  suggested_placeholder: string;
  pe_metadata?: PeMetadata | null;
}

export interface ScanFile {
  repo_path: string;
  extension: string;
  size_bytes: number;
  is_binary?: boolean;
  purpose: string;
  build_kind: string;
  purpose_reason: string;
  duplicate_of?: string;
  pe_info?: PeMetadata | null;
}

export interface StagingStats {
  included_count: number;
  excluded_count: number;
  sanitized_count: number;
  modified_count: number;
  kept_count: number;
  duplicate_count: number;
  active_critical: number;
  active_high: number;
  active_medium: number;
  active_low: number;
  active_priv_certs: number;
  original_bytes: number;
  final_bytes: number;
  bytes_saved: number;
  security_score: number;
  security_grade: string;
  file_ops: Record<string, string>;
}

export interface ScanResponse {
  files: ScanFile[];
  findings: DetailedFinding[];
  cert_findings: CertFinding[];
  cert_summary: CertSummary;
  unsupported_types: string[];
  scan_errors: string[];
  inferred_project_type?: string;
  inside_git_repo?: boolean;
  security_score?: number;
  security_grade?: string;
  telemetry: {
    duration_ms: number;
    files_inspected: number;
    files_skipped: number;
    files_requiring_review: number;
    coverage_percent: number;
  };
  counts: {
    total_files: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    cert_files: number;
  };
  stats?: StagingStats;
}

export interface LargeFileItem {
  repo_path: string;
  size_formatted: string;
  requires_lfs: boolean;
  recommended_method: string;
  limitation_note: string;
}

interface BulkCleanResult {
  report: {
    files_excluded: number;
    secrets_sanitized: number;
    paths_anonymized: number;
    duplicates_excluded: number;
    certs_excluded: number;
    bytes_saved: number;
    gitignore_generated: boolean;
    git_history_revocation_warning: boolean;
    actions: string[];
  };
  stats: StagingStats;
  cert_findings: CertFinding[];
  cert_summary: CertSummary;
}

interface Props {
  scan: ScanResponse;
  stats: StagingStats | null;
  certMode: string;
  includeDist: boolean;
  largeFiles?: LargeFileItem[];
  onScanUpdate: (patch: {
    stats?: StagingStats;
    cert_findings?: CertFinding[];
    cert_summary?: CertSummary;
    cert_mode?: string;
    include_dist?: boolean;
    findings?: DetailedFinding[];
  }) => void;
  onOpenInExplorer?: (repoPath: string) => void;
  onNotify?: (msg: string, isError?: boolean) => void;
}

const EMPTY_CERT: CertSummary = {
  detected_certificate_files: 0, detected_private_key_files: 0,
  included_files: 0, excluded_files: 0, manually_approved_files: 0,
  unknown_crypto_files: 0, pending_review_files: 0
};

function gradeColor(grade: string): string {
  switch (grade) {
    case 'A': return '#86efac';
    case 'B': return '#93c5fd';
    case 'C': return '#fcd34d';
    case 'D': return '#fdba74';
    default: return '#fca5a5';
  }
}

export const SecurityCleanerWorkspace: React.FC<Props> = ({
  scan,
  stats,
  certMode,
  includeDist,
  largeFiles = [],
  onScanUpdate,
  onOpenInExplorer,
  onNotify
}) => {
  const [pill, setPill] = useState('all');
  const [sevFilter, setSevFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [placeholders, setPlaceholders] = useState<Record<string, string>>({});
  const [busyAction, setBusyAction] = useState('');
  const [banner, setBanner] = useState<{ text: string; tone: 'success' | 'warning' | 'danger' } | null>(null);

  const score = stats?.security_score ?? scan.security_score ?? 100;
  const grade = stats?.security_grade ?? scan.security_grade ?? 'A';
  const fileOps = stats?.file_ops || {};

  const duplicates = useMemo(() => scan.files.filter((f) => Boolean(f.duplicate_of)), [scan.files]);

  const catCounts = useMemo(() => {
    const c: Record<string, number> = {
      all: scan.findings.length,
      secret: 0,
      binary: 0,
      certs: scan.cert_findings.length,
      dangerous_config: 0,
      network_infra: 0,
      privacy: 0,
      build_artifact: 0,
      unnecessary_file: 0,
      duplicates: duplicates.length,
      archive: 0
    };
    for (const f of scan.findings) {
      if (f.category === 'secret' || f.category === 'custom_rule' || f.category === 'sensitive_file') c.secret++;
      else if (f.category in c) c[f.category]++;
    }
    return c;
  }, [scan.findings, scan.cert_findings.length, duplicates.length]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scan.findings.filter((f) => {
      if (pill === 'secret') {
        if (f.category !== 'secret' && f.category !== 'custom_rule' && f.category !== 'sensitive_file') return false;
      } else if (pill !== 'all' && pill !== 'certs' && pill !== 'duplicates') {
        if (f.category !== pill) return false;
      }
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (q &&
          !f.repo_path.toLowerCase().includes(q) &&
          !f.rule_name.toLowerCase().includes(q) &&
          !f.description.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [scan.findings, pill, sevFilter, search]);

  const showBanner = (text: string, tone: 'success' | 'warning' | 'danger' = 'success') => {
    setBanner({ text, tone });
    if (onNotify) onNotify(text, tone === 'danger');
  };

  const runBulk = async (action: string, label: string) => {
    setBusyAction(action);
    try {
      const res = await rpc<BulkCleanResult>('sanitizer.bulk_action', {
        action,
        include_distributables: includeDist
      });
      onScanUpdate({
        stats: res.stats,
        cert_findings: res.cert_findings,
        cert_summary: res.cert_summary
      });
      const r = res.report;
      const parts: string[] = [];
      if (r.files_excluded > 0) parts.push(`${r.files_excluded} excluded`);
      if (r.secrets_sanitized > 0) parts.push(`${r.secrets_sanitized} secret(s) sanitized`);
      if (r.paths_anonymized > 0) parts.push(`${r.paths_anonymized} path(s) anonymized`);
      if (r.duplicates_excluded > 0) parts.push(`${r.duplicates_excluded} duplicate(s) removed`);
      if (r.certs_excluded > 0) parts.push(`${r.certs_excluded} private key(s) excluded`);
      if (r.gitignore_generated) parts.push('.gitignore generated');
      if (r.bytes_saved > 0) parts.push(`${formatBytes(r.bytes_saved)} saved`);
      const summary = parts.length ? `${label}: ${parts.join(', ')}.` : (r.actions[0] || `${label} completed.`);
      showBanner(
        summary + (r.git_history_revocation_warning ? ' Previously committed credentials still require revocation.' : ''),
        r.git_history_revocation_warning ? 'warning' : 'success'
      );
    } catch (e) {
      showBanner((e as Error).message, 'danger');
    } finally {
      setBusyAction('');
    }
  };

  const runFileAction = async (action: string, repoPath: string, extra: Record<string, unknown> = {}, msg?: string) => {
    try {
      const res = await rpc<{ ok: boolean; stats: StagingStats | null }>('sanitizer.file_action', {
        action,
        repo_path: repoPath,
        ...extra
      });
      if (res.stats) onScanUpdate({ stats: res.stats });
      showBanner(msg || `Updated ${repoPath}.`, 'success');
    } catch (e) {
      showBanner((e as Error).message, 'danger');
    }
  };

  const markFinding = async (id: string, status: string) => {
    try {
      const res = await rpc<{ ok: boolean; stats: StagingStats | null }>('sanitizer.mark_finding', { id, status });
      onScanUpdate({
        stats: res.stats || undefined,
        findings: scan.findings.map((f) => f.id === id ? { ...f, upload_status: status } : f)
      });
      showBanner(`Marked finding as ${status.replace('_', ' ')}.`, 'success');
    } catch (e) {
      showBanner((e as Error).message, 'danger');
    }
  };

  const applyBuild = async (inc: boolean) => {
    onScanUpdate({ include_dist: inc });
    try {
      const res = await rpc<{
        included_distributables: number;
        excluded_artifacts: number;
        logs_kept_excluded: number;
        stats: StagingStats;
      }>('sanitizer.apply_build_filter', { include_distributables: inc });
      onScanUpdate({ stats: res.stats, include_dist: inc });
      showBanner(`Build filter: ${res.included_distributables} distributable(s) included, ${res.excluded_artifacts} excluded (${res.logs_kept_excluded} log(s) kept excluded).`);
    } catch (e) {
      showBanner((e as Error).message, 'danger');
    }
  };

  const toggleExpand = (id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const pills = [
    { id: 'all', label: 'All', count: catCounts.all },
    { id: 'secret', label: 'Secrets', count: catCounts.secret },
    { id: 'binary', label: 'PE Binary & Metadata', count: catCounts.binary },
    { id: 'certs', label: 'Certificates & Keys', count: catCounts.certs },
    { id: 'dangerous_config', label: 'Dangerous Config', count: catCounts.dangerous_config },
    { id: 'network_infra', label: 'Network & Infra', count: catCounts.network_infra },
    { id: 'privacy', label: 'Privacy & PII', count: catCounts.privacy },
    { id: 'build_artifact', label: 'Build Artifacts', count: catCounts.build_artifact },
    { id: 'unnecessary_file', label: 'Unnecessary & Junk', count: catCounts.unnecessary_file },
    { id: 'duplicates', label: 'Duplicates', count: catCounts.duplicates },
    { id: 'archive', label: 'Archives', count: catCounts.archive }
  ];

  const parentDirOf = (rp: string) => {
    const idx = rp.lastIndexOf('/');
    return idx > 0 ? rp.slice(0, idx) : '';
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="gl-surface p-3.5 flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-3 pr-4 border-r border-[var(--border-subtle)]">
          <div
            className="w-11 h-11 rounded-[8px] border border-[var(--border-default)] bg-[var(--bg-root)] flex items-center justify-center font-display text-[20px] font-bold"
            style={{ color: gradeColor(grade) }}
          >
            {grade}
          </div>
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Security Health</div>
            <div className="font-display text-[17px] font-semibold leading-tight tabular-nums" style={{ color: gradeColor(grade) }}>
              {score}<span className="text-[12px] text-[var(--text-muted)] font-normal">/100</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-3 sm:grid-cols-6 gap-x-5 gap-y-2 flex-1 min-w-[260px]">
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Included</div>
            <div className="text-[14px] font-semibold tabular-nums">{stats?.included_count ?? scan.counts.total_files}</div>
          </div>
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Excluded</div>
            <div className="text-[14px] font-semibold tabular-nums">{stats?.excluded_count ?? 0}</div>
          </div>
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Sanitized</div>
            <div className="text-[14px] font-semibold tabular-nums text-[#93c5fd]">{stats?.sanitized_count ?? 0}</div>
          </div>
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Bytes Saved</div>
            <div className="text-[14px] font-semibold font-mono-ui tabular-nums">{formatBytes(stats?.bytes_saved ?? 0)}</div>
          </div>
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Coverage</div>
            <div className="text-[14px] font-semibold tabular-nums">{scan.telemetry.coverage_percent.toFixed(0)}%</div>
          </div>
          <div>
            <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Duration</div>
            <div className="text-[14px] font-semibold font-mono-ui tabular-nums">{scan.telemetry.duration_ms} ms</div>
          </div>
        </div>
      </div>

      <div className="gl-surface p-3 flex flex-col gap-2.5">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <button className="gl-btn gl-btn-primary gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('full_clean', 'Full Auto-Clean')}>
              <Sparkles size={13} /> {busyAction === 'full_clean' ? 'Cleaning...' : 'Full Auto-Clean'}
            </button>
            <button className="gl-btn gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('sanitize_secrets', 'Sanitize Secrets')}>
              <Eraser size={12} /> Sanitize All Secrets
            </button>
            <button className="gl-btn gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('clean_junk', 'Clean Junk & Build')}>
              <Trash2 size={12} /> Clean Junk &amp; Build
            </button>
            <button className="gl-btn gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('anonymize_paths', 'Anonymize Local Paths')}>
              <MapPinOff size={12} /> Anonymize Local Paths
            </button>
            <button className="gl-btn gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('deduplicate', 'Deduplicate')}>
              <Copy size={12} /> Deduplicate ({duplicates.length})
            </button>
            <button className="gl-btn gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('generate_gitignore', 'Generate .gitignore')}>
              <FilePlus2 size={12} /> Generate .gitignore
            </button>
            <button className="gl-btn gl-btn-ghost gl-btn-sm" disabled={Boolean(busyAction)} onClick={() => runBulk('reset_all', 'Reset All')}>
              <RotateCcw size={12} /> Reset All
            </button>
          </div>
          <label className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)] cursor-pointer shrink-0">
            <input type="checkbox" className="accent-[#3b82f6]" checked={includeDist} onChange={(e) => applyBuild(e.target.checked)} />
            Include distributable binaries (logs stay excluded)
          </label>
        </div>
        {banner && (
          <div className={`gl-alert ${banner.tone === 'danger' ? 'gl-alert-danger' : banner.tone === 'warning' ? 'gl-alert-warning' : 'gl-alert-success'}`}>
            {banner.tone === 'success' ? <CheckCircle2 size={13} className="shrink-0" /> : <AlertTriangle size={13} className="shrink-0" />}
            <span>{banner.text}</span>
          </div>
        )}
      </div>

      {scan.inside_git_repo && (
        <div className="gl-alert gl-alert-warning">
          <AlertTriangle size={14} className="shrink-0" />
          Removing a secret from staging does not erase it from prior Git history. Revoke exposed credentials.
        </div>
      )}

      {(scan.unsupported_types.length > 0 || scan.scan_errors.length > 0) && (
        <div className="gl-alert gl-alert-warning">
          <AlertTriangle size={14} className="shrink-0" />
          <span>
            Inspection limits: {scan.unsupported_types.length > 0 ? `limited inspection for binary/archive formats (${scan.unsupported_types.join(', ')}). ` : ''}
            {scan.scan_errors.length > 0 ? `${scan.scan_errors.length} read error(s). ` : ''}
            Zero pattern matches does not guarantee complete absence of risk.
          </span>
        </div>
      )}

      {largeFiles.length > 0 && (
        <div className="gl-surface overflow-hidden">
          <div className="px-4 py-2 border-b border-[var(--border-subtle)] text-[12px] font-semibold">Large Files &amp; Git LFS</div>
          <table className="gl-table">
            <thead><tr><th>Path</th><th>Size</th><th>Recommended</th><th>Note</th><th></th></tr></thead>
            <tbody>
              {largeFiles.map((lf) => (
                <tr key={lf.repo_path}>
                  <td className="font-mono-ui">{lf.repo_path}</td>
                  <td>{lf.size_formatted}</td>
                  <td><span className="gl-badge gl-badge-warning">{lf.recommended_method}</span></td>
                  <td className="text-[var(--text-secondary)]">{lf.limitation_note}</td>
                  <td><button className="gl-btn gl-btn-sm" onClick={() => runFileAction('set_lfs', lf.repo_path, { enabled: true }, `Marked ${lf.repo_path} for Git LFS.`)}>Track LFS</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex items-center gap-1.5 flex-wrap">
        {pills.map((p) => (
          <button
            key={p.id}
            onClick={() => setPill(p.id)}
            className={`px-2.5 py-1 rounded-[6px] text-[11.5px] font-medium border transition-colors flex items-center gap-1.5 shrink-0 ${
              pill === p.id
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <span>{p.label}</span>
            <span className="font-mono-ui text-[10.5px] opacity-75">{p.count}</span>
          </button>
        ))}
      </div>

      {pill === 'certs' ? (
        <CertFilterPanel
          mode={certMode}
          findings={scan.cert_findings}
          summary={scan.cert_summary || EMPTY_CERT}
          onModeChange={async (m) => {
            try {
              const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary; stats: StagingStats }>(
                'sanitizer.apply_cert_filter', { mode: m }
              );
              onScanUpdate({ cert_mode: m, cert_findings: res.cert_findings, cert_summary: res.cert_summary, stats: res.stats });
            } catch (e) { showBanner((e as Error).message, 'danger'); }
          }}
          onDecisionChange={async (rp, dec) => {
            try {
              const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary; stats: StagingStats }>(
                'sanitizer.apply_cert_filter', { mode: certMode, overrides: { [rp]: dec } }
              );
              onScanUpdate({ cert_findings: res.cert_findings, cert_summary: res.cert_summary, stats: res.stats });
            } catch (e) { showBanner((e as Error).message, 'danger'); }
          }}
        />
      ) : pill === 'duplicates' ? (
        <div className="gl-surface overflow-hidden">
          {duplicates.length === 0 ? (
            <div className="p-6 text-center text-[12px] text-[var(--text-muted)]">No duplicate files detected in selection.</div>
          ) : (
            <table className="gl-table">
              <thead><tr><th>Duplicate Path</th><th>Identical To</th><th>Size</th><th>Status</th><th></th></tr></thead>
              <tbody>
                {duplicates.map((d) => {
                  const st = fileOps[d.repo_path] || 'included';
                  return (
                    <tr key={d.repo_path}>
                      <td className="font-mono-ui">{d.repo_path}</td>
                      <td className="font-mono-ui text-[var(--text-muted)]">{d.duplicate_of}</td>
                      <td className="font-mono-ui text-[11.5px]">{formatBytes(d.size_bytes)}</td>
                      <td><span className={`gl-badge ${st === 'excluded' ? 'gl-badge-warning' : ''}`}>{st}</span></td>
                      <td>
                        {st === 'excluded' ? (
                          <button className="gl-btn gl-btn-sm" onClick={() => runFileAction('restore', d.repo_path)}><RotateCcw size={11} /> Restore</button>
                        ) : (
                          <button className="gl-btn gl-btn-sm gl-btn-danger" onClick={() => runFileAction('exclude', d.repo_path, { reason: `Duplicate of ${d.duplicate_of}` })}><Ban size={11} /> Exclude</button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-2 flex-wrap">
            <div className="relative">
              <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
              <input className="gl-input !pl-8 w-[260px]" placeholder="Search path, rule, or description..." value={search} onChange={(e) => setSearch(e.target.value)} />
            </div>
            <select className="gl-select" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <span className="text-[11.5px] text-[var(--text-muted)] ml-auto">{filteredFindings.length} finding(s)</span>
          </div>

          {filteredFindings.length === 0 ? (
            <div className="gl-surface p-6 text-center text-[12px] text-[var(--text-muted)] flex flex-col items-center gap-1.5">
              <ShieldCheck size={18} className="text-[var(--text-muted)]" />
              <span>No findings match the current filter.</span>
            </div>
          ) : filteredFindings.slice(0, 200).map((f) => {
            const isOpen = expanded.has(f.id);
            const opStatus = fileOps[f.repo_path] || 'included';
            const customPh = placeholders[f.id] ?? (f.suggested_placeholder || 'YOUR_SECRET_HERE');
            const dir = parentDirOf(f.repo_path);
            const pe = f.pe_metadata;

            return (
              <div key={f.id} className="gl-surface overflow-hidden">
                <button
                  className="w-full px-3.5 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-[rgba(255,255,255,0.02)]"
                  onClick={() => toggleExpand(f.id)}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {isOpen ? <ChevronDown size={13} className="text-[var(--text-muted)] shrink-0" /> : <ChevronRight size={13} className="text-[var(--text-muted)] shrink-0" />}
                    <span className={`gl-badge gl-badge-${f.severity}`}>{f.severity}</span>
                    <span className="text-[12.5px] font-medium truncate">{f.rule_name}</span>
                    <span className="font-mono-ui text-[11px] text-[var(--text-muted)] truncate">
                      {f.repo_path}{f.line > 0 ? `:${f.line}` : ''}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <span className="gl-badge">{f.confidence_label || f.confidence}</span>
                    <span className={`gl-badge ${
                      opStatus === 'excluded' ? 'gl-badge-warning' :
                      opStatus === 'sanitized' ? 'gl-badge-accent' :
                      opStatus === 'kept_despite_warning' ? 'gl-badge-success' : ''
                    }`}>
                      {opStatus.replace(/_/g, ' ')}
                    </span>
                    {f.upload_status !== 'pending' && (
                      <span className="gl-badge gl-badge-success">{f.upload_status.replace(/_/g, ' ')}</span>
                    )}
                  </div>
                </button>

                {isOpen && (
                  <div className="px-4 py-3 border-t border-[var(--border-subtle)] bg-[rgba(0,0,0,0.22)] flex flex-col gap-2.5 text-[12px]">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                      <div><span className="text-[var(--text-muted)]">Category:</span> {f.category.replace(/_/g, ' ')}</div>
                      <div><span className="text-[var(--text-muted)]">Detection:</span> {f.detection_method}</div>
                      <div className="selectable"><span className="text-[var(--text-muted)]">Path:</span> <span className="font-mono-ui">{f.repo_path}{f.line > 0 ? ` (Line ${f.line})` : ''}</span></div>
                      <div><span className="text-[var(--text-muted)]">Reason:</span> {f.classification_reason}</div>
                    </div>

                    <div className="text-[var(--text-secondary)]">{f.description}</div>
                    <div className="text-[var(--text-secondary)]"><strong className="text-[var(--text-primary)]">Recommended:</strong> {f.recommended_action_text}</div>

                    {pe && pe.is_pe && (
                      <div className="rounded-[6px] border border-[var(--border-default)] bg-[var(--bg-root)] px-3 py-2 flex flex-col gap-1">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                          <Cpu size={12} /> PE Header &amp; Debug Metadata
                        </div>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11.5px]">
                          <div><span className="text-[var(--text-muted)]">Arch:</span> <span className="font-mono-ui">{pe.machine_arch}</span></div>
                          <div><span className="text-[var(--text-muted)]">Subsystem:</span> {pe.subsystem_name}</div>
                          <div><span className="text-[var(--text-muted)]">Authenticode:</span> <span className={pe.has_authenticode ? 'text-[#86efac]' : 'text-[#fcd34d]'}>{pe.has_authenticode ? `Signed (${formatBytes(pe.authenticode_size)})` : 'Unsigned'}</span></div>
                          <div><span className="text-[var(--text-muted)]">Built:</span> <span className="font-mono-ui">{pe.timestamp_iso || 'n/a'}</span></div>
                        </div>
                        {pe.pdb_path && (
                          <div className="text-[11.5px] font-mono-ui selectable">
                            <span className="text-[var(--text-muted)]">PDB:</span>{' '}
                            <span className={pe.pdb_leaks_local_path ? 'text-[#fca5a5]' : 'text-[var(--text-secondary)]'}>{pe.pdb_path}</span>
                          </div>
                        )}
                      </div>
                    )}

                    {f.redacted_snippet && (
                      <pre className="font-mono-ui text-[11.5px] bg-[var(--bg-root)] border border-[var(--border-subtle)] rounded-[5px] px-3 py-2 m-0 overflow-x-auto selectable">
                        {f.redacted_snippet}
                      </pre>
                    )}

                    <div className="flex items-center gap-1.5 flex-wrap pt-1">
                      {f.suggested_action === 'replace_secret' && f.line > 0 && (
                        <div className="flex items-center gap-1">
                          <input
                            className="gl-input !h-[26px] !text-[11px] font-mono-ui w-[190px]"
                            value={customPh}
                            onChange={(e) => setPlaceholders((p) => ({ ...p, [f.id]: e.target.value }))}
                            placeholder="Placeholder"
                          />
                          <button
                            className="gl-btn gl-btn-sm gl-btn-primary"
                            onClick={() => runFileAction('replace_secret', f.repo_path, {
                              line: f.line,
                              placeholder: customPh,
                              finding_id: f.id,
                              reason: `Sanitized ${f.rule_name}`
                            })}
                          >
                            <Eraser size={12} /> Sanitize
                          </button>
                          <button
                            className="gl-btn gl-btn-sm"
                            onClick={() => runFileAction('remove_line', f.repo_path, {
                              line: f.line,
                              finding_id: f.id,
                              reason: `Removed sensitive line (${f.rule_name})`
                            })}
                          >
                            <Trash2 size={12} /> Remove Line
                          </button>
                        </div>
                      )}
                      {f.rule_name === 'Local User Home Path' && (
                        <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={() => runFileAction('anonymize_paths', f.repo_path)}>
                          <MapPinOff size={12} /> Anonymize Paths
                        </button>
                      )}
                      <button className="gl-btn gl-btn-sm gl-btn-danger" onClick={() => runFileAction('exclude', f.repo_path, { finding_id: f.id, reason: f.description })}>
                        <Ban size={12} /> Exclude File
                      </button>
                      {dir && (
                        <button className="gl-btn gl-btn-sm" onClick={() => runFileAction('exclude_dir', dir, { reason: `Excluded folder ${dir}/` })}>
                          <FolderMinus size={12} /> Exclude Folder
                        </button>
                      )}
                      <button className="gl-btn gl-btn-sm" onClick={() => runFileAction('add_ignore', f.repo_path, { pattern: f.file_name, rule_type: 'filename' }, `Added ignore rule for ${f.file_name}.`)}>
                        <PlusCircle size={12} /> Add Ignore Rule
                      </button>
                      {onOpenInExplorer && (!pe || !pe.is_pe) && f.category !== 'archive' && (
                        <button className="gl-btn gl-btn-sm" onClick={() => onOpenInExplorer(f.repo_path)}>
                          <FileCode2 size={12} /> Edit in Monaco
                        </button>
                      )}
                      <button className="gl-btn gl-btn-sm" onClick={() => markFinding(f.id, 'reviewed')}>
                        <CheckCircle2 size={12} /> Mark Reviewed
                      </button>
                      <button className="gl-btn gl-btn-sm" onClick={() => markFinding(f.id, 'false_positive')}>
                        <Flag size={12} /> False Positive
                      </button>
                      {(opStatus === 'excluded' || opStatus === 'sanitized' || opStatus === 'modified') && (
                        <button
                          className="gl-btn gl-btn-sm"
                          onClick={() => runFileAction(opStatus === 'excluded' ? 'restore' : 'undo', f.repo_path)}
                        >
                          {opStatus === 'excluded' ? <RotateCcw size={12} /> : <Undo2 size={12} />}
                          {opStatus === 'excluded' ? 'Restore' : 'Undo'}
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
