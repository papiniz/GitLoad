import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldCheck,
  FolderSearch,
  ChevronDown,
  ChevronRight,
  Search,
  AlertTriangle,
  KeyRound,
  Package,
  Sliders,
  Plus,
  Trash2,
  Ban,
  CheckCircle2,
  Flag,
  Eraser
} from 'lucide-react';
import { formatBytes, rpc } from '../bridge/api';
import { CertFilterPanel, type CertFinding, type CertSummary } from '../components/CertFilterPanel';
import { EmptyState } from '../components/ui/EmptyState';

interface IgnoreRule { id: number; pattern: string; rule_type: string; created_at: string; }
interface CustomRule { id: number; name: string; pattern: string; severity: string; placeholder: string; enabled: boolean; }

interface DetailedFinding {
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
}

interface ScanFile {
  repo_path: string;
  extension: string;
  size_bytes: number;
  purpose: string;
  build_kind: string;
  purpose_reason: string;
}

interface ScanResponse {
  files: ScanFile[];
  findings: DetailedFinding[];
  cert_findings: CertFinding[];
  cert_summary: CertSummary;
  unsupported_types: string[];
  scan_errors: string[];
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
}

const CATEGORIES = [
  { id: 'all', label: 'All Categories' },
  { id: 'secret', label: 'Secrets & Credentials' },
  { id: 'privacy', label: 'Personal Information' },
  { id: 'network_infra', label: 'Network & Infrastructure' },
  { id: 'dangerous_config', label: 'Dangerous Config' },
  { id: 'sensitive_file', label: 'Sensitive Files' },
  { id: 'build_artifact', label: 'Build Artifacts' },
  { id: 'unnecessary_file', label: 'Unnecessary Files' },
  { id: 'archive', label: 'Suspicious Archives' },
  { id: 'binary', label: 'Binary Limitations' },
  { id: 'custom_rule', label: 'Custom Rules' }
];

export const SecurityCenterView: React.FC = () => {
  const [tab, setTab] = useState<'findings' | 'certs' | 'build' | 'rules'>('findings');
  const [scan, setScan] = useState<ScanResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [catFilter, setCatFilter] = useState('all');
  const [sevFilter, setSevFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [certMode, setCertMode] = useState('manual_review');
  const [includeDist, setIncludeDist] = useState(false);
  const [notice, setNotice] = useState('');

  const [ignoreRules, setIgnoreRules] = useState<IgnoreRule[]>([]);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [ignPat, setIgnPat] = useState('');
  const [ignType, setIgnType] = useState('filename');
  const [ruleName, setRuleName] = useState('');
  const [rulePat, setRulePat] = useState('');
  const [ruleSev, setRuleSev] = useState('high');
  const [rulePh, setRulePh] = useState('YOUR_SECRET_HERE');

  const loadRules = async () => {
    try {
      const res = await rpc<{ ignore_rules: IgnoreRule[]; custom_rules: CustomRule[] }>('rules.list');
      setIgnoreRules(res.ignore_rules);
      setCustomRules(res.custom_rules);
    } catch {}
  };

  useEffect(() => { loadRules(); }, []);

  const runFolderScan = async () => {
    const picked = await rpc<Array<{ local_path: string; is_directory: boolean }>>('files.pick', { folders: true });
    if (!picked.length) return;
    setBusy(true);
    setNotice('');
    try {
      const res = await rpc<ScanResponse>('scan.run', { mappings: picked, create_staging: true, cert_mode: certMode });
      setScan(res);
      setTab('findings');
    } finally {
      setBusy(false);
    }
  };

  const filteredFindings = useMemo(() => {
    if (!scan) return [];
    const q = search.trim().toLowerCase();
    return scan.findings.filter((f) => {
      if (catFilter !== 'all' && f.category !== catFilter) return false;
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (q && !f.repo_path.toLowerCase().includes(q) && !f.rule_name.toLowerCase().includes(q) && !f.description.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [scan, catFilter, sevFilter, search]);

  const buildFiles = useMemo(() => {
    return scan?.files.filter((f) => f.build_kind && f.build_kind !== 'none') || [];
  }, [scan]);

  const toggleExpand = (id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const markFinding = async (id: string, status: string) => {
    await rpc('sanitizer.mark_finding', { id, status });
    setScan((prev) => prev ? {
      ...prev,
      findings: prev.findings.map((f) => f.id === id ? { ...f, upload_status: status } : f)
    } : null);
    setNotice(`Finding marked as ${status.replace('_', ' ')}.`);
  };

  const excludeFile = async (rp: string) => {
    await rpc('sanitizer.file_action', { action: 'exclude', repo_path: rp, reason: 'Excluded from Security Center' });
    setNotice(`Excluded ${rp} from staging.`);
  };

  const redactLine = async (f: DetailedFinding) => {
    await rpc('sanitizer.file_action', {
      action: 'replace_secret',
      repo_path: f.repo_path,
      line: f.line,
      placeholder: f.suggested_placeholder || 'YOUR_SECRET_HERE'
    });
    setNotice(`Redacted line ${f.line} in staged copy of ${f.repo_path}.`);
  };

  const applyBuildFilter = async (include: boolean) => {
    setIncludeDist(include);
    const res = await rpc<{ included_distributables: number; excluded_artifacts: number; logs_kept_excluded: number }>(
      'sanitizer.apply_build_filter', { include_distributables: include }
    );
    setNotice(`Build filter applied: ${res.included_distributables} distributable(s) included, ${res.excluded_artifacts} excluded (${res.logs_kept_excluded} build log(s) kept excluded).`);
  };

  return (
    <div className="flex flex-col gap-4 max-w-[1320px]">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="font-display text-[18px] font-semibold m-0">Security Center</h1>
          <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 mb-0">
            Multi-layer inspection for secrets, certificates, infrastructure disclosures, build artifacts, and custom rules.
          </p>
        </div>
        <button className="gl-btn gl-btn-primary" disabled={busy} onClick={runFolderScan}>
          <FolderSearch size={14} /> {busy ? 'Scanning...' : 'Scan Local Folder'}
        </button>
      </div>

      {notice && <div className="gl-alert gl-alert-success"><CheckCircle2 size={14} />{notice}</div>}

      {scan && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-6 gap-2.5">
            <div className="gl-surface px-3.5 py-2.5">
              <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Inspected</div>
              <div className="font-display text-[16px] font-semibold mt-0.5 tabular-nums">{scan.telemetry.files_inspected} / {scan.counts.total_files}</div>
            </div>
            <div className="gl-surface px-3.5 py-2.5">
              <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Coverage</div>
              <div className="font-display text-[16px] font-semibold mt-0.5 tabular-nums">{scan.telemetry.coverage_percent.toFixed(0)}%</div>
            </div>
            <div className="gl-surface px-3.5 py-2.5">
              <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Duration</div>
              <div className="font-display text-[16px] font-semibold mt-0.5 font-mono-ui">{scan.telemetry.duration_ms} ms</div>
            </div>
            <div className="gl-surface px-3.5 py-2.5">
              <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Critical / High</div>
              <div className="font-display text-[16px] font-semibold mt-0.5" style={{ color: scan.counts.critical > 0 ? '#fca5a5' : 'var(--text-primary)' }}>
                {scan.counts.critical} / {scan.counts.high}
              </div>
            </div>
            <div className="gl-surface px-3.5 py-2.5">
              <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Needs Review</div>
              <div className="font-display text-[16px] font-semibold mt-0.5 tabular-nums">{scan.telemetry.files_requiring_review}</div>
            </div>
            <div className="gl-surface px-3.5 py-2.5">
              <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">Cert / Keys</div>
              <div className="font-display text-[16px] font-semibold mt-0.5 tabular-nums">{scan.counts.cert_files}</div>
            </div>
          </div>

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
        </>
      )}

      <div className="flex items-center gap-1 border-b border-[var(--border-subtle)]">
        {[
          { id: 'findings', label: `Findings (${scan?.findings.length ?? 0})`, Icon: ShieldCheck },
          { id: 'certs', label: `Certificates & Keys (${scan?.cert_findings.length ?? 0})`, Icon: KeyRound },
          { id: 'build', label: `Build Artifacts (${buildFiles.length})`, Icon: Package },
          { id: 'rules', label: `Rules (${customRules.length + ignoreRules.length})`, Icon: Sliders }
        ].map(({ id, label, Icon }) => (
          <button
            key={id}
            onClick={() => setTab(id as typeof tab)}
            className={`flex items-center gap-1.5 px-3.5 py-2 text-[12px] font-medium border-b-2 transition-colors ${
              tab === id ? 'border-[var(--accent)] text-[var(--text-primary)]' : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
            }`}
          >
            <Icon size={13} /> {label}
          </button>
        ))}
      </div>

      {tab === 'findings' && (
        <div className="flex flex-col gap-3">
          {!scan ? (
            <div className="gl-surface">
              <EmptyState
                icon={<ShieldCheck size={22} />}
                title="No active security scan"
                description="Run a folder scan above or start an upload to inspect files across all 10 security categories."
                action={<button className="gl-btn gl-btn-primary" onClick={runFolderScan}><FolderSearch size={14} /> Scan Local Folder</button>}
              />
            </div>
          ) : (
            <>
              <div className="flex items-center gap-2 flex-wrap">
                <div className="relative">
                  <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
                  <input className="gl-input !pl-8 w-[240px]" placeholder="Filter by path or rule..." value={search} onChange={(e) => setSearch(e.target.value)} />
                </div>
                <select className="gl-select" value={catFilter} onChange={(e) => setCatFilter(e.target.value)}>
                  {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
                </select>
                <select className="gl-select" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
                  <option value="all">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
              </div>

              <div className="flex flex-col gap-2">
                {filteredFindings.length === 0 ? (
                  <div className="gl-surface p-6 text-center text-[var(--text-muted)]">No findings match the current filter.</div>
                ) : filteredFindings.map((f) => {
                  const isOpen = expanded.has(f.id);
                  return (
                    <div key={f.id} className="gl-surface overflow-hidden">
                      <button
                        className="w-full px-4 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-[rgba(255,255,255,0.02)]"
                        onClick={() => toggleExpand(f.id)}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {isOpen ? <ChevronDown size={14} className="text-[var(--text-muted)] shrink-0" /> : <ChevronRight size={14} className="text-[var(--text-muted)] shrink-0" />}
                          <span className={`gl-badge gl-badge-${f.severity}`}>{f.severity}</span>
                          <span className="text-[12.5px] font-medium truncate">{f.rule_name}</span>
                          <span className="font-mono-ui text-[11.5px] text-[var(--text-muted)] truncate">
                            {f.repo_path}{f.line > 0 ? `:${f.line}` : ''}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="gl-badge">{f.confidence_label || f.confidence}</span>
                          {f.upload_status !== 'pending' && (
                            <span className="gl-badge gl-badge-success">{f.upload_status.replace('_', ' ')}</span>
                          )}
                        </div>
                      </button>

                      {isOpen && (
                        <div className="px-4 py-3 border-t border-[var(--border-subtle)] bg-[rgba(0,0,0,0.2)] flex flex-col gap-2.5 text-[12px]">
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                            <div><span className="text-[var(--text-muted)]">Category:</span> {f.category.replace(/_/g, ' ')}</div>
                            <div><span className="text-[var(--text-muted)]">Detection method:</span> {f.detection_method}</div>
                            <div><span className="text-[var(--text-muted)]">File:</span> <span className="font-mono-ui selectable">{f.repo_path}{f.line > 0 ? ` (Line ${f.line})` : ''}</span></div>
                            <div><span className="text-[var(--text-muted)]">Classification reason:</span> {f.classification_reason}</div>
                          </div>
                          <div className="text-[var(--text-secondary)]">{f.description}</div>
                          <div className="text-[var(--text-secondary)]"><strong className="text-[var(--text-primary)]">Recommended:</strong> {f.recommended_action_text}</div>
                          {f.redacted_snippet && (
                            <pre className="font-mono-ui text-[11.5px] bg-[var(--bg-root)] border border-[var(--border-subtle)] rounded-[5px] px-3 py-2 m-0 overflow-x-auto selectable">
                              {f.redacted_snippet}
                            </pre>
                          )}
                          <div className="flex items-center gap-1.5 flex-wrap pt-1">
                            {f.suggested_action === 'replace_secret' && f.line > 0 && (
                              <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={() => redactLine(f)}>
                                <Eraser size={12} /> Redact in Staging
                              </button>
                            )}
                            <button className="gl-btn gl-btn-sm gl-btn-danger" onClick={() => excludeFile(f.repo_path)}>
                              <Ban size={12} /> Exclude File
                            </button>
                            <button className="gl-btn gl-btn-sm" onClick={() => markFinding(f.id, 'reviewed')}>
                              <CheckCircle2 size={12} /> Mark Reviewed
                            </button>
                            <button className="gl-btn gl-btn-sm" onClick={() => markFinding(f.id, 'false_positive')}>
                              <Flag size={12} /> False Positive
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'certs' && (
        <CertFilterPanel
          mode={certMode}
          findings={scan?.cert_findings || []}
          summary={scan?.cert_summary || {
            detected_certificate_files: 0, detected_private_key_files: 0,
            included_files: 0, excluded_files: 0, manually_approved_files: 0,
            unknown_crypto_files: 0, pending_review_files: 0
          }}
          onModeChange={async (m) => {
            setCertMode(m);
            if (scan) {
              const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary }>('sanitizer.apply_cert_filter', { mode: m });
              setScan({ ...scan, cert_findings: res.cert_findings, cert_summary: res.cert_summary });
            }
          }}
          onDecisionChange={async (rp, dec) => {
            if (scan) {
              const res = await rpc<{ cert_findings: CertFinding[]; cert_summary: CertSummary }>('sanitizer.apply_cert_filter', { mode: certMode, overrides: { [rp]: dec } });
              setScan({ ...scan, cert_findings: res.cert_findings, cert_summary: res.cert_summary });
            }
          }}
        />
      )}

      {tab === 'build' && (
        <div className="gl-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex items-center justify-between gap-3 flex-wrap">
            <div>
              <div className="text-[13px] font-semibold">Build Artifacts Classification</div>
              <div className="text-[11.5px] text-[var(--text-muted)]">
                Distributable binaries and installers are separated from build logs, debug symbols, and compiler intermediates. Build logs remain excluded even when distributables are included.
              </div>
            </div>
            <label className="flex items-center gap-2 text-[12px] cursor-pointer">
              <input
                type="checkbox"
                className="accent-[#3b82f6]"
                checked={includeDist}
                onChange={(e) => applyBuildFilter(e.target.checked)}
                disabled={!scan}
              />
              Include distributable binaries / installers
            </label>
          </div>
          {buildFiles.length === 0 ? (
            <EmptyState icon={<Package size={18} />} title="No build artifacts detected" description="Scan a project directory to classify build outputs." />
          ) : (
            <table className="gl-table">
              <thead><tr><th>Path</th><th>Kind</th><th>Size</th><th>Reason</th></tr></thead>
              <tbody>
                {buildFiles.map((bf) => (
                  <tr key={bf.repo_path}>
                    <td className="font-mono-ui">{bf.repo_path}</td>
                    <td>
                      <span className={`gl-badge ${bf.build_kind === 'build_log' ? 'gl-badge-warning' : (bf.build_kind === 'distributable_binary' || bf.build_kind === 'installer') ? 'gl-badge-accent' : ''}`}>
                        {bf.build_kind.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="font-mono-ui text-[11.5px] text-[var(--text-muted)]">{formatBytes(bf.size_bytes)}</td>
                    <td className="text-[var(--text-secondary)]">{bf.purpose_reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === 'rules' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
          <div className="gl-surface p-4 flex flex-col gap-3">
            <div className="text-[13px] font-semibold">Custom Secret Detection Rules</div>
            <div className="flex flex-col gap-2">
              <input className="gl-input" placeholder="Rule name" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
              <input className="gl-input font-mono-ui" placeholder="Regex pattern" value={rulePat} onChange={(e) => setRulePat(e.target.value)} />
              <div className="flex items-center gap-2">
                <select className="gl-select" value={ruleSev} onChange={(e) => setRuleSev(e.target.value)}>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
                <input className="gl-input flex-1" placeholder="Placeholder" value={rulePh} onChange={(e) => setRulePh(e.target.value)} />
                <button className="gl-btn gl-btn-primary" onClick={async () => {
                  if (!ruleName.trim() || !rulePat.trim()) return;
                  await rpc('rules.add_custom', { name: ruleName.trim(), pattern: rulePat.trim(), severity: ruleSev, placeholder: rulePh });
                  setRuleName(''); setRulePat('');
                  loadRules();
                }}><Plus size={13} /> Add</button>
              </div>
            </div>
            <table className="gl-table">
              <thead><tr><th>Name</th><th>Severity</th><th>Pattern</th><th></th></tr></thead>
              <tbody>
                {customRules.map((c) => (
                  <tr key={c.id}>
                    <td>{c.name}</td>
                    <td><span className={`gl-badge gl-badge-${c.severity}`}>{c.severity}</span></td>
                    <td className="font-mono-ui text-[var(--text-muted)]">{c.pattern}</td>
                    <td><button className="gl-btn gl-btn-ghost gl-btn-sm text-[#fca5a5]" onClick={async () => { await rpc('rules.delete_custom', { id: c.id }); loadRules(); }}><Trash2 size={12} /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="gl-surface p-4 flex flex-col gap-3">
            <div className="text-[13px] font-semibold">Permanent Ignore Rules</div>
            <div className="flex items-center gap-2">
              <input className="gl-input font-mono-ui flex-1" placeholder="Pattern (e.g. *.bak)" value={ignPat} onChange={(e) => setIgnPat(e.target.value)} />
              <select className="gl-select" value={ignType} onChange={(e) => setIgnType(e.target.value)}>
                <option value="filename">Filename</option>
                <option value="dir">Directory</option>
                <option value="prefix">Prefix</option>
                <option value="glob">Glob</option>
              </select>
              <button className="gl-btn gl-btn-primary" onClick={async () => {
                if (!ignPat.trim()) return;
                await rpc('rules.add_ignore', { pattern: ignPat.trim(), rule_type: ignType });
                setIgnPat('');
                loadRules();
              }}><Plus size={13} /> Add</button>
            </div>
            <table className="gl-table">
              <thead><tr><th>Pattern</th><th>Type</th><th></th></tr></thead>
              <tbody>
                {ignoreRules.map((r) => (
                  <tr key={r.id}>
                    <td className="font-mono-ui">{r.pattern}</td>
                    <td className="text-[var(--text-muted)]">{r.rule_type}</td>
                    <td><button className="gl-btn gl-btn-ghost gl-btn-sm text-[#fca5a5]" onClick={async () => { await rpc('rules.delete_ignore', { id: r.id }); loadRules(); }}><Trash2 size={12} /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
