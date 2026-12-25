import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  FolderSearch,
  Sliders,
  Plus,
  Trash2,
  CheckCircle2
} from 'lucide-react';
import { rpc } from '../bridge/api';
import {
  SecurityCleanerWorkspace,
  type ScanResponse,
  type StagingStats
} from '../components/SecurityCleanerWorkspace';
import { EmptyState } from '../components/ui/EmptyState';

interface IgnoreRule { id: number; pattern: string; rule_type: string; created_at: string; }
interface CustomRule { id: number; name: string; pattern: string; severity: string; placeholder: string; enabled: boolean; }

interface Props {
  onOpenInExplorer?: (repoPath: string) => void;
}

export const SecurityCenterView: React.FC<Props> = ({ onOpenInExplorer }) => {
  const [tab, setTab] = useState<'workspace' | 'rules'>('workspace');
  const [scan, setScan] = useState<ScanResponse | null>(null);
  const [stats, setStats] = useState<StagingStats | null>(null);
  const [busy, setBusy] = useState(false);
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
      setStats(res.stats || null);
      setTab('workspace');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 max-w-[1320px]">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="font-display text-[18px] font-semibold m-0">Security Center</h1>
          <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 mb-0">
            Static PE metadata inspection, 60+ credential signatures, smart cleanup, deduplication, and custom rules.
          </p>
        </div>
        <button className="gl-btn gl-btn-primary" disabled={busy} onClick={runFolderScan}>
          <FolderSearch size={14} /> {busy ? 'Scanning...' : 'Scan Local Folder'}
        </button>
      </div>

      {notice && <div className="gl-alert gl-alert-success"><CheckCircle2 size={14} />{notice}</div>}

      <div className="flex items-center gap-1 border-b border-[var(--border-subtle)]">
        {[
          { id: 'workspace', label: `Scanner & Cleaner${scan ? ` (${scan.findings.length})` : ''}`, Icon: ShieldCheck },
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

      {tab === 'workspace' && (
        !scan ? (
          <div className="gl-surface">
            <EmptyState
              icon={<ShieldCheck size={22} />}
              title="No active security scan"
              description="Scan a local folder to inspect secrets, PE binaries, leaked PDB paths, certificates, build artifacts, and duplicates."
              action={<button className="gl-btn gl-btn-primary" onClick={runFolderScan}><FolderSearch size={14} /> Scan Local Folder</button>}
            />
          </div>
        ) : (
          <SecurityCleanerWorkspace
            scan={scan}
            stats={stats}
            certMode={certMode}
            includeDist={includeDist}
            onOpenInExplorer={onOpenInExplorer}
            onNotify={(msg) => setNotice(msg)}
            onScanUpdate={(patch) => {
              if (patch.stats) setStats(patch.stats);
              if (patch.cert_mode) setCertMode(patch.cert_mode);
              if (typeof patch.include_dist === 'boolean') setIncludeDist(patch.include_dist);
              setScan((prev) => prev ? {
                ...prev,
                cert_findings: patch.cert_findings ?? prev.cert_findings,
                cert_summary: patch.cert_summary ?? prev.cert_summary,
                findings: patch.findings ?? prev.findings
              } : prev);
            }}
          />
        )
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
