import React, { useEffect, useState } from 'react';
import { rpc } from '../bridge/api';

interface IgnoreRule { id: number; pattern: string; rule_type: string; created_at: string; }
interface CustomRule { id: number; name: string; pattern: string; severity: string; placeholder: string; enabled: boolean; }

export const SecurityCenterView: React.FC = () => {
  const [ignoreRules, setIgnoreRules] = useState<IgnoreRule[]>([]);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [ignPat, setIgnPat] = useState('');
  const [ignType, setIgnType] = useState('filename');
  const [ruleName, setRuleName] = useState('');
  const [rulePat, setRulePat] = useState('');
  const [ruleSev, setRuleSev] = useState('high');
  const [rulePh, setRulePh] = useState('YOUR_SECRET_HERE');
  const [adHocResult, setAdHocResult] = useState<Record<string, unknown> | null>(null);

  const load = async () => {
    try {
      const res = await rpc<{ ignore_rules: IgnoreRule[]; custom_rules: CustomRule[] }>('rules.list');
      setIgnoreRules(res.ignore_rules);
      setCustomRules(res.custom_rules);
    } catch {}
  };

  useEffect(() => { load(); }, []);

  const addIgnore = async () => {
    if (!ignPat.trim()) return;
    await rpc('rules.add_ignore', { pattern: ignPat.trim(), rule_type: ignType });
    setIgnPat('');
    load();
  };

  const addCustom = async () => {
    if (!ruleName.trim() || !rulePat.trim()) return;
    await rpc('rules.add_custom', { name: ruleName.trim(), pattern: rulePat.trim(), severity: ruleSev, placeholder: rulePh });
    setRuleName(''); setRulePat('');
    load();
  };

  const quickScanFolder = async () => {
    const picked = await rpc<Array<{ local_path: string; is_directory: boolean }>>('files.pick', { folders: true });
    if (!picked.length) return;
    const res = await rpc<Record<string, unknown>>('scan.run', { mappings: picked, create_staging: false });
    setAdHocResult(res);
  };

  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="panel">
        <div className="row-between">
          <div>
            <div className="panel-title">Security Center</div>
            <div className="muted">Manage custom secret patterns, permanent ignore rules, or run a standalone project scan.</div>
          </div>
          <button className="btn btn-accent" onClick={quickScanFolder}>Quick Folder Scan</button>
        </div>
        {adHocResult && (
          <div className="alert alert-info" style={{ marginTop: 10 }}>
            Scanned {(adHocResult.counts as Record<string, number>)?.total_files ?? 0} files —
            Critical: {(adHocResult.counts as Record<string, number>)?.critical ?? 0},
            High: {(adHocResult.counts as Record<string, number>)?.high ?? 0},
            Medium: {(adHocResult.counts as Record<string, number>)?.medium ?? 0},
            Certificate files: {(adHocResult.counts as Record<string, number>)?.cert_files ?? 0}.
          </div>
        )}
      </div>

      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="panel">
          <div className="panel-title" style={{ marginBottom: 8 }}>Custom Secret Detection Rules</div>
          <div className="col" style={{ marginBottom: 10 }}>
            <input className="input" placeholder="Rule name (e.g. Internal API Key)" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
            <input className="input mono" placeholder="Regex pattern (e.g. MYAPP_[A-Z0-9]{24})" value={rulePat} onChange={(e) => setRulePat(e.target.value)} />
            <div className="row">
              <select className="select" value={ruleSev} onChange={(e) => setRuleSev(e.target.value)}>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <input className="input" placeholder="Placeholder" value={rulePh} onChange={(e) => setRulePh(e.target.value)} style={{ flex: 1 }} />
              <button className="btn btn-primary" onClick={addCustom}>Add Rule</button>
            </div>
          </div>
          <table className="table">
            <thead><tr><th>Name</th><th>Severity</th><th>Pattern</th><th></th></tr></thead>
            <tbody>
              {customRules.map((c) => (
                <tr key={c.id}>
                  <td>{c.name}</td>
                  <td><span className={`badge badge-${c.severity}`}>{c.severity}</span></td>
                  <td className="mono muted">{c.pattern}</td>
                  <td><button className="btn btn-sm btn-danger" onClick={async () => { await rpc('rules.delete_custom', { id: c.id }); load(); }}>Delete</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="panel">
          <div className="panel-title" style={{ marginBottom: 8 }}>Permanent Ignore Rules</div>
          <div className="row" style={{ marginBottom: 10 }}>
            <input className="input mono" placeholder="Pattern (e.g. *.bak, temp)" value={ignPat} onChange={(e) => setIgnPat(e.target.value)} style={{ flex: 1 }} />
            <select className="select" value={ignType} onChange={(e) => setIgnType(e.target.value)}>
              <option value="filename">Filename</option>
              <option value="dir">Directory</option>
              <option value="prefix">Prefix</option>
              <option value="glob">Glob</option>
            </select>
            <button className="btn btn-primary" onClick={addIgnore}>Add</button>
          </div>
          <table className="table">
            <thead><tr><th>Pattern</th><th>Type</th><th></th></tr></thead>
            <tbody>
              {ignoreRules.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.pattern}</td>
                  <td className="muted">{r.rule_type}</td>
                  <td><button className="btn btn-sm btn-danger" onClick={async () => { await rpc('rules.delete_ignore', { id: r.id }); load(); }}>Delete</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
