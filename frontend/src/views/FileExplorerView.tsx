import React, { useEffect, useState } from 'react';
import { formatBytes, rpc } from '../bridge/api';
import { detectLanguage, MonacoPanel } from '../components/MonacoPanel';

interface StagedItem {
  repo_path: string;
  op: string;
  original_size: number;
  final_size: number;
  is_binary: boolean;
}

export const FileExplorerView: React.FC = () => {
  const [files, setFiles] = useState<StagedItem[]>([]);
  const [activePath, setActivePath] = useState('');
  const [content, setContent] = useState('');
  const [original, setOriginal] = useState('');
  const [diffMode, setDiffMode] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const loadList = async () => {
    try {
      const list = await rpc<StagedItem[]>('staging.list');
      setFiles(list.filter((f) => f.op !== 'excluded'));
    } catch {}
  };

  useEffect(() => { loadList(); }, []);

  const openFile = async (rp: string) => {
    setErr(''); setMsg('');
    try {
      const res = await rpc<{ staged: string; original: string; available: boolean }>('staging.read', { repo_path: rp });
      if (!res.available) { setErr('Binary or unavailable file cannot be edited as text.'); return; }
      setActivePath(rp);
      setContent(res.staged);
      setOriginal(res.original);
      setDirty(false);
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const saveStaged = async () => {
    if (!activePath) return;
    setErr('');
    try {
      await rpc('staging.write', { repo_path: activePath, content, reason: 'Edited in File Explorer (staging copy)' });
      setDirty(false);
      setMsg(`Saved ${activePath} to isolated staging (original local file unchanged).`);
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '260px 1fr', gap: 12, height: 'calc(100vh - 96px)' }}>
      <div className="panel" style={{ overflowY: 'auto', padding: 10 }}>
        <div className="row-between" style={{ marginBottom: 8 }}>
          <span className="panel-title">Staged Files ({files.length})</span>
          <button className="btn btn-sm" onClick={loadList}>Refresh</button>
        </div>
        {files.length === 0 ? (
          <div className="muted">No active staging session. Start a scan in Upload first.</div>
        ) : (
          <div className="col" style={{ gap: 2 }}>
            {files.map((f) => (
              <button
                key={f.repo_path}
                className={`nav-item ${activePath === f.repo_path ? 'active' : ''}`}
                style={{ padding: '5px 8px' }}
                onClick={() => openFile(f.repo_path)}
              >
                <span className="mono" style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {f.repo_path}
                </span>
                <span className="dim" style={{ marginLeft: 'auto', fontSize: 10.5 }}>{formatBytes(f.final_size)}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="panel" style={{ display: 'flex', flexDirection: 'column', minHeight: 0 }}>
        <div className="row-between" style={{ marginBottom: 8 }}>
          <div className="row">
            <span className="mono">{activePath || 'Select a staged file'}</span>
            {dirty && <span className="badge badge-warning">Unsaved</span>}
          </div>
          <div className="row">
            <button className={`btn btn-sm ${diffMode ? 'btn-accent' : ''}`} onClick={() => setDiffMode(!diffMode)} disabled={!activePath}>
              {diffMode ? 'Editor View' : 'Diff vs Original'}
            </button>
            <button className="btn btn-sm btn-primary" onClick={saveStaged} disabled={!activePath || diffMode}>
              Save to Staging
            </button>
          </div>
        </div>
        {err && <div className="alert alert-danger">{err}</div>}
        {msg && <div className="alert alert-success">{msg}</div>}
        <div style={{ flex: 1, minHeight: 300 }}>
          {activePath ? (
            <MonacoPanel
              value={content}
              original={original}
              language={detectLanguage(activePath)}
              diffMode={diffMode}
              height="100%"
              onChange={(v) => { setContent(v); setDirty(true); }}
            />
          ) : (
            <div className="muted" style={{ padding: 20 }}>
              Open any staged text file on the left to inspect or edit it with Monaco Editor without touching your original local file.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
