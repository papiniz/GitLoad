import React, { useMemo, useState } from 'react';
import { formatBytes, rpc } from '../bridge/api';

interface Repo {
  name: string;
  owner: string;
  full_name: string;
  description: string;
  private: boolean;
  default_branch: string;
  updated_at: string;
  html_url: string;
  language: string;
}

interface TreeEntry {
  path: string;
  type: string;
  size: number;
  sha: string;
}

interface Props {
  repos: Repo[];
  onRefresh: () => void;
  onOpenCreateRepo: () => void;
  onSelectForUpload: (owner: string, repo: string, branch: string) => void;
}

export const RepositoriesView: React.FC<Props> = ({ repos, onRefresh, onOpenCreateRepo, onSelectForUpload }) => {
  const [query, setQuery] = useState('');
  const [visFilter, setVisFilter] = useState<'all' | 'private' | 'public'>('all');
  const [sortBy, setSortBy] = useState<'updated' | 'name'>('updated');
  const [selected, setSelected] = useState<Repo | null>(null);
  const [branches, setBranches] = useState<Array<{ name: string }>>([]);
  const [branch, setBranch] = useState('main');
  const [tree, setTree] = useState<TreeEntry[]>([]);
  const [previewPath, setPreviewPath] = useState('');
  const [previewContent, setPreviewContent] = useState('');
  const [err, setErr] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return repos
      .filter((r) => (visFilter === 'all' ? true : visFilter === 'private' ? r.private : !r.private))
      .filter((r) => !q || r.full_name.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q))
      .sort((a, b) => sortBy === 'name' ? a.full_name.localeCompare(b.full_name) : (b.updated_at || '').localeCompare(a.updated_at || ''));
  }, [repos, query, visFilter, sortBy]);

  const inspectRepo = async (r: Repo, br?: string) => {
    setSelected(r);
    setErr('');
    setPreviewPath('');
    setPreviewContent('');
    const targetBranch = br || r.default_branch || 'main';
    setBranch(targetBranch);
    try {
      const [brList, treeRes] = await Promise.all([
        rpc<Array<{ name: string }>>('repos.branches', { owner: r.owner, repo: r.name }),
        rpc<{ empty_repo: boolean; entries: TreeEntry[] }>('repos.tree', { owner: r.owner, repo: r.name, branch: targetBranch })
      ]);
      setBranches(brList);
      setTree(treeRes.entries || []);
    } catch (e) {
      setErr((e as Error).message);
      setTree([]);
    }
  };

  const openFile = async (p: string) => {
    if (!selected) return;
    setPreviewPath(p);
    try {
      const res = await rpc<{ content: string }>('repos.file_content', {
        owner: selected.owner, repo: selected.name, path: p, ref: branch
      });
      setPreviewContent(res.content);
    } catch (e) {
      setPreviewContent(`Unable to load preview: ${(e as Error).message}`);
    }
  };

  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="panel">
        <div className="row-between">
          <div className="row">
            <input className="input" placeholder="Search repositories..." value={query} onChange={(e) => setQuery(e.target.value)} style={{ width: 240 }} />
            <select className="select" value={visFilter} onChange={(e) => setVisFilter(e.target.value as 'all' | 'private' | 'public')}>
              <option value="all">All visibility</option>
              <option value="private">Private</option>
              <option value="public">Public</option>
            </select>
            <select className="select" value={sortBy} onChange={(e) => setSortBy(e.target.value as 'updated' | 'name')}>
              <option value="updated">Sort: Recently updated</option>
              <option value="name">Sort: Name</option>
            </select>
          </div>
          <div className="row">
            <button className="btn" onClick={onRefresh}>Refresh</button>
            <button className="btn btn-primary" onClick={onOpenCreateRepo}>New Repository</button>
          </div>
        </div>
      </div>

      {err && <div className="alert alert-danger">{err}</div>}

      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="panel">
          <div className="panel-title" style={{ marginBottom: 8 }}>Repositories ({filtered.length})</div>
          <table className="table">
            <thead>
              <tr><th>Repository</th><th>Branch</th><th>Vis</th><th></th></tr>
            </thead>
            <tbody>
              {filtered.map((r) => (
                <tr key={r.full_name} style={{ cursor: 'pointer', background: selected?.full_name === r.full_name ? '#1c2128' : undefined }} onClick={() => inspectRepo(r)}>
                  <td>
                    <div className="mono">{r.full_name}</div>
                    {r.description && <div className="dim" style={{ fontSize: 11 }}>{r.description}</div>}
                  </td>
                  <td className="mono muted">{r.default_branch}</td>
                  <td><span className={`badge ${r.private ? 'badge-warning' : ''}`}>{r.private ? 'Private' : 'Public'}</span></td>
                  <td>
                    <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); onSelectForUpload(r.owner, r.name, r.default_branch); }}>
                      Upload
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="panel">
          {!selected ? (
            <div className="muted">Select a repository to inspect its branches and remote files.</div>
          ) : (
            <div className="col">
              <div className="row-between">
                <div>
                  <div className="panel-title mono">{selected.full_name}</div>
                  <div className="dim" style={{ fontSize: 11 }}>{selected.updated_at}</div>
                </div>
                <div className="row">
                  <select className="select" value={branch} onChange={(e) => inspectRepo(selected, e.target.value)}>
                    {(branches.length ? branches : [{ name: selected.default_branch }]).map((b) => (
                      <option key={b.name} value={b.name}>{b.name}</option>
                    ))}
                  </select>
                  <button className="btn btn-sm" onClick={() => rpc('shell.open_url', { url: selected.html_url })}>Open</button>
                  <button className="btn btn-sm btn-primary" onClick={() => onSelectForUpload(selected.owner, selected.name, branch)}>Upload Here</button>
                </div>
              </div>

              <div style={{ maxHeight: 260, overflowY: 'auto', border: '1px solid #21262d', borderRadius: 6 }}>
                <table className="table">
                  <thead><tr><th>Path</th><th>Type</th><th>Size</th></tr></thead>
                  <tbody>
                    {tree.length === 0 ? (
                      <tr><td colSpan={3} className="muted">Repository branch is empty.</td></tr>
                    ) : tree.slice(0, 200).map((t) => (
                      <tr key={t.path} style={{ cursor: t.type === 'blob' ? 'pointer' : 'default' }} onClick={() => t.type === 'blob' && openFile(t.path)}>
                        <td className="mono">{t.path}</td>
                        <td className="muted">{t.type}</td>
                        <td className="muted">{t.type === 'blob' ? formatBytes(t.size) : ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {previewPath && (
                <div>
                  <div className="muted mono" style={{ marginBottom: 4 }}>{previewPath}</div>
                  <pre className="mono" style={{ background: '#0a0d12', border: '1px solid #30363d', borderRadius: 6, padding: 10, maxHeight: 220, overflow: 'auto', margin: 0 }}>
                    {previewContent}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
