import React, { useMemo, useState } from 'react';
import {
  Search,
  RefreshCw,
  Plus,
  Lock,
  Globe,
  GitBranch,
  Folder,
  FileCode2,
  ExternalLink,
  UploadCloud,
  Copy,
  Trash2,
  Settings2,
  ChevronRight,
  GitCommitHorizontal,
  ShieldAlert,
  FolderGit2
} from 'lucide-react';
import { formatBytes, rpc } from '../bridge/api';
import { ContextMenu, type ContextMenuItem } from '../components/ui/ContextMenu';
import { Modal } from '../components/ui/Modal';
import { EmptyState } from '../components/ui/EmptyState';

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
  permissions_admin?: boolean;
}

interface TreeEntry {
  path: string;
  type: string;
  size: number;
  sha: string;
}

interface CommitItem {
  sha: string;
  message: string;
  author_name: string;
  date: string;
  html_url: string;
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
  const [detailTab, setDetailTab] = useState<'files' | 'commits' | 'settings'>('files');
  const [checkedRepos, setCheckedRepos] = useState<Set<string>>(new Set());

  const [branches, setBranches] = useState<Array<{ name: string }>>([]);
  const [branch, setBranch] = useState('main');
  const [tree, setTree] = useState<TreeEntry[]>([]);
  const [currentDir, setCurrentDir] = useState('');
  const [commits, setCommits] = useState<CommitItem[]>([]);
  const [previewPath, setPreviewPath] = useState('');
  const [previewContent, setPreviewContent] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [editDefaultBranch, setEditDefaultBranch] = useState('');

  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  const [repoMenu, setRepoMenu] = useState<{ x: number; y: number; repo: Repo } | null>(null);
  const [fileMenu, setFileMenu] = useState<{ x: number; y: number; entry: TreeEntry } | null>(null);
  const [visModal, setVisModal] = useState<{ repo: Repo; targetPrivate: boolean } | null>(null);
  const [delModal, setDelModal] = useState<Repo | null>(null);
  const [delConfirmText, setDelConfirmText] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return repos
      .filter((r) => (visFilter === 'all' ? true : visFilter === 'private' ? r.private : !r.private))
      .filter((r) => !q || r.full_name.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q))
      .sort((a, b) => sortBy === 'name' ? a.full_name.localeCompare(b.full_name) : (b.updated_at || '').localeCompare(a.updated_at || ''));
  }, [repos, query, visFilter, sortBy]);

  const currentChildren = useMemo(() => {
    const prefix = currentDir ? `${currentDir}/` : '';
    const dirs = new Map<string, TreeEntry>();
    const files: TreeEntry[] = [];
    for (const e of tree) {
      if (!e.path.startsWith(prefix)) continue;
      const rest = e.path.slice(prefix.length);
      if (!rest) continue;
      const slash = rest.indexOf('/');
      if (slash >= 0) {
        const dirName = rest.slice(0, slash);
        const dirPath = `${prefix}${dirName}`;
        if (!dirs.has(dirPath)) {
          dirs.set(dirPath, { path: dirPath, type: 'tree', size: 0, sha: '' });
        }
      } else if (e.type === 'tree') {
        dirs.set(e.path, e);
      } else {
        files.push(e);
      }
    }
    const dirList = Array.from(dirs.values()).sort((a, b) => a.path.localeCompare(b.path));
    files.sort((a, b) => a.path.localeCompare(b.path));
    return [...dirList, ...files];
  }, [tree, currentDir]);

  const inspectRepo = async (r: Repo, br?: string, tab?: 'files' | 'commits' | 'settings') => {
    setSelected(r);
    setEditDesc(r.description || '');
    setEditDefaultBranch(r.default_branch || 'main');
    if (tab) setDetailTab(tab);
    setErr('');
    setPreviewPath('');
    setPreviewContent('');
    setCurrentDir('');
    const targetBranch = br || r.default_branch || 'main';
    setBranch(targetBranch);
    try {
      const [brList, treeRes, commitList] = await Promise.all([
        rpc<Array<{ name: string }>>('repos.branches', { owner: r.owner, repo: r.name }),
        rpc<{ empty_repo: boolean; entries: TreeEntry[] }>('repos.tree', { owner: r.owner, repo: r.name, branch: targetBranch }),
        rpc<CommitItem[]>('repos.commits', { owner: r.owner, repo: r.name, branch: targetBranch, per_page: 25 }).catch(() => [])
      ]);
      setBranches(brList);
      setTree(treeRes.entries || []);
      setCommits(commitList || []);
    } catch (e) {
      setErr((e as Error).message);
      setTree([]);
      setCommits([]);
    }
  };

  const openFile = async (entry: TreeEntry) => {
    if (!selected) return;
    if (entry.type === 'tree') {
      setCurrentDir(entry.path);
      return;
    }
    setPreviewPath(entry.path);
    try {
      const res = await rpc<{ content: string }>('repos.file_content', {
        owner: selected.owner, repo: selected.name, path: entry.path, ref: branch
      });
      setPreviewContent(res.content);
    } catch (e) {
      setPreviewContent(`Unable to load preview: ${(e as Error).message}`);
    }
  };

  const applyVisibility = async () => {
    if (!visModal) return;
    setBusy(true);
    setErr('');
    setNotice('');
    try {
      const res = await rpc<{ ok: boolean; verified: boolean; repo: Repo }>('repos.set_visibility', {
        owner: visModal.repo.owner,
        repo: visModal.repo.name,
        private: visModal.targetPrivate
      });
      if (res.verified) {
        setNotice(`Verified visibility change: ${res.repo.full_name} is now ${res.repo.private ? 'Private' : 'Public'}.`);
        setSelected(res.repo);
        onRefresh();
      }
      setVisModal(null);
    } catch (e) {
      setErr((e as Error).message);
      setVisModal(null);
    } finally {
      setBusy(false);
    }
  };

  const saveSettings = async () => {
    if (!selected) return;
    setBusy(true);
    setErr('');
    setNotice('');
    try {
      const res = await rpc<{ ok: boolean; verified: boolean; repo: Repo }>('repos.update_settings', {
        owner: selected.owner,
        repo: selected.name,
        description: editDesc,
        default_branch: editDefaultBranch
      });
      if (res.verified) {
        setSelected(res.repo);
        setNotice(`Updated settings for ${res.repo.full_name}.`);
        onRefresh();
      }
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!delModal) return;
    setBusy(true);
    setErr('');
    setNotice('');
    try {
      const res = await rpc<{ ok: boolean; verified_deleted: boolean }>('repos.delete', {
        owner: delModal.owner,
        repo: delModal.name,
        confirmation: delConfirmText.trim()
      });
      if (res.verified_deleted) {
        setNotice(`Permanently deleted ${delModal.full_name} (verified removed from GitHub).`);
        if (selected?.full_name === delModal.full_name) setSelected(null);
        setDelModal(null);
        setDelConfirmText('');
        onRefresh();
      }
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const buildRepoMenu = (r: Repo): ContextMenuItem[] => [
    { id: 'open', label: 'Open on GitHub', icon: <ExternalLink size={13} />, onSelect: () => rpc('shell.open_url', { url: r.html_url }) },
    { id: 'upload', label: 'Upload to repository', icon: <UploadCloud size={13} />, onSelect: () => onSelectForUpload(r.owner, r.name, r.default_branch) },
    { id: 'copy', label: 'Copy repository URL', icon: <Copy size={13} />, onSelect: () => rpc('clipboard.write', { text: r.html_url }) },
    { id: 'sep1', label: '', separator: true },
    { id: 'vis', label: r.private ? 'Make Public...' : 'Make Private...', icon: r.private ? <Globe size={13} /> : <Lock size={13} />, onSelect: () => setVisModal({ repo: r, targetPrivate: !r.private }) },
    { id: 'settings', label: 'Repository settings', icon: <Settings2 size={13} />, onSelect: () => inspectRepo(r, r.default_branch, 'settings') },
    { id: 'sep2', label: '', separator: true },
    { id: 'delete', label: 'Delete repository...', icon: <Trash2 size={13} />, danger: true, onSelect: () => { setDelConfirmText(''); setDelModal(r); } }
  ];

  const buildFileMenu = (entry: TreeEntry): ContextMenuItem[] => [
    { id: 'open', label: entry.type === 'tree' ? 'Open folder' : 'Inspect file', icon: entry.type === 'tree' ? <Folder size={13} /> : <FileCode2 size={13} />, onSelect: () => openFile(entry) },
    { id: 'copy', label: 'Copy path', icon: <Copy size={13} />, onSelect: () => rpc('clipboard.write', { text: entry.path }) },
    ...(selected ? [{ id: 'gh', label: 'Open on GitHub', icon: <ExternalLink size={13} />, onSelect: () => rpc('shell.open_url', { url: `${selected.html_url}/blob/${branch}/${entry.path}` }) }] : [])
  ];

  const breadcrumbs = currentDir ? currentDir.split('/') : [];

  return (
    <div className="flex flex-col gap-3 h-full min-h-0">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-2 flex-wrap">
          <div className="relative">
            <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
            <input
              className="gl-input !pl-8 w-[240px]"
              placeholder="Search repositories..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <select className="gl-select" value={visFilter} onChange={(e) => setVisFilter(e.target.value as 'all' | 'private' | 'public')}>
            <option value="all">All visibility</option>
            <option value="private">Private</option>
            <option value="public">Public</option>
          </select>
          <select className="gl-select" value={sortBy} onChange={(e) => setSortBy(e.target.value as 'updated' | 'name')}>
            <option value="updated">Sort: Updated</option>
            <option value="name">Sort: Name</option>
          </select>
          {checkedRepos.size > 0 && (
            <span className="gl-badge gl-badge-accent">{checkedRepos.size} selected</span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button className="gl-btn" onClick={onRefresh}><RefreshCw size={13} /> Refresh</button>
          <button className="gl-btn gl-btn-primary" onClick={onOpenCreateRepo}><Plus size={14} /> New Repository</button>
        </div>
      </div>

      {err && <div className="gl-alert gl-alert-danger">{err}</div>}
      {notice && <div className="gl-alert gl-alert-success">{notice}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(310px,38%)_minmax(0,1fr)] gap-3 flex-1 min-h-0">
        <div className="gl-surface flex flex-col min-h-0 overflow-hidden">
          <div className="px-3.5 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between text-[11.5px] text-[var(--text-muted)]">
            <span className="font-semibold uppercase tracking-wider">Repositories ({filtered.length})</span>
            <span>Right-click for actions</span>
          </div>
          <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-subtle)]">
            {filtered.length === 0 ? (
              <EmptyState icon={<FolderGit2 size={18} />} title="No matching repositories" description="Adjust your search filter or create a new repository." />
            ) : filtered.map((r) => (
              <div
                key={r.full_name}
                onClick={() => inspectRepo(r)}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setRepoMenu({ x: e.clientX, y: e.clientY, repo: r });
                }}
                className="px-3.5 py-2.5 cursor-pointer transition-colors"
                style={{ background: selected?.full_name === r.full_name ? 'rgba(59,130,246,0.10)' : undefined }}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2 min-w-0">
                    <input
                      type="checkbox"
                      className="mt-1 accent-[#3b82f6]"
                      checked={checkedRepos.has(r.full_name)}
                      onClick={(e) => e.stopPropagation()}
                      onChange={(e) => {
                        const next = new Set(checkedRepos);
                        if (e.target.checked) next.add(r.full_name);
                        else next.delete(r.full_name);
                        setCheckedRepos(next);
                      }}
                    />
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        {r.private ? <Lock size={12} className="text-[var(--warning)] shrink-0" /> : <Globe size={12} className="text-[var(--text-muted)] shrink-0" />}
                        <span className="font-mono-ui text-[12.5px] font-medium truncate">{r.full_name}</span>
                      </div>
                      {r.description && <div className="text-[11.5px] text-[var(--text-muted)] truncate mt-0.5">{r.description}</div>}
                      <div className="flex items-center gap-2 mt-1 text-[11px] text-[var(--text-muted)]">
                        <span className="flex items-center gap-1 font-mono-ui"><GitBranch size={11} /> {r.default_branch}</span>
                        {r.updated_at && <span>{r.updated_at.slice(0, 10)}</span>}
                      </div>
                    </div>
                  </div>
                  <span className={`gl-badge ${r.private ? 'gl-badge-warning' : ''}`}>
                    {r.private ? 'Private' : 'Public'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="gl-surface flex flex-col min-h-0 overflow-hidden">
          {!selected ? (
            <EmptyState
              icon={<FolderGit2 size={20} />}
              title="Select a repository"
              description="Inspect remote files, switch branches, browse commits, manage visibility, or configure repository settings."
            />
          ) : (
            <>
              <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex items-center justify-between gap-3 flex-wrap">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-display text-[15px] font-semibold truncate">{selected.full_name}</span>
                    <span className={`gl-badge ${selected.private ? 'gl-badge-warning' : ''}`}>
                      {selected.private ? <Lock size={10} /> : <Globe size={10} />}
                      {selected.private ? 'Private' : 'Public'}
                    </span>
                  </div>
                  <div className="text-[11.5px] text-[var(--text-muted)] truncate mt-0.5">
                    {selected.description || 'No description'}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <select className="gl-select !h-[26px] font-mono-ui !text-[11.5px]" value={branch} onChange={(e) => inspectRepo(selected, e.target.value)}>
                    {(branches.length ? branches : [{ name: selected.default_branch }]).map((b) => (
                      <option key={b.name} value={b.name}>{b.name}</option>
                    ))}
                  </select>
                  <button className="gl-btn gl-btn-sm" onClick={() => rpc('shell.open_url', { url: selected.html_url })}>
                    <ExternalLink size={12} /> Open
                  </button>
                  <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={() => onSelectForUpload(selected.owner, selected.name, branch)}>
                    <UploadCloud size={12} /> Upload
                  </button>
                </div>
              </div>

              <div className="px-4 border-b border-[var(--border-subtle)] flex items-center gap-1 bg-[rgba(255,255,255,0.01)]">
                {(['files', 'commits', 'settings'] as const).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setDetailTab(tab)}
                    className={`px-3 py-2 text-[12px] font-medium border-b-2 transition-colors capitalize ${
                      detailTab === tab ? 'border-[var(--accent)] text-[var(--text-primary)]' : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>

              {detailTab === 'files' && (
                <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
                  <div className="px-4 py-2 border-b border-[var(--border-subtle)] flex items-center gap-1 text-[11.5px] font-mono-ui text-[var(--text-secondary)]">
                    <button className="hover:text-[var(--text-primary)]" onClick={() => { setCurrentDir(''); setPreviewPath(''); }}>
                      {selected.name}
                    </button>
                    {breadcrumbs.map((seg, i) => {
                      const target = breadcrumbs.slice(0, i + 1).join('/');
                      return (
                        <React.Fragment key={target}>
                          <ChevronRight size={12} className="text-[var(--text-muted)]" />
                          <button className="hover:text-[var(--text-primary)]" onClick={() => { setCurrentDir(target); setPreviewPath(''); }}>
                            {seg}
                          </button>
                        </React.Fragment>
                      );
                    })}
                  </div>
                  <div className="flex-1 overflow-y-auto">
                    <table className="gl-table">
                      <thead><tr><th>Name</th><th>Type</th><th>Size</th></tr></thead>
                      <tbody>
                        {currentChildren.length === 0 ? (
                          <tr><td colSpan={3} className="text-[var(--text-muted)]">Directory is empty.</td></tr>
                        ) : currentChildren.map((entry) => {
                          const display = entry.path.split('/').pop() || entry.path;
                          return (
                            <tr
                              key={entry.path}
                              className="cursor-pointer"
                              onClick={() => openFile(entry)}
                              onContextMenu={(e) => {
                                e.preventDefault();
                                setFileMenu({ x: e.clientX, y: e.clientY, entry });
                              }}
                            >
                              <td>
                                <div className="flex items-center gap-2 font-mono-ui text-[12px]">
                                  {entry.type === 'tree'
                                    ? <Folder size={13} className="text-[var(--accent)] shrink-0" />
                                    : <FileCode2 size={13} className="text-[var(--text-muted)] shrink-0" />}
                                  <span>{display}</span>
                                </div>
                              </td>
                              <td className="text-[var(--text-muted)]">{entry.type === 'tree' ? 'Folder' : 'File'}</td>
                              <td className="font-mono-ui text-[11.5px] text-[var(--text-muted)]">{entry.type === 'blob' ? formatBytes(entry.size) : '—'}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                    {previewPath && (
                      <div className="p-4 border-t border-[var(--border-subtle)]">
                        <div className="flex items-center justify-between mb-2">
                          <span className="font-mono-ui text-[11.5px] text-[var(--text-secondary)]">{previewPath}</span>
                          <button className="gl-btn gl-btn-sm gl-btn-ghost" onClick={() => setPreviewPath('')}>Close preview</button>
                        </div>
                        <pre className="font-mono-ui text-[11.5px] bg-[var(--bg-root)] border border-[var(--border-subtle)] rounded-[6px] p-3 max-h-[260px] overflow-auto m-0 selectable">
                          {previewContent}
                        </pre>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {detailTab === 'commits' && (
                <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-subtle)]">
                  {commits.length === 0 ? (
                    <EmptyState icon={<GitCommitHorizontal size={18} />} title="No commits found" description="This branch has no commits yet." />
                  ) : commits.map((c) => (
                    <div key={c.sha} className="px-4 py-3 flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-[12.5px] font-medium text-[var(--text-primary)]">{c.message.split('\n')[0]}</div>
                        <div className="text-[11.5px] text-[var(--text-muted)] mt-0.5">
                          {c.author_name || 'Unknown'} • {c.date ? c.date.replace('T', ' ').slice(0, 16) : ''}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="gl-badge font-mono-ui">{c.sha.slice(0, 7)}</span>
                        {c.html_url && (
                          <button className="gl-btn gl-btn-sm" onClick={() => rpc('shell.open_url', { url: c.html_url })}>
                            <ExternalLink size={12} />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {detailTab === 'settings' && (
                <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
                  <div className="gl-surface-elevated p-4 flex flex-col gap-3">
                    <div className="text-[13px] font-semibold">General</div>
                    <div className="flex flex-col gap-1.5">
                      <label className="text-[11.5px] text-[var(--text-secondary)]">Description</label>
                      <input className="gl-input" value={editDesc} onChange={(e) => setEditDesc(e.target.value)} />
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <label className="text-[11.5px] text-[var(--text-secondary)]">Default Branch</label>
                      <input className="gl-input font-mono-ui max-w-[240px]" value={editDefaultBranch} onChange={(e) => setEditDefaultBranch(e.target.value)} />
                    </div>
                    <div>
                      <button className="gl-btn gl-btn-primary" disabled={busy} onClick={saveSettings}>Save Changes</button>
                    </div>
                  </div>

                  <div className="gl-surface-elevated p-4 flex items-center justify-between gap-4">
                    <div>
                      <div className="text-[13px] font-semibold">Repository Visibility</div>
                      <div className="text-[12px] text-[var(--text-muted)] mt-0.5">
                        Currently <strong>{selected.private ? 'Private' : 'Public'}</strong>. Changing visibility updates GitHub and verifies the result.
                      </div>
                    </div>
                    <button
                      className="gl-btn"
                      disabled={busy}
                      onClick={() => setVisModal({ repo: selected, targetPrivate: !selected.private })}
                    >
                      {selected.private ? <Globe size={13} /> : <Lock size={13} />}
                      Make {selected.private ? 'Public' : 'Private'}
                    </button>
                  </div>

                  <div className="p-4 rounded-[8px] border border-[rgba(239,68,68,0.35)] bg-[rgba(239,68,68,0.06)] flex items-center justify-between gap-4">
                    <div>
                      <div className="text-[13px] font-semibold text-[#fca5a5] flex items-center gap-1.5">
                        <ShieldAlert size={14} /> Danger Zone — Delete Repository
                      </div>
                      <div className="text-[12px] text-[var(--text-secondary)] mt-0.5">
                        Permanently deletes <span className="font-mono-ui">{selected.full_name}</span> from GitHub. Requires the <span className="font-mono-ui">delete_repo</span> scope.
                      </div>
                    </div>
                    <button
                      className="gl-btn gl-btn-danger"
                      onClick={() => { setDelConfirmText(''); setDelModal(selected); }}
                    >
                      <Trash2 size={13} /> Delete
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {repoMenu && <ContextMenu x={repoMenu.x} y={repoMenu.y} items={buildRepoMenu(repoMenu.repo)} onClose={() => setRepoMenu(null)} />}
      {fileMenu && <ContextMenu x={fileMenu.x} y={fileMenu.y} items={buildFileMenu(fileMenu.entry)} onClose={() => setFileMenu(null)} />}

      {visModal && (
        <Modal title={`Change Visibility — ${visModal.repo.full_name}`} onClose={() => setVisModal(null)}>
          <div className="flex flex-col gap-3">
            <div className={`gl-alert ${visModal.targetPrivate ? 'gl-alert-warning' : 'gl-alert-danger'}`}>
              <ShieldAlert size={15} className="shrink-0" />
              <span>
                {visModal.targetPrivate
                  ? 'Converting to private may restrict existing collaborators, forks, or external integrations.'
                  : 'Converting to public makes all repository contents, code, and commit history visible to everyone on the internet.'}
              </span>
            </div>
            <div className="flex justify-end gap-2 mt-2">
              <button className="gl-btn" onClick={() => setVisModal(null)}>Cancel</button>
              <button className="gl-btn gl-btn-primary" disabled={busy} onClick={applyVisibility}>
                Confirm {visModal.targetPrivate ? 'Private' : 'Public'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {delModal && (
        <Modal title="Permanently Delete Repository" onClose={() => setDelModal(null)}>
          <div className="flex flex-col gap-3">
            <div className="gl-alert gl-alert-danger">
              <ShieldAlert size={15} className="shrink-0" />
              <span>This action cannot be undone. This permanently deletes the repository, issues, and commit history from GitHub.</span>
            </div>
            <div className="text-[12.5px] text-[var(--text-secondary)]">
              Type <strong className="font-mono-ui text-[var(--text-primary)] selectable">{delModal.full_name}</strong> to confirm deletion:
            </div>
            <input
              className="gl-input font-mono-ui"
              placeholder={delModal.full_name}
              value={delConfirmText}
              onChange={(e) => setDelConfirmText(e.target.value)}
            />
            <div className="flex justify-end gap-2 mt-2">
              <button className="gl-btn" onClick={() => setDelModal(null)}>Cancel</button>
              <button
                className="gl-btn gl-btn-danger"
                disabled={busy || delConfirmText.trim() !== delModal.full_name}
                onClick={confirmDelete}
              >
                <Trash2 size={13} /> Delete Permanently
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};
