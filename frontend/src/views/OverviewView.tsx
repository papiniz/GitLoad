import React, { useState } from 'react';
import {
  FolderGit2,
  UploadCloud,
  Plus,
  Lock,
  Globe,
  ArrowUpRight,
  GitCommitHorizontal,
  Download,
  ExternalLink
} from 'lucide-react';
import { formatBytes, rpc } from '../bridge/api';
import { t, type Lang } from '../i18n';
import type { ViewId } from '../components/Sidebar';
import { ContextMenu, type ContextMenuItem } from '../components/ui/ContextMenu';
import { EmptyState } from '../components/ui/EmptyState';

interface Repo {
  owner: string;
  name: string;
  full_name: string;
  description: string;
  private: boolean;
  default_branch: string;
  updated_at: string;
  html_url: string;
}

interface Props {
  lang: Lang;
  version: string;
  account: { connected: boolean; login?: string; name?: string; scopes?: string[]; organizations?: string[] } | null;
  repos: Repo[];
  history: Array<{ id: number; owner: string; repo: string; branch: string; commit_sha: string; commit_message: string; timestamp: string; status: string; final_size: number; commit_url?: string }>;
  updateTag?: string | null;
  onInstallUpdate?: () => void;
  onNavigate: (v: ViewId) => void;
  onOpenCreateRepo: () => void;
  onSelectRepoForUpload: (owner: string, repo: string, branch: string) => void;
}

export const OverviewView: React.FC<Props> = ({
  lang, version, account, repos, history, updateTag, onInstallUpdate,
  onNavigate, onOpenCreateRepo, onSelectRepoForUpload
}) => {
  const [menu, setMenu] = useState<{ x: number; y: number; repo: Repo } | null>(null);

  const menuItems = (r: Repo): ContextMenuItem[] => [
    { id: 'upload', label: 'Upload to repository', icon: <UploadCloud size={13} />, onSelect: () => onSelectRepoForUpload(r.owner, r.name, r.default_branch) },
    { id: 'open', label: 'Open on GitHub', icon: <ExternalLink size={13} />, onSelect: () => rpc('shell.open_url', { url: r.html_url }) },
    { id: 'copy', label: 'Copy repository URL', icon: <ArrowUpRight size={13} />, onSelect: () => rpc('clipboard.write', { text: r.html_url }) }
  ];

  return (
    <div className="flex flex-col gap-5 max-w-[1280px]">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="font-display text-[20px] font-semibold tracking-tight m-0 text-[var(--text-primary)]">
            {account?.connected ? `Welcome back, ${account.login}` : 'GitLoad Workspace'}
          </h1>
          <p className="text-[12.5px] text-[var(--text-secondary)] mt-1 mb-0">
            {account?.connected
              ? `Connected with ${account.scopes?.length ? account.scopes.join(', ') : 'standard'} permissions.`
              : 'Connect a GitHub account in Settings to manage repositories and publish verified commits.'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button className="gl-btn" onClick={onOpenCreateRepo}>
            <Plus size={14} /> {t(lang, 'overview.createRepo')}
          </button>
          <button className="gl-btn gl-btn-primary" onClick={() => onNavigate('upload')}>
            <UploadCloud size={14} /> {t(lang, 'overview.quickUpload')}
          </button>
        </div>
      </div>

      {updateTag && (
        <div className="gl-alert gl-alert-info justify-between">
          <div className="flex items-center gap-2">
            <Download size={14} />
            <span>Update available: <strong className="font-mono-ui">{updateTag}</strong></span>
          </div>
          <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={onInstallUpdate}>Update Now</button>
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="gl-surface px-4 py-3">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">{t(lang, 'overview.account')}</div>
          <div className="font-display text-[17px] font-semibold mt-1 truncate">
            {account?.connected ? account.login : t(lang, 'common.disconnected')}
          </div>
        </div>
        <div className="gl-surface px-4 py-3">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">Repositories</div>
          <div className="font-display text-[17px] font-semibold mt-1 tabular-nums">{repos.length}</div>
        </div>
        <div className="gl-surface px-4 py-3">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">Published Commits</div>
          <div className="font-display text-[17px] font-semibold mt-1 tabular-nums">{history.length}</div>
        </div>
        <div className="gl-surface px-4 py-3">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">{t(lang, 'overview.appVersion')}</div>
          <div className="font-display text-[17px] font-semibold mt-1 font-mono-ui">v{version}</div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-start">
        <section className="gl-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex items-center justify-between">
            <h2 className="text-[13px] font-semibold m-0">{t(lang, 'overview.recentRepos')}</h2>
            <button className="gl-btn gl-btn-ghost gl-btn-sm" onClick={() => onNavigate('repositories')}>
              View all <ArrowUpRight size={13} />
            </button>
          </div>
          {repos.length === 0 ? (
            <EmptyState
              icon={<FolderGit2 size={18} />}
              title="No repositories loaded"
              description="Connect your GitHub account in Settings to browse and manage repositories."
              action={<button className="gl-btn gl-btn-sm" onClick={() => onNavigate('settings')}>Open Settings</button>}
            />
          ) : (
            <div className="divide-y divide-[var(--border-subtle)]">
              {repos.slice(0, 6).map((r) => (
                <div
                  key={r.full_name}
                  className="px-4 py-2.5 flex items-center justify-between gap-3 hover:bg-[rgba(255,255,255,0.025)] transition-colors"
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setMenu({ x: e.clientX, y: e.clientY, repo: r });
                  }}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      {r.private ? <Lock size={12} className="text-[var(--warning)] shrink-0" /> : <Globe size={12} className="text-[var(--text-muted)] shrink-0" />}
                      <span className="font-mono-ui text-[12.5px] font-medium truncate">{r.full_name}</span>
                    </div>
                    {r.description && <div className="text-[11.5px] text-[var(--text-muted)] truncate mt-0.5">{r.description}</div>}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="gl-badge font-mono-ui">{r.default_branch}</span>
                    <button className="gl-btn gl-btn-sm" onClick={() => onSelectRepoForUpload(r.owner, r.name, r.default_branch)}>
                      Upload
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="gl-surface overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex items-center justify-between">
            <h2 className="text-[13px] font-semibold m-0">{t(lang, 'overview.recentActivity')}</h2>
            <button className="gl-btn gl-btn-ghost gl-btn-sm" onClick={() => onNavigate('history')}>
              History <ArrowUpRight size={13} />
            </button>
          </div>
          {history.length === 0 ? (
            <EmptyState
              icon={<GitCommitHorizontal size={18} />}
              title={t(lang, 'overview.noActivity')}
              description="Verified uploads will appear here with commit SHA, size, and security actions."
            />
          ) : (
            <div className="divide-y divide-[var(--border-subtle)]">
              {history.slice(0, 6).map((h) => (
                <div key={h.id} className="px-4 py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono-ui text-[12px] truncate">{h.owner}/{h.repo}</div>
                    <div className="text-[11.5px] text-[var(--text-muted)] truncate mt-0.5">{h.commit_message}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono-ui text-[11px] text-[var(--text-muted)]">{h.commit_sha?.slice(0, 7)}</span>
                    <span className="text-[11px] text-[var(--text-muted)]">{formatBytes(h.final_size)}</span>
                    <span className={`gl-badge ${h.status === 'success' ? 'gl-badge-success' : 'gl-badge-danger'}`}>{h.status}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menuItems(menu.repo)} onClose={() => setMenu(null)} />}
    </div>
  );
};
