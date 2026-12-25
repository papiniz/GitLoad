import React from 'react';
import { formatBytes } from '../bridge/api';
import { t, type Lang } from '../i18n';
import type { ViewId } from '../components/Sidebar';

interface Props {
  lang: Lang;
  version: string;
  account: { connected: boolean; login?: string; name?: string; scopes?: string[]; organizations?: string[] } | null;
  repos: Array<{ full_name: string; private: boolean; default_branch: string; updated_at: string; html_url: string }>;
  history: Array<{ id: number; owner: string; repo: string; branch: string; commit_sha: string; commit_message: string; timestamp: string; status: string; final_size: number }>;
  onNavigate: (v: ViewId) => void;
  onOpenCreateRepo: () => void;
  onSelectRepoForUpload: (owner: string, repo: string, branch: string) => void;
}

export const OverviewView: React.FC<Props> = ({
  lang, version, account, repos, history, onNavigate, onOpenCreateRepo, onSelectRepoForUpload
}) => {
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="grid-4">
        <div className="stat-box">
          <div className="stat-label">{t(lang, 'overview.account')}</div>
          <div className="stat-val" style={{ fontSize: 15 }}>
            {account?.connected ? account.login : t(lang, 'common.disconnected')}
          </div>
          <div className="dim" style={{ fontSize: 11, marginTop: 2 }}>
            {account?.connected ? `${account.scopes?.join(', ') || 'authenticated'}` : 'Connect in Settings'}
          </div>
        </div>
        <div className="stat-box">
          <div className="stat-label">Repositories</div>
          <div className="stat-val">{repos.length}</div>
          <div className="dim" style={{ fontSize: 11, marginTop: 2 }}>Accessible on GitHub</div>
        </div>
        <div className="stat-box">
          <div className="stat-label">Published Operations</div>
          <div className="stat-val">{history.length}</div>
          <div className="dim" style={{ fontSize: 11, marginTop: 2 }}>Verified local history</div>
        </div>
        <div className="stat-box">
          <div className="stat-label">{t(lang, 'overview.appVersion')}</div>
          <div className="stat-val">v{version}</div>
          <div className="dim" style={{ fontSize: 11, marginTop: 2 }}>Windows x64</div>
        </div>
      </div>

      <div className="panel">
        <div className="row-between">
          <div>
            <div className="panel-title">Quick Actions</div>
            <div className="muted" style={{ fontSize: 12 }}>Create a repository or launch the secure publishing pipeline.</div>
          </div>
          <div className="row">
            <button className="btn" onClick={onOpenCreateRepo}>{t(lang, 'overview.createRepo')}</button>
            <button className="btn btn-primary" onClick={() => onNavigate('upload')}>{t(lang, 'overview.quickUpload')}</button>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title">{t(lang, 'overview.recentRepos')}</div>
            <button className="btn btn-sm" onClick={() => onNavigate('repositories')}>Browse All</button>
          </div>
          {repos.length === 0 ? (
            <div className="muted">Connect your GitHub account in Settings to browse repositories.</div>
          ) : (
            <table className="table">
              <thead>
                <tr><th>Repository</th><th>Visibility</th><th>Action</th></tr>
              </thead>
              <tbody>
                {repos.slice(0, 6).map((r) => {
                  const [own, nm] = r.full_name.split('/');
                  return (
                    <tr key={r.full_name}>
                      <td className="mono">{r.full_name}</td>
                      <td><span className={`badge ${r.private ? 'badge-warning' : ''}`}>{r.private ? 'Private' : 'Public'}</span></td>
                      <td>
                        <button className="btn btn-sm" onClick={() => onSelectRepoForUpload(own, nm, r.default_branch)}>
                          Upload
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div className="panel-title">{t(lang, 'overview.recentActivity')}</div>
            <button className="btn btn-sm" onClick={() => onNavigate('history')}>View History</button>
          </div>
          {history.length === 0 ? (
            <div className="muted">{t(lang, 'overview.noActivity')}</div>
          ) : (
            <table className="table">
              <thead>
                <tr><th>Repo</th><th>Commit</th><th>Size</th><th>Status</th></tr>
              </thead>
              <tbody>
                {history.slice(0, 6).map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{h.owner}/{h.repo}</td>
                    <td className="mono muted">{h.commit_sha?.slice(0, 7)}</td>
                    <td className="muted">{formatBytes(h.final_size)}</td>
                    <td><span className={`badge ${h.status === 'success' ? 'badge-success' : 'badge-danger'}`}>{h.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
};
