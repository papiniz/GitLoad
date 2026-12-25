import React, { useCallback, useEffect, useState } from 'react';
import { onEvent, rpc } from './bridge/api';
import { Sidebar, type ViewId } from './components/Sidebar';
import { t, type Lang } from './i18n';
import { OverviewView } from './views/OverviewView';
import { RepositoriesView } from './views/RepositoriesView';
import { UploadPipelineView } from './views/UploadPipelineView';
import { FileExplorerView } from './views/FileExplorerView';
import { ReadmeEditorView } from './views/ReadmeEditorView';
import { SecurityCenterView } from './views/SecurityCenterView';
import { HistoryView } from './views/HistoryView';
import { SettingsView } from './views/SettingsView';

interface Repo {
  name: string; owner: string; full_name: string; description: string;
  private: boolean; default_branch: string; updated_at: string; html_url: string; language: string;
}

export const App: React.FC = () => {
  const [view, setView] = useState<ViewId>('overview');
  const [lang, setLang] = useState<Lang>('en');
  const [version, setVersion] = useState('1.0.0');
  const [defaultCertMode, setDefaultCertMode] = useState('manual_review');
  const [account, setAccount] = useState<{ connected: boolean; login?: string; name?: string; scopes?: string[]; organizations?: string[] } | null>(null);
  const [repos, setRepos] = useState<Repo[]>([]);
  const [history, setHistory] = useState<Array<{ id: number; owner: string; repo: string; branch: string; commit_sha: string; commit_message: string; timestamp: string; status: string; final_size: number }>>([]);
  const [uploadTarget, setUploadTarget] = useState({ owner: '', repo: '', branch: 'main' });
  const [updateBanner, setUpdateBanner] = useState<{ tag: string; notes: string; url: string } | null>(null);

  // Create repo modal
  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newPrivate, setNewPrivate] = useState(true);
  const [newAutoInit, setNewAutoInit] = useState(false);
  const [newGitignore, setNewGitignore] = useState('');
  const [newLicense, setNewLicense] = useState('');
  const [createErr, setCreateErr] = useState('');

  const loadAccountAndRepos = useCallback(async () => {
    try {
      const acct = await rpc<NonNullable<typeof account>>('auth.status');
      setAccount(acct);
      if (acct.connected) {
        const list = await rpc<Repo[]>('repos.list');
        setRepos(list);
      } else {
        setRepos([]);
      }
    } catch {}
    try {
      const h = await rpc<typeof history>('history.list', { limit: 20 });
      setHistory(h);
    } catch {}
  }, []);

  useEffect(() => {
    rpc<{ version: string; settings: { language: Lang; default_cert_mode: string } }>('app.info').then((info) => {
      setVersion(info.version || '1.0.0');
      if (info.settings?.language) setLang(info.settings.language);
      if (info.settings?.default_cert_mode) setDefaultCertMode(info.settings.default_cert_mode);
    }).catch(() => {});
    loadAccountAndRepos();

    const offUpd = onEvent('update_check', (data) => {
      const r = data as { ok: boolean; update_available: boolean; latest: { tag_name: string; body_notes: string; html_url: string } };
      if (r?.ok && r.update_available && r.latest?.tag_name) {
        setUpdateBanner({ tag: r.latest.tag_name, notes: r.latest.body_notes, url: r.latest.html_url });
      }
    });
    return offUpd;
  }, [loadAccountAndRepos]);

  const handleCreateRepo = async () => {
    setCreateErr('');
    try {
      const created = await rpc<Repo>('repos.create', {
        name: newName.trim(), description: newDesc, private: newPrivate,
        auto_init: newAutoInit, gitignore_template: newGitignore, license_template: newLicense
      });
      setShowCreate(false);
      setNewName(''); setNewDesc('');
      await loadAccountAndRepos();
      setUploadTarget({ owner: created.owner, repo: created.name, branch: created.default_branch });
    } catch (e) {
      setCreateErr((e as Error).message);
    }
  };

  return (
    <div className="app-shell">
      <Sidebar active={view} onSelect={setView} lang={lang} version={version} accountLogin={account?.connected ? account.login : undefined} />

      <div className="main-area">
        {updateBanner && (
          <div className="update-banner">
            <span>GitLoad update available: <strong className="mono">{updateBanner.tag}</strong></span>
            <div className="row">
              <button className="btn btn-sm btn-primary" onClick={() => rpc('updater.install')}>Update Now</button>
              <button className="btn btn-sm" onClick={() => setUpdateBanner(null)}>Remind Later</button>
            </div>
          </div>
        )}

        <header className="topbar">
          <div className="topbar-title">{t(lang, `nav.${view}`)}</div>
          <div className="topbar-right">
            <select className="select" style={{ height: 26, fontSize: 11.5 }} value={lang} onChange={(e) => {
              const l = e.target.value as Lang;
              setLang(l);
              rpc('settings.update', { language: l }).catch(() => {});
            }}>
              <option value="en">EN</option>
              <option value="tr">TR</option>
              <option value="de">DE</option>
            </select>
            <span className={`badge ${account?.connected ? 'badge-success' : ''}`}>
              {account?.connected ? `@${account.login}` : t(lang, 'common.disconnected')}
            </span>
          </div>
        </header>

        <main className="content">
          {view === 'overview' && (
            <OverviewView
              lang={lang} version={version} account={account} repos={repos} history={history}
              onNavigate={setView}
              onOpenCreateRepo={() => setShowCreate(true)}
              onSelectRepoForUpload={(owner, repo, branch) => { setUploadTarget({ owner, repo, branch }); setView('upload'); }}
            />
          )}
          {view === 'repositories' && (
            <RepositoriesView
              repos={repos} onRefresh={loadAccountAndRepos}
              onOpenCreateRepo={() => setShowCreate(true)}
              onSelectForUpload={(owner, repo, branch) => { setUploadTarget({ owner, repo, branch }); setView('upload'); }}
            />
          )}
          {view === 'upload' && (
            <UploadPipelineView
              repos={repos}
              initialOwner={uploadTarget.owner}
              initialRepo={uploadTarget.repo}
              initialBranch={uploadTarget.branch}
              defaultCertMode={defaultCertMode}
            />
          )}
          {view === 'explorer' && <FileExplorerView />}
          {view === 'readme' && <ReadmeEditorView />}
          {view === 'security' && <SecurityCenterView />}
          {view === 'history' && <HistoryView />}
          {view === 'settings' && (
            <SettingsView lang={lang} onLangChange={setLang} account={account} onAccountChanged={loadAccountAndRepos} version={version} />
          )}
        </main>
      </div>

      {showCreate && (
        <div className="modal-backdrop" onClick={() => setShowCreate(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="row-between" style={{ marginBottom: 12 }}>
              <div className="panel-title">Create GitHub Repository</div>
              <button className="btn btn-sm" onClick={() => setShowCreate(false)}>Close</button>
            </div>
            {createErr && <div className="alert alert-danger">{createErr}</div>}
            <div className="col" style={{ gap: 10 }}>
              <input className="input" placeholder="Repository name" value={newName} onChange={(e) => setNewName(e.target.value)} />
              <input className="input" placeholder="Description (optional)" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
              <div className="row">
                <label className="row"><input type="checkbox" checked={newPrivate} onChange={(e) => setNewPrivate(e.target.checked)} /> Private repository</label>
                <label className="row"><input type="checkbox" checked={newAutoInit} onChange={(e) => setNewAutoInit(e.target.checked)} /> Initialize with README</label>
              </div>
              <div className="grid-2">
                <input className="input" placeholder=".gitignore template (e.g. C++)" value={newGitignore} onChange={(e) => setNewGitignore(e.target.value)} />
                <input className="input" placeholder="License (e.g. mit)" value={newLicense} onChange={(e) => setNewLicense(e.target.value)} />
              </div>
              <div className="row" style={{ justifyContent: 'flex-end', marginTop: 6 }}>
                <button className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
                <button className="btn btn-primary" disabled={!newName.trim()} onClick={handleCreateRepo}>Create Repository</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
