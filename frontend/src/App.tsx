import React, { useCallback, useEffect, useState } from 'react';
import { onEvent, rpc } from './bridge/api';
import { Sidebar, type ViewId } from './components/Sidebar';
import { Modal } from './components/ui/Modal';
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

export const App: React.FC = () => {
  const [view, setView] = useState<ViewId>('overview');
  const [lang, setLang] = useState<Lang>('en');
  const [version, setVersion] = useState('1.0.0');
  const [defaultCertMode, setDefaultCertMode] = useState('manual_review');
  const [account, setAccount] = useState<{ connected: boolean; login?: string; name?: string; scopes?: string[]; organizations?: string[] } | null>(null);
  const [repos, setRepos] = useState<Repo[]>([]);
  const [history, setHistory] = useState<Array<{ id: number; owner: string; repo: string; branch: string; commit_sha: string; commit_message: string; timestamp: string; status: string; final_size: number; commit_url?: string }>>([]);
  const [uploadTarget, setUploadTarget] = useState({ owner: '', repo: '', branch: 'main' });
  const [explorerTargetPath, setExplorerTargetPath] = useState('');
  const [updateTag, setUpdateTag] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newPrivate, setNewPrivate] = useState(true);
  const [newAutoInit, setNewAutoInit] = useState(false);
  const [newGitignore, setNewGitignore] = useState('');
  const [newLicense, setNewLicense] = useState('');
  const [createErr, setCreateErr] = useState('');

  useEffect(() => {
    const suppressDefaultMenu = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) return;
      e.preventDefault();
    };
    window.addEventListener('contextmenu', suppressDefaultMenu);
    return () => window.removeEventListener('contextmenu', suppressDefaultMenu);
  }, []);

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
      const r = data as { ok: boolean; update_available: boolean; latest: { tag_name: string } };
      if (r?.ok && r.update_available && r.latest?.tag_name) {
        setUpdateTag(r.latest.tag_name);
      }
    });
    return offUpd;
  }, [loadAccountAndRepos]);

  const handleCreateRepo = async () => {
    setCreateErr('');
    try {
      const created = await rpc<Repo>('repos.create', {
        name: newName.trim(),
        description: newDesc,
        private: newPrivate,
        auto_init: newAutoInit,
        gitignore_template: newGitignore,
        license_template: newLicense
      });
      setShowCreate(false);
      setNewName('');
      setNewDesc('');
      await loadAccountAndRepos();
      setUploadTarget({ owner: created.owner, repo: created.name, branch: created.default_branch });
    } catch (e) {
      setCreateErr((e as Error).message);
    }
  };

  return (
    <div className="gl-shell">
      <Sidebar
        active={view}
        onSelect={setView}
        lang={lang}
        version={version}
        accountLogin={account?.connected ? account.login : undefined}
        hasUpdate={Boolean(updateTag)}
      />

      <div className="gl-main">
        <header className="gl-topbar">
          <div className="font-display text-[13.5px] font-semibold tracking-tight text-[var(--text-primary)]">
            {t(lang, `nav.${view}`)}
          </div>
          <div className="flex items-center gap-2.5">
            <select
              className="gl-select !h-[26px] !text-[11.5px]"
              value={lang}
              onChange={(e) => {
                const l = e.target.value as Lang;
                setLang(l);
                rpc('settings.update', { language: l }).catch(() => {});
              }}
            >
              <option value="en">EN</option>
              <option value="tr">TR</option>
              <option value="de">DE</option>
            </select>
            <span className={`gl-badge ${account?.connected ? 'gl-badge-success' : ''}`}>
              {account?.connected ? account.login : t(lang, 'common.disconnected')}
            </span>
          </div>
        </header>

        <main key={view} className="gl-content">
          {view === 'overview' && (
            <OverviewView
              lang={lang}
              version={version}
              account={account}
              repos={repos}
              history={history}
              updateTag={updateTag}
              onInstallUpdate={() => rpc('updater.install')}
              onNavigate={setView}
              onOpenCreateRepo={() => setShowCreate(true)}
              onSelectRepoForUpload={(owner, repo, branch) => { setUploadTarget({ owner, repo, branch }); setView('upload'); }}
            />
          )}
          {view === 'repositories' && (
            <RepositoriesView
              repos={repos}
              onRefresh={loadAccountAndRepos}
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
              onOpenInExplorer={(rp) => { setExplorerTargetPath(rp); setView('explorer'); }}
            />
          )}
          {view === 'explorer' && (
            <FileExplorerView
              initialPath={explorerTargetPath}
              onInitialPathConsumed={() => setExplorerTargetPath('')}
            />
          )}
          {view === 'readme' && <ReadmeEditorView />}
          {view === 'security' && (
            <SecurityCenterView
              onOpenInExplorer={(rp) => { setExplorerTargetPath(rp); setView('explorer'); }}
            />
          )}
          {view === 'history' && <HistoryView />}
          {view === 'settings' && (
            <SettingsView lang={lang} onLangChange={setLang} account={account} onAccountChanged={loadAccountAndRepos} version={version} />
          )}
        </main>
      </div>

      {showCreate && (
        <Modal title="Create Repository" onClose={() => setShowCreate(false)}>
          <div className="flex flex-col gap-3">
            {createErr && <div className="gl-alert gl-alert-danger">{createErr}</div>}
            <input className="gl-input" placeholder="Repository name" value={newName} onChange={(e) => setNewName(e.target.value)} />
            <input className="gl-input" placeholder="Description (optional)" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
            <div className="flex items-center gap-4 text-[12px] text-[var(--text-secondary)]">
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" className="accent-[#3b82f6]" checked={newPrivate} onChange={(e) => setNewPrivate(e.target.checked)} /> Private
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" className="accent-[#3b82f6]" checked={newAutoInit} onChange={(e) => setNewAutoInit(e.target.checked)} /> Initialize README
              </label>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input className="gl-input" placeholder=".gitignore (e.g. C++)" value={newGitignore} onChange={(e) => setNewGitignore(e.target.value)} />
              <input className="gl-input" placeholder="License (e.g. mit)" value={newLicense} onChange={(e) => setNewLicense(e.target.value)} />
            </div>
            <div className="flex justify-end gap-2 mt-2">
              <button className="gl-btn" onClick={() => setShowCreate(false)}>Cancel</button>
              <button className="gl-btn gl-btn-primary" disabled={!newName.trim()} onClick={handleCreateRepo}>Create Repository</button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};
