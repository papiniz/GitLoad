import React, { useEffect, useState } from 'react';
import {
  FileCode2,
  RefreshCw,
  Save,
  GitCompareArrows,
  X,
  Copy,
  Ban,
  FolderOpen
} from 'lucide-react';
import { formatBytes, rpc } from '../bridge/api';
import { detectLanguage, MonacoPanel } from '../components/MonacoPanel';
import { ContextMenu, type ContextMenuItem } from '../components/ui/ContextMenu';
import { EmptyState } from '../components/ui/EmptyState';

interface StagedItem {
  repo_path: string;
  op: string;
  original_size: number;
  final_size: number;
  is_binary: boolean;
}

interface EditorTab {
  path: string;
  content: string;
  original: string;
  dirty: boolean;
}

interface Props {
  initialPath?: string;
  onInitialPathConsumed?: () => void;
}

export const FileExplorerView: React.FC<Props> = ({ initialPath, onInitialPathConsumed }) => {
  const [files, setFiles] = useState<StagedItem[]>([]);
  const [tabs, setTabs] = useState<EditorTab[]>([]);
  const [activePath, setActivePath] = useState('');
  const [diffMode, setDiffMode] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [menu, setMenu] = useState<{ x: number; y: number; file: StagedItem } | null>(null);

  const loadList = async () => {
    try {
      const list = await rpc<StagedItem[]>('staging.list');
      setFiles(list.filter((f) => f.op !== 'excluded'));
    } catch {}
  };

  useEffect(() => { loadList(); }, []);

  useEffect(() => {
    if (initialPath) {
      openFile(initialPath).finally(() => {
        if (onInitialPathConsumed) onInitialPathConsumed();
      });
    }
  }, [initialPath]);

  const activeTab = tabs.find((t) => t.path === activePath) || null;

  const openFile = async (rp: string) => {
    setErr(''); setMsg('');
    if (tabs.some((t) => t.path === rp)) {
      setActivePath(rp);
      return;
    }
    try {
      const res = await rpc<{ staged: string; original: string; available: boolean }>('staging.read', { repo_path: rp });
      if (!res.available) { setErr('Binary or unavailable file cannot be edited as text.'); return; }
      setTabs((prev) => [...prev, { path: rp, content: res.staged, original: res.original, dirty: false }]);
      setActivePath(rp);
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const closeTab = (rp: string) => {
    const next = tabs.filter((t) => t.path !== rp);
    setTabs(next);
    if (activePath === rp) setActivePath(next.length ? next[next.length - 1].path : '');
  };

  const updateActiveContent = (val: string) => {
    setTabs((prev) => prev.map((t) => t.path === activePath ? { ...t, content: val, dirty: true } : t));
  };

  const saveStaged = async () => {
    if (!activeTab) return;
    setErr('');
    try {
      await rpc('staging.write', { repo_path: activeTab.path, content: activeTab.content, reason: 'Edited in File Explorer (staging copy)' });
      setTabs((prev) => prev.map((t) => t.path === activeTab.path ? { ...t, dirty: false } : t));
      setMsg(`Saved ${activeTab.path} to isolated staging.`);
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const fileMenu = (f: StagedItem): ContextMenuItem[] => [
    { id: 'open', label: 'Edit staged copy', icon: <FileCode2 size={13} />, onSelect: () => openFile(f.repo_path) },
    { id: 'copy', label: 'Copy path', icon: <Copy size={13} />, onSelect: () => rpc('clipboard.write', { text: f.repo_path }) },
    { id: 'sep', label: '', separator: true },
    { id: 'excl', label: 'Exclude from upload', icon: <Ban size={13} />, danger: true, onSelect: async () => {
      await rpc('sanitizer.file_action', { action: 'exclude', repo_path: f.repo_path, reason: 'Excluded from File Explorer' });
      closeTab(f.repo_path);
      loadList();
    } }
  ];

  return (
    <div className="grid grid-cols-[260px_minmax(0,1fr)] gap-3 h-full min-h-0">
      <div className="gl-surface flex flex-col min-h-0 overflow-hidden">
        <div className="px-3 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between">
          <span className="text-[11.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Staged Files ({files.length})
          </span>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" onClick={loadList} title="Refresh">
            <RefreshCw size={12} />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-1.5 flex flex-col gap-0.5">
          {files.length === 0 ? (
            <EmptyState
              icon={<FolderOpen size={18} />}
              title="No staged files"
              description="Run a scan in Upload to edit isolated staging copies."
            />
          ) : files.map((f) => (
            <button
              key={f.repo_path}
              className="gl-nav-item !py-1.5 !px-2"
              data-active={activePath === f.repo_path ? 'true' : 'false'}
              onClick={() => openFile(f.repo_path)}
              onContextMenu={(e) => {
                e.preventDefault();
                setMenu({ x: e.clientX, y: e.clientY, file: f });
              }}
            >
              <FileCode2 size={13} className="shrink-0 opacity-75" />
              <span className="font-mono-ui text-[11.5px] truncate">{f.repo_path}</span>
              <span className="ml-auto text-[10.5px] text-[var(--text-muted)] shrink-0">{formatBytes(f.final_size)}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="gl-surface flex flex-col min-h-0 overflow-hidden">
        <div className="flex items-center justify-between gap-2 px-2 py-1.5 border-b border-[var(--border-subtle)] bg-[rgba(255,255,255,0.015)]">
          <div className="flex items-center gap-1 overflow-x-auto min-w-0">
            {tabs.map((tab) => (
              <div
                key={tab.path}
                onClick={() => setActivePath(tab.path)}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-[5px] text-[11.5px] font-mono-ui cursor-pointer shrink-0 border ${
                  tab.path === activePath
                    ? 'bg-[var(--bg-root)] border-[var(--border-default)] text-[var(--text-primary)]'
                    : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
                }`}
              >
                <span className="truncate max-w-[160px]">{tab.path.split('/').pop()}</span>
                {tab.dirty && <span className="w-1.5 h-1.5 rounded-full bg-[var(--warning)]" />}
                <button
                  className="hover:text-[var(--text-primary)]"
                  onClick={(e) => { e.stopPropagation(); closeTab(tab.path); }}
                  aria-label="Close tab"
                >
                  <X size={11} />
                </button>
              </div>
            ))}
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              className={`gl-btn gl-btn-sm ${diffMode ? 'gl-btn-primary' : ''}`}
              disabled={!activeTab}
              onClick={() => setDiffMode(!diffMode)}
            >
              <GitCompareArrows size={12} /> {diffMode ? 'Editor' : 'Diff'}
            </button>
            <button
              className="gl-btn gl-btn-sm gl-btn-primary"
              disabled={!activeTab || diffMode}
              onClick={saveStaged}
            >
              <Save size={12} /> Save
            </button>
          </div>
        </div>

        {(err || msg) && (
          <div className="px-3 pt-2">
            {err && <div className="gl-alert gl-alert-danger">{err}</div>}
            {msg && <div className="gl-alert gl-alert-success">{msg}</div>}
          </div>
        )}

        <div className="flex-1 min-h-0 p-2">
          {activeTab ? (
            <MonacoPanel
              value={activeTab.content}
              original={activeTab.original}
              language={detectLanguage(activeTab.path)}
              diffMode={diffMode}
              height="100%"
              onChange={updateActiveContent}
              onSave={saveStaged}
            />
          ) : (
            <EmptyState
              icon={<FileCode2 size={20} />}
              title="Open a staged file"
              description="Inspect or edit staged files safely with Monaco Editor without modifying your local project. Press Ctrl+S to save."
            />
          )}
        </div>
      </div>

      {menu && <ContextMenu x={menu.x} y={menu.y} items={fileMenu(menu.file)} onClose={() => setMenu(null)} />}
    </div>
  );
};
