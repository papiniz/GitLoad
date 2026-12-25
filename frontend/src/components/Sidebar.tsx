import React from 'react';
import {
  LayoutDashboard,
  FolderGit2,
  UploadCloud,
  FileCode2,
  FileText,
  ShieldCheck,
  History,
  Settings,
  type LucideIcon
} from 'lucide-react';
import { t, type Lang } from '../i18n';

export type ViewId =
  | 'overview'
  | 'repositories'
  | 'upload'
  | 'explorer'
  | 'readme'
  | 'security'
  | 'history'
  | 'settings';

interface Props {
  active: ViewId;
  onSelect: (v: ViewId) => void;
  lang: Lang;
  version: string;
  accountLogin?: string;
  hasUpdate?: boolean;
}

const GROUPS: Array<{ label: string; items: Array<{ id: ViewId; Icon: LucideIcon }> }> = [
  {
    label: 'Workspace',
    items: [
      { id: 'overview', Icon: LayoutDashboard },
      { id: 'repositories', Icon: FolderGit2 },
      { id: 'upload', Icon: UploadCloud }
    ]
  },
  {
    label: 'Authoring',
    items: [
      { id: 'explorer', Icon: FileCode2 },
      { id: 'readme', Icon: FileText }
    ]
  },
  {
    label: 'Operations',
    items: [
      { id: 'security', Icon: ShieldCheck },
      { id: 'history', Icon: History },
      { id: 'settings', Icon: Settings }
    ]
  }
];

export const Sidebar: React.FC<Props> = ({ active, onSelect, lang, version, accountLogin, hasUpdate }) => (
  <aside className="gl-sidebar">
    <div className="flex items-center gap-2.5 px-2 pb-4 mb-2 border-b border-[var(--border-subtle)]">
      <img
        src="./logo.png"
        alt="GitLoad"
        className="w-7 h-7 rounded-[6px] shrink-0 object-cover border border-[var(--border-default)]"
      />
      <span className="font-display text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
        GitLoad
      </span>
    </div>

    <nav className="flex-1 flex flex-col gap-4 overflow-y-auto pr-0.5">
      {GROUPS.map((g) => (
        <div key={g.label} className="flex flex-col gap-0.5">
          <div className="px-2.5 pb-1 text-[10.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            {g.label}
          </div>
          {g.items.map(({ id, Icon }) => (
            <button
              key={id}
              className="gl-nav-item"
              data-active={active === id ? 'true' : 'false'}
              onClick={() => onSelect(id)}
            >
              <Icon size={15} strokeWidth={1.75} />
              <span className="truncate">{t(lang, `nav.${id}`)}</span>
              {id === 'settings' && hasUpdate && (
                <span className="ml-auto w-2 h-2 rounded-full bg-[var(--accent)]" />
              )}
            </button>
          ))}
        </div>
      ))}
    </nav>

    <div className="pt-3 mt-2 border-t border-[var(--border-subtle)] px-2 flex flex-col gap-1.5">
      <div className="flex items-center justify-between text-[11px]">
        <span className="font-mono-ui text-[var(--text-muted)]">v{version}</span>
        <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
          <span
            className="w-1.5 h-1.5 rounded-full"
            style={{ background: accountLogin ? 'var(--success)' : 'var(--text-muted)' }}
          />
          <span className="truncate max-w-[116px]">{accountLogin ?? t(lang, 'common.disconnected')}</span>
        </span>
      </div>
      <div className="text-[10.5px] text-[var(--text-muted)]">developed by papiniz</div>
    </div>
  </aside>
);
