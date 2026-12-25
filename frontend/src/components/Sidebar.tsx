import React from 'react';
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
}

const ITEMS: Array<{ id: ViewId; icon: string }> = [
  { id: 'overview', icon: 'M3 10.5 10 4l7 6.5V17a1 1 0 0 1-1 1h-4v-5H8v5H4a1 1 0 0 1-1-1z' },
  { id: 'repositories', icon: 'M4 3h10a2 2 0 0 1 2 2v12H6a2 2 0 0 0-2 2V3zm0 14h12' },
  { id: 'upload', icon: 'M10 13V3m0 0-3.5 3.5M10 3l3.5 3.5M3 13v3a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-3' },
  { id: 'explorer', icon: 'M3 5a1 1 0 0 1 1-1h4l2 2h6a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z' },
  { id: 'readme', icon: 'M4 4h12v12H4zM7 8h6M7 11h6M7 14h4' },
  { id: 'security', icon: 'M10 2.5 16 5v5c0 4-2.8 6.8-6 7.5C6.8 16.8 4 14 4 10V5z' },
  { id: 'history', icon: 'M10 4a6 6 0 1 0 6 6M10 6v4l2.5 2' },
  { id: 'settings', icon: 'M10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM16 10l1.5-.8-.8-2-1.7.2-1-1 .2-1.7-2-.8L11.5 5h-3L7.8 3.9l-2 .8.2 1.7-1 1-1.7-.2-.8 2L4 10l-.8 1.5.8 2 1.7-.2 1 1-.2 1.7 2 .8.7-1.1h3l.7 1.1 2-.8-.2-1.7 1-1 1.7.2.8-2z' }
];

export const Sidebar: React.FC<Props> = ({ active, onSelect, lang, version, accountLogin }) => {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">GL</div>
        <div>
          <div className="brand-name">GitLoad</div>
          <div className="brand-sub">papiniz also here</div>
        </div>
      </div>

      <nav className="nav-list">
        {ITEMS.map((item) => (
          <button
            key={item.id}
            className={`nav-item ${active === item.id ? 'active' : ''}`}
            onClick={() => onSelect(item.id)}
          >
            <svg className="nav-icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
              <path d={item.icon} />
            </svg>
            <span>{t(lang, `nav.${item.id}`)}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="row-between">
          <span>v{version}</span>
          <span className={`badge ${accountLogin ? 'badge-success' : ''}`}>
            {accountLogin ? accountLogin : t(lang, 'common.disconnected')}
          </span>
        </div>
      </div>
    </aside>
  );
};
