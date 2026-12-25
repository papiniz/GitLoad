import React, { useEffect, useMemo, useRef, useState } from 'react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import {
  Bold,
  Italic,
  Heading2,
  Table,
  Code2,
  ListChecks,
  ChevronDownSquare,
  Image,
  Link2,
  Save,
  Sparkles,
  ListTree,
  Plus,
  Trash2,
  ArrowUp,
  ArrowDown,
  Wand2,
  Search,
  BookmarkPlus,
  X
} from 'lucide-react';
import { rpc } from '../bridge/api';
import { MonacoPanel, type MonacoPanelHandle } from '../components/MonacoPanel';
import { Modal } from '../components/ui/Modal';

interface BadgeDef {
  id: string;
  label: string;
  logo: string;
  color: string;
  category: string;
  default_url: string;
}

interface ActiveBadge {
  uid: string;
  label: string;
  message: string;
  color: string;
  logo: string;
  style: string;
  link_url: string;
  markdown: string;
}

interface ReadmeTemplate {
  id: string;
  db_id?: number;
  name: string;
  description: string;
  markdown: string;
  custom?: boolean;
}

interface DocTab {
  id: string;
  title: string;
  content: string;
  dirty: boolean;
}

const BADGE_CATEGORIES = [
  { id: 'all', label: 'All' },
  { id: 'language', label: 'Languages' },
  { id: 'framework', label: 'Frameworks' },
  { id: 'platform', label: 'Platforms' },
  { id: 'database', label: 'Databases' },
  { id: 'cloud', label: 'Cloud' },
  { id: 'build', label: 'Build' },
  { id: 'os', label: 'OS' },
  { id: 'tool', label: 'Tools' },
  { id: 'package_manager', label: 'Packages' },
  { id: 'status', label: 'Status' },
  { id: 'license', label: 'Licenses' }
];

const SECTION_SNIPPETS: Array<{ label: string; md: string }> = [
  { label: 'Introduction', md: '\n## Introduction\n\nDescribe what this project solves.\n' },
  { label: 'Features', md: '\n## Features\n\n- Feature one\n- Feature two\n' },
  { label: 'Installation', md: '\n## Installation\n\n```powershell\n# Install instructions\n```\n' },
  { label: 'Usage', md: '\n## Usage\n\n```bash\napp --help\n```\n' },
  { label: 'Requirements', md: '\n## Requirements\n\n- Windows 10/11 x64\n' },
  { label: 'Configuration', md: '\n## Configuration\n\n| Variable | Default | Description |\n|---|---|---|\n| `PORT` | `3000` | Server port |\n' },
  { label: 'Screenshots', md: '\n## Screenshots\n\n![App preview](docs/screenshot.png)\n' },
  { label: 'Architecture', md: '\n## Architecture\n\nSummarize components and data flow.\n' },
  { label: 'Contributing', md: '\n## Contributing\n\nOpen an issue or submit a pull request.\n' },
  { label: 'License', md: '\n## License\n\nMIT\n' }
];

function previewBadgeUrl(label: string, message: string, color: string, logo: string, style: string) {
  const esc = (s: string) => s.replace(/-/g, '--').replace(/_/g, '__').replace(/ /g, '%20').replace(/#/g, '%23').replace(/\+/g, '%2B');
  const cleanColor = color.replace(/^#/, '') || '2F81F7';
  const spec = message ? `${esc(label)}-${esc(message)}-${cleanColor}` : `${esc(label)}-${cleanColor}`;
  return `https://img.shields.io/badge/${spec}?style=${encodeURIComponent(style)}${logo ? `&logo=${encodeURIComponent(logo)}&logoColor=white` : ''}`;
}

export const ReadmeEditorView: React.FC = () => {
  const editorRef = useRef<MonacoPanelHandle | null>(null);
  const [docs, setDocs] = useState<DocTab[]>([
    { id: 'main', title: 'README.md', content: '# Project Name\n\nConcise summary of the project.\n\n## Features\n\n- Feature one\n- Feature two\n\n## License\n\nMIT\n', dirty: false }
  ]);
  const [activeDocId, setActiveDocId] = useState('main');
  const [badges, setBadges] = useState<BadgeDef[]>([]);
  const [templates, setTemplates] = useState<ReadmeTemplate[]>([]);
  const [customTemplates, setCustomTemplates] = useState<ReadmeTemplate[]>([]);
  const [sidePanel, setSidePanel] = useState<'badges' | 'outline' | 'templates' | 'none'>('badges');

  const [badgeCat, setBadgeCat] = useState('all');
  const [badgeQuery, setBadgeQuery] = useState('');
  const [selectedBadge, setSelectedBadge] = useState<BadgeDef | null>(null);
  const [bLabel, setBLabel] = useState('C++20');
  const [bMessage, setBMessage] = useState('');
  const [bColor, setBColor] = useState('00599C');
  const [bLogo, setBLogo] = useState('cplusplus');
  const [bStyle, setBStyle] = useState('flat-square');
  const [bUrl, setBUrl] = useState('');
  const [activeBadges, setActiveBadges] = useState<ActiveBadge[]>([]);

  const [showSaveTpl, setShowSaveTpl] = useState(false);
  const [tplName, setTplName] = useState('');
  const [tplDesc, setTplDesc] = useState('');
  const [notice, setNotice] = useState('');

  const activeDoc = docs.find((d) => d.id === activeDocId) || docs[0];

  const loadCatalog = async () => {
    try {
      const res = await rpc<{ badges: BadgeDef[]; templates: ReadmeTemplate[]; custom_templates: ReadmeTemplate[] }>('readme.catalog');
      setBadges(res.badges || []);
      setTemplates(res.templates || []);
      setCustomTemplates(res.custom_templates || []);
    } catch {}
  };

  useEffect(() => { loadCatalog(); }, []);

  const updateDoc = (content: string) => {
    setDocs((prev) => prev.map((d) => d.id === activeDoc.id ? { ...d, content, dirty: true } : d));
  };

  const filteredBadges = useMemo(() => {
    const q = badgeQuery.trim().toLowerCase();
    return badges
      .filter((b) => badgeCat === 'all' || b.category === badgeCat)
      .filter((b) => !q || b.label.toLowerCase().includes(q) || b.id.toLowerCase().includes(q) || b.category.toLowerCase().includes(q));
  }, [badges, badgeCat, badgeQuery]);

  const outline = useMemo(() => {
    const items: Array<{ level: number; text: string; line: number }> = [];
    activeDoc.content.split('\n').forEach((line, idx) => {
      const m = line.match(/^(#{1,3})\s+(.+)$/);
      if (m) items.push({ level: m[1].length, text: m[2].trim(), line: idx + 1 });
    });
    return items;
  }, [activeDoc.content]);

  const previewHtml = useMemo(() => {
    const raw = marked.parse(activeDoc.content, { async: false, gfm: true }) as string;
    return DOMPurify.sanitize(raw, { ADD_TAGS: ['details', 'summary'] });
  }, [activeDoc.content]);

  const pickBadge = (b: BadgeDef) => {
    setSelectedBadge(b);
    setBLabel(b.label);
    setBColor(b.color);
    setBLogo(b.logo);
    setBUrl(b.default_url);
  };

  const addBadgeToList = async () => {
    const res = await rpc<{ markdown: string }>('readme.build_badge', {
      label: bLabel, message: bMessage, color: bColor, logo: bLogo, style: bStyle, link_url: bUrl
    });
    const entry: ActiveBadge = {
      uid: `b_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
      label: bLabel, message: bMessage, color: bColor, logo: bLogo, style: bStyle, link_url: bUrl,
      markdown: res.markdown
    };
    setActiveBadges((prev) => [...prev, entry]);
    editorRef.current?.insertAtCursor(`${res.markdown} `);
  };

  const syncBadgesLine = (next: ActiveBadge[]) => {
    setActiveBadges(next);
  };

  const insertBadgesHeader = () => {
    if (!activeBadges.length) return;
    const line = activeBadges.map((b) => b.markdown).join(' ') + '\n\n';
    updateDoc(line + activeDoc.content);
    setNotice('Inserted ordered badge row at top of document.');
  };

  const moveBadge = (idx: number, dir: -1 | 1) => {
    const target = idx + dir;
    if (target < 0 || target >= activeBadges.length) return;
    const copy = [...activeBadges];
    const [it] = copy.splice(idx, 1);
    copy.splice(target, 0, it);
    syncBadgesLine(copy);
  };

  const saveToStaging = async () => {
    await rpc('staging.write', { repo_path: activeDoc.title, content: activeDoc.content, reason: 'Saved from README Editor' });
    setDocs((prev) => prev.map((d) => d.id === activeDoc.id ? { ...d, dirty: false } : d));
    setNotice(`Saved ${activeDoc.title} to isolated staging.`);
  };

  const saveCustomTemplate = async () => {
    if (!tplName.trim()) return;
    await rpc('readme.save_template', { name: tplName.trim(), description: tplDesc.trim(), markdown: activeDoc.content });
    setTplName(''); setTplDesc(''); setShowSaveTpl(false);
    await loadCatalog();
    setNotice('Saved custom README template.');
  };

  const addNewTab = () => {
    const id = `doc_${Date.now()}`;
    const title = `DOC_${docs.length}.md`;
    setDocs((prev) => [...prev, { id, title, content: `# ${title}\n\n`, dirty: true }]);
    setActiveDocId(id);
  };

  return (
    <div className="flex flex-col gap-2.5 h-full min-h-0">
      <div className="gl-surface px-3 py-2 flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-1 overflow-x-auto">
          {docs.map((d) => (
            <div
              key={d.id}
              onClick={() => setActiveDocId(d.id)}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-[5px] text-[11.5px] font-mono-ui cursor-pointer border ${
                d.id === activeDoc.id
                  ? 'bg-[var(--bg-root)] border-[var(--border-default)] text-[var(--text-primary)]'
                  : 'border-transparent text-[var(--text-muted)]'
              }`}
            >
              <span>{d.title}</span>
              {d.dirty && <span className="w-1.5 h-1.5 rounded-full bg-[var(--warning)]" />}
              {docs.length > 1 && (
                <button onClick={(e) => {
                  e.stopPropagation();
                  const next = docs.filter((x) => x.id !== d.id);
                  setDocs(next);
                  if (activeDocId === d.id) setActiveDocId(next[0].id);
                }}><X size={11} /></button>
              )}
            </div>
          ))}
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" onClick={addNewTab} title="New document"><Plus size={13} /></button>
        </div>

        <div className="flex items-center gap-1 flex-wrap">
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Heading" onClick={() => editorRef.current?.insertAtCursor('\n## Heading\n')}><Heading2 size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Bold" onClick={() => editorRef.current?.wrapSelection('**', '**', 'bold')}><Bold size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Italic" onClick={() => editorRef.current?.wrapSelection('*', '*', 'italic')}><Italic size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Code block" onClick={() => editorRef.current?.insertAtCursor('\n```ts\n\n```\n')}><Code2 size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Table" onClick={() => editorRef.current?.insertAtCursor('\n| Column A | Column B |\n|---|---|\n| Value 1 | Value 2 |\n')}><Table size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Task list" onClick={() => editorRef.current?.insertAtCursor('\n- [x] Done item\n- [ ] Pending item\n')}><ListChecks size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Collapsible section" onClick={() => editorRef.current?.insertAtCursor('\n<details>\n<summary>Details</summary>\n\nContent\n\n</details>\n')}><ChevronDownSquare size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Image" onClick={() => editorRef.current?.insertAtCursor('![alt text](docs/image.png)')}><Image size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Link" onClick={() => editorRef.current?.wrapSelection('[', '](https://)', 'link text')}><Link2 size={13} /></button>
          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1.5" title="Format" onClick={() => editorRef.current?.formatDocument()}><Wand2 size={13} /></button>
          <span className="w-px h-4 bg-[var(--border-default)] mx-1" />
          <button className={`gl-btn gl-btn-sm ${sidePanel === 'badges' ? 'gl-btn-primary' : ''}`} onClick={() => setSidePanel(sidePanel === 'badges' ? 'none' : 'badges')}>
            <Sparkles size={12} /> Badges
          </button>
          <button className={`gl-btn gl-btn-sm ${sidePanel === 'templates' ? 'gl-btn-primary' : ''}`} onClick={() => setSidePanel(sidePanel === 'templates' ? 'none' : 'templates')}>
            <BookmarkPlus size={12} /> Templates
          </button>
          <button className={`gl-btn gl-btn-sm ${sidePanel === 'outline' ? 'gl-btn-primary' : ''}`} onClick={() => setSidePanel(sidePanel === 'outline' ? 'none' : 'outline')}>
            <ListTree size={12} /> Outline
          </button>
          <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={saveToStaging}>
            <Save size={12} /> Save
          </button>
        </div>
      </div>

      {notice && <div className="gl-alert gl-alert-success">{notice}</div>}

      <div className={`grid gap-2.5 flex-1 min-h-0 ${sidePanel === 'none' ? 'grid-cols-2' : 'grid-cols-[minmax(0,1fr)_minmax(0,1fr)_310px]'}`}>
        <div className="min-h-0">
          <MonacoPanel
            ref={editorRef}
            value={activeDoc.content}
            language="markdown"
            height="100%"
            onChange={updateDoc}
            onSave={saveToStaging}
          />
        </div>

        <div className="gl-md h-full" dangerouslySetInnerHTML={{ __html: previewHtml }} />

        {sidePanel !== 'none' && (
          <div className="gl-surface flex flex-col min-h-0 overflow-hidden">
            {sidePanel === 'badges' && (
              <div className="flex-1 min-h-0 overflow-y-auto p-3 flex flex-col gap-3">
                <div className="text-[12.5px] font-semibold shrink-0">Badge Builder</div>
                <div className="p-3 rounded-[6px] bg-[var(--bg-root)] border border-[var(--border-subtle)] flex items-center justify-center min-h-[44px] shrink-0">
                  <img
                    src={previewBadgeUrl(bLabel || 'badge', bMessage, bColor, bLogo, bStyle)}
                    alt={`${bLabel} preview`}
                    className="max-w-full"
                  />
                </div>
                <div className="grid grid-cols-2 gap-1.5 shrink-0">
                  <input className="gl-input !h-[26px]" placeholder="Label" value={bLabel} onChange={(e) => setBLabel(e.target.value)} />
                  <input className="gl-input !h-[26px]" placeholder="Value (opt)" value={bMessage} onChange={(e) => setBMessage(e.target.value)} />
                  <input className="gl-input !h-[26px] font-mono-ui" placeholder="Hex (00599C)" value={bColor} onChange={(e) => setBColor(e.target.value)} />
                  <select className="gl-select !h-[26px]" value={bStyle} onChange={(e) => setBStyle(e.target.value)}>
                    <option value="flat-square">flat-square</option>
                    <option value="flat">flat</option>
                    <option value="for-the-badge">for-the-badge</option>
                  </select>
                </div>
                <input className="gl-input !h-[26px] shrink-0" placeholder="Link URL (optional)" value={bUrl} onChange={(e) => setBUrl(e.target.value)} />
                <button className="gl-btn gl-btn-primary gl-btn-sm w-full shrink-0" onClick={addBadgeToList}>
                  <Plus size={12} /> Insert Badge
                </button>

                {activeBadges.length > 0 && (
                  <div className="border-t border-[var(--border-subtle)] pt-2.5 flex flex-col gap-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">Added ({activeBadges.length})</span>
                      <button className="gl-btn gl-btn-sm" onClick={insertBadgesHeader}>Insert Row Top</button>
                    </div>
                    {activeBadges.map((ab, idx) => (
                      <div key={ab.uid} className="flex items-center justify-between gap-1 px-2 py-1 rounded bg-[var(--bg-root)] border border-[var(--border-subtle)]">
                        <span className="text-[11.5px] truncate">{ab.label}{ab.message ? `: ${ab.message}` : ''}</span>
                        <div className="flex items-center gap-0.5 shrink-0">
                          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1" onClick={() => moveBadge(idx, -1)}><ArrowUp size={11} /></button>
                          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1" onClick={() => moveBadge(idx, 1)}><ArrowDown size={11} /></button>
                          <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1 text-[#fca5a5]" onClick={() => syncBadgesLine(activeBadges.filter((x) => x.uid !== ab.uid))}><Trash2 size={11} /></button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="border-t border-[var(--border-subtle)] pt-2.5 flex flex-col gap-2 shrink-0">
                  <div className="relative">
                    <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
                    <input className="gl-input !h-[26px] !pl-7 w-full" placeholder="Search 70+ badges..." value={badgeQuery} onChange={(e) => setBadgeQuery(e.target.value)} />
                  </div>
                  <select className="gl-select !h-[26px]" value={badgeCat} onChange={(e) => setBadgeCat(e.target.value)}>
                    {BADGE_CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
                  </select>
                  <div className="grid grid-cols-2 gap-1.5 pb-2">
                    {filteredBadges.map((b) => (
                      <button
                        key={b.id}
                        onClick={() => pickBadge(b)}
                        className={`text-left px-2 py-1.5 rounded-[5px] border text-[11.5px] min-h-[30px] flex items-center gap-1.5 truncate transition-colors ${
                          selectedBadge?.id === b.id
                            ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                            : 'border-[var(--border-subtle)] bg-[var(--bg-root)] text-[var(--text-secondary)] hover:border-[var(--border-default)]'
                        }`}
                      >
                        <span className="inline-block w-2 h-2 rounded-full shrink-0" style={{ background: `#${b.color}` }} />
                        <span className="truncate">{b.label}</span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {sidePanel === 'templates' && (
              <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-[12.5px] font-semibold">Templates</span>
                  <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={() => setShowSaveTpl(true)}>
                    <BookmarkPlus size={12} /> Save Current
                  </button>
                </div>
                {templates.map((tpl) => (
                  <button
                    key={tpl.id}
                    className="text-left p-2.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-root)] hover:border-[var(--border-strong)] transition-colors"
                    onClick={() => { updateDoc(tpl.markdown); setNotice(`Applied template: ${tpl.name}`); }}
                  >
                    <div className="text-[12px] font-medium text-[var(--text-primary)]">{tpl.name}</div>
                    <div className="text-[11px] text-[var(--text-muted)] mt-0.5">{tpl.description}</div>
                  </button>
                ))}
                {customTemplates.length > 0 && (
                  <>
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] mt-2">Saved Templates</div>
                    {customTemplates.map((tpl) => (
                      <div key={tpl.id} className="p-2.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-root)] flex items-start justify-between gap-2">
                        <button className="text-left min-w-0 flex-1" onClick={() => updateDoc(tpl.markdown)}>
                          <div className="text-[12px] font-medium truncate">{tpl.name}</div>
                          {tpl.description && <div className="text-[11px] text-[var(--text-muted)] truncate">{tpl.description}</div>}
                        </button>
                        <button className="gl-btn gl-btn-ghost gl-btn-sm !px-1 text-[#fca5a5]" onClick={async () => {
                          if (tpl.db_id) await rpc('readme.delete_template', { db_id: tpl.db_id });
                          loadCatalog();
                        }}><Trash2 size={12} /></button>
                      </div>
                    ))}
                  </>
                )}
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] mt-2">Insert Section</div>
                <div className="flex flex-wrap gap-1">
                  {SECTION_SNIPPETS.map((s) => (
                    <button key={s.label} className="gl-btn gl-btn-sm" onClick={() => editorRef.current?.insertAtCursor(s.md)}>
                      + {s.label}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {sidePanel === 'outline' && (
              <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-1">
                <div className="text-[12.5px] font-semibold mb-1.5">Document Outline</div>
                {outline.length === 0 ? (
                  <div className="text-[12px] text-[var(--text-muted)]">Add Markdown headings to populate the outline.</div>
                ) : outline.map((o, i) => (
                  <button
                    key={i}
                    className="text-left py-1 px-2 rounded hover:bg-[rgba(255,255,255,0.05)] text-[12px] text-[var(--text-secondary)] truncate"
                    style={{ paddingLeft: `${8 + (o.level - 1) * 12}px` }}
                    onClick={() => editorRef.current?.revealLine(o.line)}
                  >
                    {o.text}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {showSaveTpl && (
        <Modal title="Save Custom README Template" onClose={() => setShowSaveTpl(false)}>
          <div className="flex flex-col gap-3">
            <input className="gl-input" placeholder="Template name" value={tplName} onChange={(e) => setTplName(e.target.value)} />
            <input className="gl-input" placeholder="Short description (optional)" value={tplDesc} onChange={(e) => setTplDesc(e.target.value)} />
            <div className="flex justify-end gap-2">
              <button className="gl-btn" onClick={() => setShowSaveTpl(false)}>Cancel</button>
              <button className="gl-btn gl-btn-primary" disabled={!tplName.trim()} onClick={saveCustomTemplate}>Save Template</button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};
