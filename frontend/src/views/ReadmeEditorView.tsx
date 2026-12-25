import React, { useEffect, useMemo, useState } from 'react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import { rpc } from '../bridge/api';
import { MonacoPanel } from '../components/MonacoPanel';

interface BadgeDef {
  id: string;
  label: string;
  logo: string;
  color: string;
  category: string;
  default_url: string;
}

interface ReadmeTemplate {
  id: string;
  name: string;
  description: string;
  markdown: string;
}

export const ReadmeEditorView: React.FC = () => {
  const [markdown, setMarkdown] = useState('# My Project\n\nBuilt with **GitLoad**.\n');
  const [badges, setBadges] = useState<BadgeDef[]>([]);
  const [templates, setTemplates] = useState<ReadmeTemplate[]>([]);
  const [badgeQuery, setBadgeQuery] = useState('');
  const [customMsg, setCustomMsg] = useState('');
  const [customStyle, setCustomStyle] = useState('flat-square');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    rpc<{ badges: BadgeDef[]; templates: ReadmeTemplate[] }>('readme.catalog').then((res) => {
      setBadges(res.badges || []);
      setTemplates(res.templates || []);
    }).catch(() => {});
  }, []);

  const filteredBadges = useMemo(() => {
    const q = badgeQuery.trim().toLowerCase();
    if (!q) return badges;
    return badges.filter((b) =>
      b.label.toLowerCase().includes(q) || b.category.toLowerCase().includes(q) || b.id.toLowerCase().includes(q)
    );
  }, [badges, badgeQuery]);

  const previewHtml = useMemo(() => {
    const raw = marked.parse(markdown, { async: false }) as string;
    return DOMPurify.sanitize(raw);
  }, [markdown]);

  const insertBadge = async (b: BadgeDef) => {
    const res = await rpc<{ markdown: string }>('readme.build_badge', {
      label: b.label,
      message: customMsg,
      color: b.color,
      logo: b.logo,
      style: customStyle,
      link_url: b.default_url
    });
    setMarkdown((prev) => `${res.markdown}\n\n${prev}`);
  };

  const saveToStaging = async () => {
    await rpc('staging.write', { repo_path: 'README.md', content: markdown, reason: 'Updated in README Editor' });
    setNotice('Saved README.md to staging workspace.');
  };

  return (
    <div className="col" style={{ gap: 10, height: 'calc(100vh - 96px)' }}>
      <div className="panel" style={{ padding: 10 }}>
        <div className="row-between">
          <div className="row">
            <select className="select" onChange={(e) => {
              const tpl = templates.find((t) => t.id === e.target.value);
              if (tpl) setMarkdown(tpl.markdown);
            }}>
              <option value="">Insert template...</option>
              {templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
            <input className="input" placeholder="Search badges (C++, Python, Docker...)" value={badgeQuery} onChange={(e) => setBadgeQuery(e.target.value)} style={{ width: 220 }} />
            <input className="input" placeholder="Badge text (opt)" value={customMsg} onChange={(e) => setCustomMsg(e.target.value)} style={{ width: 120 }} />
            <select className="select" value={customStyle} onChange={(e) => setCustomStyle(e.target.value)}>
              <option value="flat-square">flat-square</option>
              <option value="flat">flat</option>
              <option value="for-the-badge">for-the-badge</option>
            </select>
          </div>
          <button className="btn btn-primary" onClick={saveToStaging}>Save README.md to Staging</button>
        </div>
        <div className="row" style={{ marginTop: 8, maxHeight: 62, overflowY: 'auto' }}>
          {filteredBadges.slice(0, 24).map((b) => (
            <button key={b.id} className="btn btn-sm" onClick={() => insertBadge(b)} style={{ borderColor: `#${b.color}66` }}>
              + {b.label}
            </button>
          ))}
        </div>
      </div>

      {notice && <div className="alert alert-success" style={{ marginBottom: 0 }}>{notice}</div>}

      <div className="grid-2" style={{ flex: 1, minHeight: 0 }}>
        <MonacoPanel value={markdown} language="markdown" height="100%" onChange={setMarkdown} />
        <div className="md-preview" style={{ height: '100%' }} dangerouslySetInnerHTML={{ __html: previewHtml }} />
      </div>
    </div>
  );
};
