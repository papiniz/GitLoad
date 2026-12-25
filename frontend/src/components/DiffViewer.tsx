import React, { useState } from 'react';
import { Columns2, Rows3 } from 'lucide-react';

export interface DiffLine {
  type: ' ' | '+' | '-';
  old_line: number;
  new_line: number;
  text: string;
}

interface Props {
  path: string;
  lines: DiffLine[];
}

export const DiffViewer: React.FC<Props> = ({ path, lines }) => {
  const [sideBySide, setSideBySide] = useState(false);

  if (!lines || lines.length === 0) {
    return <div className="text-[12px] text-[var(--text-muted)] py-3">No line-level text diff available for this file.</div>;
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono-ui text-[11.5px] text-[var(--text-secondary)] truncate">{path}</span>
        <div className="flex items-center gap-1">
          <button
            className={`gl-btn gl-btn-sm ${!sideBySide ? 'gl-btn-primary' : ''}`}
            onClick={() => setSideBySide(false)}
          >
            <Rows3 size={12} /> Unified
          </button>
          <button
            className={`gl-btn gl-btn-sm ${sideBySide ? 'gl-btn-primary' : ''}`}
            onClick={() => setSideBySide(true)}
          >
            <Columns2 size={12} /> Split
          </button>
        </div>
      </div>

      {!sideBySide ? (
        <div className="gl-diff max-h-[380px] selectable">
          {lines.map((l, i) => (
            <div key={i} className={`gl-diff-line ${l.type === '+' ? 'add' : l.type === '-' ? 'del' : 'ctx'}`}>
              <span className="gl-diff-ln">{l.old_line || ''}</span>
              <span className="gl-diff-ln">{l.new_line || ''}</span>
              <span>{l.type} {l.text}</span>
            </div>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-1.5">
          <div className="gl-diff max-h-[380px] selectable">
            {lines.filter((l) => l.type !== '+').map((l, i) => (
              <div key={i} className={`gl-diff-line ${l.type === '-' ? 'del' : 'ctx'}`}>
                <span className="gl-diff-ln">{l.old_line || ''}</span>
                <span>{l.text}</span>
              </div>
            ))}
          </div>
          <div className="gl-diff max-h-[380px] selectable">
            {lines.filter((l) => l.type !== '-').map((l, i) => (
              <div key={i} className={`gl-diff-line ${l.type === '+' ? 'add' : 'ctx'}`}>
                <span className="gl-diff-ln">{l.new_line || ''}</span>
                <span>{l.text}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
