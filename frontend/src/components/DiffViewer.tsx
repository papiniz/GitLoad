import React, { useState } from 'react';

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
    return <div className="muted">No line-level text diff available for this file.</div>;
  }

  return (
    <div>
      <div className="row-between" style={{ marginBottom: 6 }}>
        <span className="mono muted">{path}</span>
        <div className="row">
          <button className={`btn btn-sm ${!sideBySide ? 'btn-accent' : ''}`} onClick={() => setSideBySide(false)}>
            Unified
          </button>
          <button className={`btn btn-sm ${sideBySide ? 'btn-accent' : ''}`} onClick={() => setSideBySide(true)}>
            Side-by-side
          </button>
        </div>
      </div>

      {!sideBySide ? (
        <div className="diff-container">
          {lines.map((l, i) => (
            <div key={i} className={`diff-line ${l.type === '+' ? 'add' : l.type === '-' ? 'del' : 'ctx'}`}>
              <span className="diff-ln">{l.old_line || ''}</span>
              <span className="diff-ln">{l.new_line || ''}</span>
              <span>{l.type} {l.text}</span>
            </div>
          ))}
        </div>
      ) : (
        <div className="grid-2" style={{ gap: 6 }}>
          <div className="diff-container">
            {lines.filter((l) => l.type !== '+').map((l, i) => (
              <div key={i} className={`diff-line ${l.type === '-' ? 'del' : 'ctx'}`}>
                <span className="diff-ln">{l.old_line || ''}</span>
                <span>{l.text}</span>
              </div>
            ))}
          </div>
          <div className="diff-container">
            {lines.filter((l) => l.type !== '-').map((l, i) => (
              <div key={i} className={`diff-line ${l.type === '+' ? 'add' : 'ctx'}`}>
                <span className="diff-ln">{l.new_line || ''}</span>
                <span>{l.text}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
