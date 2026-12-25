import React, { useEffect, useRef } from 'react';
import * as monaco from 'monaco-editor';
import editorWorker from 'monaco-editor/esm/vs/editor/editor.worker?worker';
import jsonWorker from 'monaco-editor/esm/vs/language/json/json.worker?worker';
import cssWorker from 'monaco-editor/esm/vs/language/css/css.worker?worker';
import htmlWorker from 'monaco-editor/esm/vs/language/html/html.worker?worker';
import tsWorker from 'monaco-editor/esm/vs/language/typescript/ts.worker?worker';

// Configure local offline workers for WebView2 https://gitload.local/
if (!(window as unknown as Record<string, unknown>).MonacoEnvironment) {
  (window as unknown as Record<string, unknown>).MonacoEnvironment = {
    getWorker(_: unknown, label: string) {
      if (label === 'json') return new jsonWorker();
      if (label === 'css' || label === 'scss' || label === 'less') return new cssWorker();
      if (label === 'html' || label === 'handlebars' || label === 'razor') return new htmlWorker();
      if (label === 'typescript' || label === 'javascript') return new tsWorker();
      return new editorWorker();
    }
  };
}

export function detectLanguage(path: string): string {
  const lower = path.toLowerCase();
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'typescript';
  if (lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs')) return 'javascript';
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.cpp') || lower.endsWith('.h') || lower.endsWith('.hpp') || lower.endsWith('.c')) return 'cpp';
  if (lower.endsWith('.cs')) return 'csharp';
  if (lower.endsWith('.rs')) return 'rust';
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.md')) return 'markdown';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  if (lower.endsWith('.xml') || lower.endsWith('.svg')) return 'xml';
  if (lower.endsWith('.html')) return 'html';
  if (lower.endsWith('.css')) return 'css';
  if (lower.endsWith('.sql')) return 'sql';
  if (lower.endsWith('.ps1')) return 'powershell';
  if (lower.endsWith('.sh')) return 'shell';
  return 'plaintext';
}

interface Props {
  value: string;
  original?: string;
  language: string;
  diffMode?: boolean;
  height?: string;
  readOnly?: boolean;
  onChange?: (val: string) => void;
}

export const MonacoPanel: React.FC<Props> = ({
  value,
  original = '',
  language,
  diffMode = false,
  height = '100%',
  readOnly = false,
  onChange
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const diffRef = useRef<monaco.editor.IStandaloneDiffEditor | null>(null);

  useEffect(() => {
    if (!containerRef.current) return;
    if (diffMode) {
      const de = monaco.editor.createDiffEditor(containerRef.current, {
        theme: 'vs-dark',
        automaticLayout: true,
        readOnly: true,
        minimap: { enabled: false },
        fontSize: 12.5,
        fontFamily: 'Cascadia Code, Consolas, monospace'
      });
      const origModel = monaco.editor.createModel(original, language);
      const modModel = monaco.editor.createModel(value, language);
      de.setModel({ original: origModel, modified: modModel });
      diffRef.current = de;
      return () => {
        de.dispose();
        origModel.dispose();
        modModel.dispose();
        diffRef.current = null;
      };
    }

    const ed = monaco.editor.create(containerRef.current, {
      value,
      language,
      theme: 'vs-dark',
      automaticLayout: true,
      readOnly,
      minimap: { enabled: false },
      fontSize: 12.5,
      fontFamily: 'Cascadia Code, Consolas, monospace',
      lineNumbers: 'on',
      wordWrap: 'off'
    });
    const sub = ed.onDidChangeModelContent(() => {
      onChange?.(ed.getValue());
    });
    editorRef.current = ed;
    return () => {
      sub.dispose();
      ed.dispose();
      editorRef.current = null;
    };
  }, [diffMode, language, readOnly]);

  useEffect(() => {
    if (!diffMode && editorRef.current && editorRef.current.getValue() !== value) {
      editorRef.current.setValue(value);
    }
  }, [value, diffMode]);

  return <div ref={containerRef} style={{ width: '100%', height, border: '1px solid #30363d', borderRadius: 6, overflow: 'hidden' }} />;
};
