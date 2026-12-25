import React, { useEffect, useImperativeHandle, useRef, useState } from 'react';
import * as monaco from 'monaco-editor';
import { Undo2, Redo2, Scissors, Copy, ClipboardPaste, Search, CheckSquare } from 'lucide-react';
import editorWorker from 'monaco-editor/esm/vs/editor/editor.worker?worker';
import jsonWorker from 'monaco-editor/esm/vs/language/json/json.worker?worker';
import cssWorker from 'monaco-editor/esm/vs/language/css/css.worker?worker';
import htmlWorker from 'monaco-editor/esm/vs/language/html/html.worker?worker';
import tsWorker from 'monaco-editor/esm/vs/language/typescript/ts.worker?worker';
import { ContextMenu } from './ui/ContextMenu';
import { rpc } from '../bridge/api';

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

let themeDefined = false;
function ensureTheme() {
  if (themeDefined) return;
  themeDefined = true;
  monaco.editor.defineTheme('gitload-dark', {
    base: 'vs-dark',
    inherit: true,
    rules: [],
    colors: {
      'editor.background': '#090b0f',
      'editor.lineHighlightBackground': '#12161f',
      'editorLineNumber.foreground': '#4b5563',
      'editorLineNumber.activeForeground': '#98a2b3',
      'editorIndentGuide.background1': '#1c2230',
      'editor.selectionBackground': '#264f78'
    }
  });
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
  if (lower.endsWith('.md') || lower.endsWith('.markdown')) return 'markdown';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  if (lower.endsWith('.xml') || lower.endsWith('.svg')) return 'xml';
  if (lower.endsWith('.html')) return 'html';
  if (lower.endsWith('.css') || lower.endsWith('.scss')) return 'css';
  if (lower.endsWith('.sql')) return 'sql';
  if (lower.endsWith('.ps1')) return 'powershell';
  if (lower.endsWith('.sh')) return 'shell';
  return 'plaintext';
}

export interface MonacoPanelHandle {
  insertAtCursor: (text: string) => void;
  wrapSelection: (before: string, after: string, fallback: string) => void;
  formatDocument: () => void;
  revealLine: (line: number) => void;
}

interface Props {
  value: string;
  original?: string;
  language: string;
  diffMode?: boolean;
  height?: string;
  readOnly?: boolean;
  onChange?: (val: string) => void;
  onSave?: () => void;
}

export const MonacoPanel = React.forwardRef<MonacoPanelHandle, Props>(({
  value,
  original = '',
  language,
  diffMode = false,
  height = '100%',
  readOnly = false,
  onChange,
  onSave
}, ref) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const onChangeRef = useRef(onChange);
  const onSaveRef = useRef(onSave);
  onChangeRef.current = onChange;
  onSaveRef.current = onSave;
  const [menuPos, setMenuPos] = useState<{ x: number; y: number } | null>(null);

  useImperativeHandle(ref, () => ({
    insertAtCursor(text: string) {
      const ed = editorRef.current;
      if (!ed) return;
      const sel = ed.getSelection();
      if (!sel) return;
      ed.executeEdits('gitload', [{ range: sel, text, forceMoveMarkers: true }]);
      ed.focus();
    },
    wrapSelection(before: string, after: string, fallback: string) {
      const ed = editorRef.current;
      if (!ed) return;
      const sel = ed.getSelection();
      const model = ed.getModel();
      if (!sel || !model) return;
      const selected = model.getValueInRange(sel) || fallback;
      ed.executeEdits('gitload', [{ range: sel, text: `${before}${selected}${after}`, forceMoveMarkers: true }]);
      ed.focus();
    },
    formatDocument() {
      editorRef.current?.getAction('editor.action.formatDocument')?.run();
    },
    revealLine(line: number) {
      const ed = editorRef.current;
      if (!ed) return;
      ed.revealLineInCenter(line);
      ed.setPosition({ lineNumber: line, column: 1 });
      ed.focus();
    }
  }));

  useEffect(() => {
    if (!containerRef.current) return;
    ensureTheme();
    if (diffMode) {
      const de = monaco.editor.createDiffEditor(containerRef.current, {
        theme: 'gitload-dark',
        automaticLayout: true,
        readOnly: true,
        contextmenu: false,
        minimap: { enabled: false },
        fontSize: 12.5,
        fontFamily: 'JetBrains Mono, Cascadia Code, Consolas, monospace'
      });
      const origModel = monaco.editor.createModel(original, language);
      const modModel = monaco.editor.createModel(value, language);
      de.setModel({ original: origModel, modified: modModel });
      return () => {
        de.dispose();
        origModel.dispose();
        modModel.dispose();
      };
    }

    const ed = monaco.editor.create(containerRef.current, {
      value,
      language,
      theme: 'gitload-dark',
      automaticLayout: true,
      readOnly,
      contextmenu: false,
      minimap: { enabled: false },
      fontSize: 12.5,
      lineHeight: 20,
      fontFamily: 'JetBrains Mono, Cascadia Code, Consolas, monospace',
      lineNumbers: 'on',
      renderLineHighlight: 'line',
      padding: { top: 10, bottom: 10 },
      smoothScrolling: true,
      scrollBeyondLastLine: false,
      wordWrap: language === 'markdown' ? 'on' : 'off'
    });

    ed.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, () => {
      onSaveRef.current?.();
    });

    const sub = ed.onDidChangeModelContent(() => {
      onChangeRef.current?.(ed.getValue());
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

  const copySelection = () => {
    const ed = editorRef.current;
    const sel = ed?.getSelection();
    const model = ed?.getModel();
    if (sel && model) {
      const txt = model.getValueInRange(sel);
      if (txt) rpc('clipboard.write', { text: txt }).catch(() => navigator.clipboard?.writeText(txt));
    }
  };

  const cutSelection = () => {
    const ed = editorRef.current;
    if (!ed || readOnly) return;
    copySelection();
    const sel = ed.getSelection();
    if (sel) ed.executeEdits('gitload', [{ range: sel, text: '' }]);
  };

  const pasteClipboard = async () => {
    const ed = editorRef.current;
    if (!ed || readOnly) return;
    try {
      const txt = await navigator.clipboard.readText();
      const sel = ed.getSelection();
      if (sel && txt) ed.executeEdits('gitload', [{ range: sel, text: txt, forceMoveMarkers: true }]);
    } catch {
      ed.trigger('gitload', 'editor.action.clipboardPasteAction', null);
    }
  };

  return (
    <>
      <div
        ref={containerRef}
        style={{ width: '100%', height, border: '1px solid var(--border-subtle)', borderRadius: 6, overflow: 'hidden' }}
        onContextMenu={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setMenuPos({ x: e.clientX, y: e.clientY });
        }}
      />
      {menuPos && (
        <ContextMenu
          x={menuPos.x}
          y={menuPos.y}
          onClose={() => setMenuPos(null)}
          items={[
            { id: 'undo', label: 'Undo', icon: <Undo2 size={13} />, disabled: readOnly || diffMode, onSelect: () => editorRef.current?.trigger('gitload', 'undo', null) },
            { id: 'redo', label: 'Redo', icon: <Redo2 size={13} />, disabled: readOnly || diffMode, onSelect: () => editorRef.current?.trigger('gitload', 'redo', null) },
            { id: 'sep1', label: '', separator: true },
            { id: 'cut', label: 'Cut', icon: <Scissors size={13} />, disabled: readOnly || diffMode, onSelect: cutSelection },
            { id: 'copy', label: 'Copy', icon: <Copy size={13} />, onSelect: copySelection },
            { id: 'paste', label: 'Paste', icon: <ClipboardPaste size={13} />, disabled: readOnly || diffMode, onSelect: pasteClipboard },
            { id: 'sep2', label: '', separator: true },
            { id: 'find', label: 'Find', icon: <Search size={13} />, disabled: diffMode, onSelect: () => editorRef.current?.getAction('actions.find')?.run() },
            { id: 'selall', label: 'Select All', icon: <CheckSquare size={13} />, onSelect: () => {
              const ed = editorRef.current;
              const model = ed?.getModel();
              if (ed && model) ed.setSelection(model.getFullModelRange());
            } }
          ]}
        />
      )}
    </>
  );
});

MonacoPanel.displayName = 'MonacoPanel';
