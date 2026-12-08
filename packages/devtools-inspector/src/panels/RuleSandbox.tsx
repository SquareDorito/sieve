import { useEffect, useRef, useState } from "react";
import { EditorState } from "@codemirror/state";
import { EditorView, keymap, lineNumbers, placeholder } from "@codemirror/view";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import {
  HighlightStyle,
  StreamLanguage,
  syntaxHighlighting,
} from "@codemirror/language";
import { tags } from "@lezer/highlight";
import type { RuleLintWarning } from "@sieve/shared-protocol";

interface RuleSandboxProps {
  initialValue: string;
  warnings: RuleLintWarning[];
  statusText: string | null;
  onLint: (text: string) => void;
  onApply: (text: string, reloadTab: boolean) => void;
}

const adblockLanguage = StreamLanguage.define({
  token(stream) {
    if (stream.sol()) {
      if (stream.match(/^!.*$/) || stream.match(/^\[.*\]$/)) {
        return "comment";
      }
      if (stream.match(/^@@/)) {
        return "keyword";
      }
    }
    if (stream.match(/^\|\|/)) {
      return "operator";
    }
    if (stream.match(/^#@?\+js\(/)) {
      return "meta";
    }
    if (stream.match(/^#@?#/)) {
      return "meta";
    }
    if (stream.match(/^\$[A-Za-z0-9_~=,|./-]+/)) {
      return "attributeName";
    }
    stream.next();
    return null;
  },
});

const sieveHighlight = HighlightStyle.define([
  { tag: tags.comment, color: "var(--ink-muted)", fontStyle: "italic" },
  { tag: tags.keyword, color: "var(--positive)", fontWeight: "600" },
  { tag: tags.operator, color: "var(--accent)", fontWeight: "600" },
  { tag: tags.attributeName, color: "var(--warning)" },
  { tag: tags.meta, color: "var(--accent)" },
]);

const sieveTheme = EditorView.theme({
  "&": {
    backgroundColor: "var(--surface)",
    color: "var(--ink)",
  },
  ".cm-content": {
    caretColor: "var(--accent)",
    padding: "8px 0",
  },
  ".cm-gutters": {
    backgroundColor: "var(--surface)",
    color: "var(--ink-muted)",
    borderRight: "1px solid var(--border)",
  },
  ".cm-activeLine": {
    backgroundColor: "transparent",
  },
  "&.cm-focused": {
    outline: "none",
  },
});

export function RuleSandbox({
  initialValue,
  warnings,
  statusText,
  onLint,
  onApply,
}: RuleSandboxProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const [text, setText] = useState(initialValue);
  const [reloadTab, setReloadTab] = useState(true);
  const lintTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!hostRef.current) return;

    const state = EditorState.create({
      doc: initialValue,
      extensions: [
        lineNumbers(),
        history(),
        keymap.of([...defaultKeymap, ...historyKeymap]),
        adblockLanguage,
        syntaxHighlighting(sieveHighlight),
        sieveTheme,
        placeholder("! Draft temporary rules for this tab (e.g. ||tracker.example^$script or @@||site.com/app.js)"),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            const next = update.state.doc.toString();
            setText(next);
            if (lintTimerRef.current !== null) {
              window.clearTimeout(lintTimerRef.current);
            }
            lintTimerRef.current = window.setTimeout(() => onLint(next), 180);
          }
        }),
      ],
    });

    const view = new EditorView({ state, parent: hostRef.current });
    viewRef.current = view;

    return () => {
      if (lintTimerRef.current !== null) {
        window.clearTimeout(lintTimerRef.current);
      }
      view.destroy();
      viewRef.current = null;
    };
    // Mount once with initial tab sandbox text
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleClear = () => {
    const view = viewRef.current;
    if (view) {
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: "" },
      });
    }
    setText("");
    onApply("", reloadTab);
  };

  return (
    <div className="sieve-sandbox">
      <div className="sieve-sandbox-bar">
        <div className="sieve-meta">
          {statusText ?? "Draft custom rules below — applied as an in-memory WASM delta + tab DNR override."}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <label className="sieve-checkbox">
            <input
              type="checkbox"
              checked={reloadTab}
              onChange={(e) => setReloadTab(e.target.checked)}
            />
            Reload tab
          </label>
          <button type="button" className="sieve-btn" onClick={handleClear}>
            Reset
          </button>
          <button
            type="button"
            className="sieve-btn sieve-btn-primary"
            onClick={() => onApply(text, reloadTab)}
          >
            Apply to Tab
          </button>
        </div>
      </div>

      <div ref={hostRef} className="sieve-editor-host" />

      {warnings.length > 0 && (
        <div className="sieve-warnings" role="alert">
          {warnings.map((w, i) => (
            <div key={`${w.line}-${i}`}>
              Line {w.line}: {w.reason}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
