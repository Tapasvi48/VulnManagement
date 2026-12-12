/** Rich text editor (tiptap) used by the Create ticket modal and ticket descriptions. */
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { EditorContent, useEditor, type Editor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import Placeholder from "@tiptap/extension-placeholder";
import { Icon } from "../../ui/icons";
import { cx } from "../../ui/kit";
import "./remediation.css";

const CodeBlockIcon = () => (
  <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <rect x="3" y="4" width="18" height="16" rx="2.5" /><path d="m10 10-2 2 2 2M14 10l2 2-2 2" />
  </svg>
);
const HrIcon = () => (
  <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" aria-hidden="true"><path d="M5 12h14" /></svg>
);
const BulletIcon = () => (
  <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" aria-hidden="true"><path d="M9 6h12M9 12h12M9 18h12M4 6h.01M4 12h.01M4 18h.01" /></svg>
);
const H = ({ n }: { n: number }) => <span className="rm-h">H<sub>{n}</sub></span>;

function Btn({ on, title, onClick, children, disabled }: { on?: boolean; title: string; onClick: () => void; children: ReactNode; disabled?: boolean }) {
  return (
    <button type="button" className={cx(on && "on")} title={title} aria-label={title} aria-pressed={on} disabled={disabled}
      onMouseDown={(e) => e.preventDefault()} onClick={onClick}>{children}</button>
  );
}

function Toolbar({ editor }: { editor: Editor }) {
  const [linkOpen, setLinkOpen] = useState(false);
  const [href, setHref] = useState("");
  const c = () => editor.chain().focus();
  const applyLink = () => {
    const url = href.trim();
    if (!url) c().extendMarkRange("link").unsetLink().run();
    else c().extendMarkRange("link").setLink({ href: /^(https?:|mailto:)/.test(url) ? url : `https://${url}` }).run();
    setLinkOpen(false);
  };
  return (
    <>
      <div className="rte-tools rm-tools">
        <Btn title="Bold" on={editor.isActive("bold")} onClick={() => c().toggleBold().run()}><Icon name="bold" size={18} /></Btn>
        <Btn title="Italic" on={editor.isActive("italic")} onClick={() => c().toggleItalic().run()}><Icon name="italic" size={18} /></Btn>
        <Btn title="Strikethrough" on={editor.isActive("strike")} onClick={() => c().toggleStrike().run()}><Icon name="strike" size={18} /></Btn>
        <span className="rm-tsep" />
        {([1, 2, 3, 4, 5, 6] as const).map((n) => (
          <Btn key={n} title={`Heading ${n}`} on={editor.isActive("heading", { level: n })} onClick={() => c().toggleHeading({ level: n }).run()}><H n={n} /></Btn>
        ))}
        <span className="rm-tsep" />
        <Btn title="Inline code" on={editor.isActive("code")} onClick={() => c().toggleCode().run()}><Icon name="code" size={18} /></Btn>
        <Btn title="Code block" on={editor.isActive("codeBlock")} onClick={() => c().toggleCodeBlock().run()}><CodeBlockIcon /></Btn>
        <span className="rm-tsep" />
        <Btn title="Bullet list" on={editor.isActive("bulletList")} onClick={() => c().toggleBulletList().run()}><BulletIcon /></Btn>
        <Btn title="Ordered list" on={editor.isActive("orderedList")} onClick={() => c().toggleOrderedList().run()}><Icon name="listOrdered" size={18} /></Btn>
        <span className="rm-tsep" />
        <Btn title="Blockquote" on={editor.isActive("blockquote")} onClick={() => c().toggleBlockquote().run()}><Icon name="quote" size={18} /></Btn>
        <Btn title="Horizontal rule" onClick={() => c().setHorizontalRule().run()}><HrIcon /></Btn>
        <Btn title="Link" on={editor.isActive("link") || linkOpen} onClick={() => { setHref((editor.getAttributes("link").href as string) ?? ""); setLinkOpen((o) => !o); }}><Icon name="link" size={18} /></Btn>
        <Btn title="Insert table (as a Markdown grid)" onClick={() => c().insertContent({ type: "codeBlock", content: [{ type: "text", text: "| Asset | Owner | Status |\n|-------|-------|--------|\n|       |       |        |" }] }).run()}><Icon name="table" size={18} /></Btn>
        <span className="spacer" />
        <Btn title="Undo" disabled={!editor.can().undo()} onClick={() => c().undo().run()}><Icon name="reset" size={16} /></Btn>
      </div>
      {linkOpen && (
        <div className="rm-linkbar">
          <Icon name="link" size={14} />
          <input className="input sm" autoFocus placeholder="Paste or type a link" value={href} onChange={(e) => setHref(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); applyLink(); } if (e.key === "Escape") setLinkOpen(false); }} />
          <button type="button" className="btn sm primary" onClick={applyLink}>Apply</button>
          {editor.isActive("link") && <button type="button" className="btn sm" onClick={() => { c().extendMarkRange("link").unsetLink().run(); setLinkOpen(false); }}>Remove</button>}
        </div>
      )}
    </>
  );
}

/**
 * Editor with a toolbar, a max-height scroll area (with a "Max height reached" footer when the
 * content overflows) and a resize grip that changes the max height.
 */
export function RichTextEditor({ value, onChange, placeholder = "Add a description…", maxHeight = 340, minHeight = 140, autoFocus }: { value: string; onChange: (html: string) => void; placeholder?: string; maxHeight?: number; minHeight?: number; autoFocus?: boolean }) {
  const [max, setMax] = useState(maxHeight);
  const [overflow, setOverflow] = useState(false);
  const bodyRef = useRef<HTMLDivElement>(null);
  const editor = useEditor({
    extensions: [StarterKit.configure({ link: { openOnClick: false, autolink: true } }), Placeholder.configure({ placeholder })],
    content: value,
    autofocus: autoFocus ? "end" : false,
    shouldRerenderOnTransaction: true,
    onUpdate: ({ editor: e }) => onChange(e.getHTML()),
  });
  // keep the editor in sync when the value is replaced from outside (e.g. a new prefill)
  const last = useRef(value);
  useEffect(() => {
    if (!editor) return;
    if (value !== last.current && value !== editor.getHTML()) editor.commands.setContent(value, { emitUpdate: false });
    last.current = value;
  }, [value, editor]);

  const measure = () => { const el = bodyRef.current; if (el) setOverflow(el.scrollHeight > el.clientHeight + 2); };
  useLayoutEffect(measure);
  useEffect(() => {
    const el = bodyRef.current; if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    const inner = el.firstElementChild; if (inner) ro.observe(inner);
    return () => ro.disconnect();
  });

  const startResize = (e: React.PointerEvent) => {
    e.preventDefault();
    const y0 = e.clientY; const h0 = bodyRef.current?.clientHeight ?? max;
    const move = (ev: PointerEvent) => setMax(Math.max(minHeight, Math.min(900, h0 + ev.clientY - y0)));
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  };

  if (!editor) return <div className="rte" style={{ minHeight }} />;
  return (
    <div className="rte rm-rte">
      <Toolbar editor={editor} />
      <div ref={bodyRef} className="rm-rte-body rm-prose" style={{ maxHeight: max, minHeight }} onClick={() => editor.chain().focus().run()}>
        <EditorContent editor={editor} />
      </div>
      {overflow && <div className="rm-rte-max">Max height reached — scroll to see more</div>}
      <div className="rm-rte-grip" onPointerDown={startResize} title="Drag to resize" role="separator" aria-orientation="horizontal">
        <svg width="10" height="14" viewBox="0 0 10 14" aria-hidden="true">{[0, 1, 2].map((r) => [0, 1].map((c2) => <circle key={`${r}${c2}`} cx={2 + c2 * 5} cy={2.5 + r * 4.5} r="1.3" fill="currentColor" />))}</svg>
      </div>
    </div>
  );
}

/** Read-only rendering of stored ticket HTML (generated by the editor or the seed). */
export function RichTextView({ html }: { html: string }) {
  return <div className="rm-prose" dangerouslySetInnerHTML={{ __html: html || "<p class='rm-empty'>No description.</p>" }} />;
}
