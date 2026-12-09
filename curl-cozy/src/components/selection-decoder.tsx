import { useEffect, useState } from "react";
import { Binary, Check, Copy, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  decodeSelection,
  MAX_DECODE_INPUT,
  readSelectedText,
  type Decoding,
} from "@/lib/selection-decode";

const PREVIEW_LIMIT = 2000;

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="icon"
      className="size-6 text-muted-foreground"
      aria-label={`Copy ${label}`}
      title="Copy"
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }}
    >
      {copied ? <Check className="size-3" /> : <Copy className="size-3" />}
    </Button>
  );
}

/**
 * Right-hand panel that decodes whatever is selected in the request/response views:
 * URL encoding, Base64/Base64URL, JWTs, hex, HTML entities and \u escapes.
 * It opens by itself when a selection decodes to something and stays until closed.
 */
export function SelectionDecoderPanel() {
  const [open, setOpen] = useState(false);
  const [current, setCurrent] = useState<{ text: string; decodings: Decoding[] } | null>(null);

  useEffect(() => {
    let frame = 0;
    let last = "";
    const read = () => {
      frame = 0;
      const text = readSelectedText();
      if (!text.trim() || text === last) return;
      last = text;
      const decodings = decodeSelection(text);
      setCurrent({ text, decodings });
      if (decodings.length) setOpen(true);
    };
    const schedule = () => {
      if (!frame) frame = requestAnimationFrame(read);
    };
    document.addEventListener("selectionchange", schedule);
    // Some browsers report text-field selections only through these events.
    document.addEventListener("select", schedule, true);
    document.addEventListener("mouseup", schedule);
    document.addEventListener("keyup", schedule);
    return () => {
      if (frame) cancelAnimationFrame(frame);
      document.removeEventListener("selectionchange", schedule);
      document.removeEventListener("select", schedule, true);
      document.removeEventListener("mouseup", schedule);
      document.removeEventListener("keyup", schedule);
    };
  }, []);

  if (!open || !current) return null;
  const tooLong = current.text.trim().length > MAX_DECODE_INPUT;
  const preview =
    current.text.length > PREVIEW_LIMIT ? `${current.text.slice(0, PREVIEW_LIMIT)}…` : current.text;
  return (
    <aside
      aria-label="Decoder"
      className="flex w-[min(340px,100vw)] shrink-0 flex-col border-l border-border bg-card"
    >
      <div className="flex h-11 shrink-0 items-center gap-2 border-b border-border px-3">
        <Binary className="size-4 text-primary" />
        <span className="font-medium">Decoder</span>
        <span className="font-mono text-[10px] text-muted-foreground">
          {current.text.length.toLocaleString()} chars
        </span>
        <Button
          variant="ghost"
          size="icon"
          className="ml-auto size-7 text-muted-foreground"
          aria-label="Close decoder"
          title="Close decoder"
          onClick={() => setOpen(false)}
        >
          <X />
        </Button>
      </div>
      <div className="min-h-0 flex-1 space-y-4 overflow-auto p-3">
        <section aria-label="Selected text">
          <div className="mb-1 flex items-center justify-between">
            <h3 className="text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
              Selection
            </h3>
            <CopyButton value={current.text} label="selection" />
          </div>
          <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded border border-border bg-background p-2 font-mono text-[11px] text-muted-foreground">
            {preview}
          </pre>
        </section>
        {current.decodings.map((decoding) => (
          <section key={decoding.id} aria-label={decoding.label}>
            <div className="mb-1 flex items-center justify-between">
              <h3 className="text-[10px] font-medium uppercase tracking-wide text-primary">
                {decoding.label}
              </h3>
              <CopyButton value={decoding.value} label={decoding.label} />
            </div>
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all rounded border border-border bg-background p-2 font-mono text-[11px]">
              {decoding.value}
            </pre>
            {decoding.note && (
              <p className="mt-1 whitespace-pre-wrap font-mono text-[10px] text-muted-foreground">
                {decoding.note}
              </p>
            )}
          </section>
        ))}
        {!current.decodings.length && (
          <p role="status" className="text-xs text-muted-foreground">
            {tooLong
              ? "The selection is too long to decode."
              : "No URL, Base64, JWT, hex or HTML encoding found in the selection."}
          </p>
        )}
      </div>
      <p className="shrink-0 border-t border-border px-3 py-2 text-[10px] text-muted-foreground">
        Select text in a request or response to decode it. Decoded locally.
      </p>
    </aside>
  );
}
