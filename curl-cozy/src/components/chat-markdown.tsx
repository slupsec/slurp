import { Copy } from "lucide-react";
import type { ReactNode } from "react";

// Small markdown renderer for AI replies. It builds React nodes only (never raw HTML),
// because replies can quote untrusted captured traffic.

const SAFE_URL = /^https?:\/\/[^\s]+$/i;

/** Inline markdown: code spans, bold, italic, strikethrough and http(s) links. */
export function renderInline(text: string, key = "i"): ReactNode[] {
  const out: ReactNode[] = [];
  const pattern =
    /(`+)([\s\S]+?)\1|\*\*([^*]+?)\*\*|__([^_]+?)__|~~([^~]+?)~~|\*([^*\s][^*]*?)\*|(?<![\w])_([^_\s][^_]*?)_(?![\w])|\[([^\]]+)\]\(([^)\s]+)\)/g;
  let last = 0;
  let n = 0;
  for (const m of text.matchAll(pattern)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const k = `${key}-${n++}`;
    if (m[2] !== undefined)
      out.push(
        <code key={k} className="rounded bg-muted px-1 py-px font-mono text-[0.92em] text-foreground">
          {m[2]}
        </code>,
      );
    else if (m[3] !== undefined || m[4] !== undefined)
      out.push(
        <strong key={k} className="font-semibold text-foreground">
          {renderInline(m[3] ?? m[4]!, k)}
        </strong>,
      );
    else if (m[5] !== undefined) out.push(<s key={k}>{renderInline(m[5], k)}</s>);
    else if (m[6] !== undefined || m[7] !== undefined)
      out.push(<em key={k}>{renderInline(m[6] ?? m[7]!, k)}</em>);
    else if (m[8] !== undefined) {
      const url = m[9]!;
      out.push(
        SAFE_URL.test(url) ? (
          <a key={k} href={url} target="_blank" rel="noopener noreferrer nofollow" className="text-primary underline underline-offset-2">
            {renderInline(m[8], k)}
          </a>
        ) : (
          <span key={k}>{m[0]}</span>
        ),
      );
    }
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function CodeBlock({ language, code }: { language: string; code: string }) {
  return (
    <div className="group relative overflow-hidden rounded-md border border-border bg-background">
      <div className="flex items-center justify-between border-b border-border bg-muted/40 px-2 py-1 font-mono text-[10px] text-muted-foreground">
        <span>{language || "code"}</span>
        <button
          type="button"
          aria-label="Copy code"
          className="rounded p-0.5 hover:text-foreground"
          onClick={() => void navigator.clipboard?.writeText(code)}
        >
          <Copy className="size-3" />
        </button>
      </div>
      <pre className="overflow-x-auto p-2 font-mono text-[11px] leading-5">{code}</pre>
    </div>
  );
}

const splitRow = (line: string) =>
  line
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split(/(?<!\\)\|/)
    .map((c) => c.trim().replace(/\\\|/g, "|"));
const isTableRule = (line: string) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(line);
const LIST = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;
const BLOCK_START = /^(\s*```|\s*#{1,6}\s|\s*>|\s*([-*_])\s*(\2\s*){2,}$|\s*([-*+]|\d+[.)])\s+)/;

export function ChatMarkdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const nodes: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    const key = `b${i}`;
    if (!line.trim()) {
      i++;
      continue;
    }
    const fence = line.match(/^\s*```\s*([^`\s]*)/);
    if (fence) {
      const body: string[] = [];
      i++;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i]!)) body.push(lines[i++]!);
      i++;
      nodes.push(<CodeBlock key={key} language={fence[1] ?? ""} code={body.join("\n")} />);
      continue;
    }
    const heading = line.match(/^\s*(#{1,6})\s+(.*?)\s*#*\s*$/);
    if (heading) {
      const level = heading[1]!.length;
      const size = level <= 1 ? "text-base" : level === 2 ? "text-[15px]" : "text-sm";
      nodes.push(
        <div key={key} role="heading" aria-level={level} className={`${size} mt-1 font-semibold text-foreground`}>
          {renderInline(heading[2]!, key)}
        </div>,
      );
      i++;
      continue;
    }
    if (/^\s*([-*_])\s*(\1\s*){2,}$/.test(line)) {
      nodes.push(<hr key={key} className="my-1 border-border" />);
      i++;
      continue;
    }
    if (/^\s*>/.test(line)) {
      const body: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i]!)) body.push(lines[i++]!.replace(/^\s*>\s?/, ""));
      nodes.push(
        <blockquote key={key} className="border-l-2 border-primary/50 pl-3 text-muted-foreground">
          <ChatMarkdown text={body.join("\n")} />
        </blockquote>,
      );
      continue;
    }
    if (line.includes("|") && i + 1 < lines.length && isTableRule(lines[i + 1]!)) {
      const head = splitRow(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i]!.includes("|") && lines[i]!.trim()) rows.push(splitRow(lines[i++]!));
      nodes.push(
        <div key={key} className="overflow-x-auto rounded-md border border-border">
          <table className="w-full border-collapse text-[11px]">
            <thead className="bg-muted/50">
              <tr>
                {head.map((c, j) => (
                  <th key={j} className="border-b border-border px-2 py-1 text-left font-semibold">
                    {renderInline(c, `${key}h${j}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, ri) => (
                <tr key={ri} className="border-b border-border last:border-0">
                  {head.map((_, j) => (
                    <td key={j} className="px-2 py-1 align-top">
                      {renderInline(r[j] ?? "", `${key}r${ri}c${j}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }
    const first = line.match(LIST);
    if (first) {
      const ordered = /\d/.test(first[2]!);
      const baseIndent = first[1]!.length;
      const items: string[][] = [];
      while (i < lines.length) {
        const current = lines[i]!;
        const m = current.match(LIST);
        if (m && m[1]!.length <= baseIndent + 1 && /\d/.test(m[2]!) === ordered) {
          items.push([m[3]!]);
          i++;
        } else if (current.trim() && items.length && /^\s+/.test(current)) {
          items[items.length - 1]!.push(current.replace(new RegExp(`^\\s{0,${baseIndent + 4}}`), ""));
          i++;
        } else if (!current.trim() && i + 1 < lines.length && (lines[i + 1]!.match(LIST)?.[1]!.length ?? -1) >= baseIndent && /^\s+/.test(lines[i + 1]!)) {
          i++;
        } else if (!current.trim() && i + 1 < lines.length && lines[i + 1]!.match(LIST) && /\d/.test(lines[i + 1]!.match(LIST)![2]!) === ordered) {
          i++;
        } else break;
      }
      const start = ordered ? Number.parseInt(first[2]!, 10) : undefined;
      const List = ordered ? "ol" : "ul";
      nodes.push(
        <List
          key={key}
          {...(ordered && start !== 1 ? { start } : {})}
          className={`${ordered ? "list-decimal" : "list-disc"} space-y-1 pl-5 marker:text-muted-foreground`}
        >
          {items.map((item, j) => (
            <li key={j} className="break-words pl-0.5">
              {item.length === 1 ? renderInline(item[0]!, `${key}l${j}`) : <ChatMarkdown text={item.join("\n")} />}
            </li>
          ))}
        </List>,
      );
      continue;
    }
    const para: string[] = [line.trim()];
    i++;
    while (i < lines.length && lines[i]!.trim() && !BLOCK_START.test(lines[i]!)) para.push(lines[i++]!.trim());
    nodes.push(
      <p key={key} className="whitespace-pre-wrap break-words">
        {para.map((p, j) => [j ? "\n" : "", ...renderInline(p, `${key}p${j}`)])}
      </p>,
    );
  }
  return <div className="space-y-2 leading-relaxed">{nodes}</div>;
}
