/**
 * Guess how a selected piece of text is encoded and decode it, for the selection decoder panel.
 * Everything runs locally; nothing here sends data anywhere.
 */
import { base64DecodeToBytes, decode } from "@/lib/codec";
import { decodeJwt, describeClaimTimes } from "@/lib/jwt";

export interface Decoding {
  id: string;
  label: string;
  value: string;
  note?: string;
}

/** Longer selections are not decoded, to keep selecting large bodies responsive. */
export const MAX_DECODE_INPUT = 64 * 1024;

const strictUtf8 = new TextDecoder("utf-8", { fatal: true });

/** Text a person can read: no control characters other than tab and line breaks. */
function readable(text: string): boolean {
  if (!text) return false;
  // eslint-disable-next-line no-control-regex
  return !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f�]/.test(text);
}

function bytesToReadable(bytes: Uint8Array): string | undefined {
  try {
    const text = strictUtf8.decode(bytes);
    return readable(text) ? text : undefined;
  } catch {
    return undefined;
  }
}

/** Pretty-print JSON objects and arrays; leave anything else as it is. */
function prettyJson(text: string): { value: string; json: boolean } {
  const trimmed = text.trim();
  if (!/^[[{]/.test(trimmed)) return { value: text, json: false };
  try {
    return { value: JSON.stringify(JSON.parse(trimmed), null, 2), json: true };
  } catch {
    return { value: text, json: false };
  }
}

function urlDecoded(text: string): string | undefined {
  if (!/%[0-9a-f]{2}/i.test(text)) return undefined;
  const plus = /=/.test(text) && /\+/.test(text);
  const result = decode("url", text, { plusAsSpace: plus });
  if (result.ok) return result.value !== text ? result.value : undefined;
  // Mixed or broken escapes: decode the valid UTF-8 runs and keep the rest as written.
  const partial = text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
  return partial !== text ? partial : undefined;
}

function base64Decoded(text: string): { value: string; urlSafe: boolean } | undefined {
  const clean = text.replace(/\s+/g, "");
  if (clean.length < 8 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(clean)) return undefined;
  // Plain words and numbers are technically Base64 too; skip the obvious ones.
  if (/^[0-9]+$/.test(clean) || /^[a-z]+$/.test(clean)) return undefined;
  try {
    const value = bytesToReadable(base64DecodeToBytes(clean));
    return value === undefined ? undefined : { value, urlSafe: /[-_]/.test(clean) };
  } catch {
    return undefined;
  }
}

function hexDecoded(text: string): string | undefined {
  const clean = text.replace(/0x|\\x/gi, "").replace(/[\s:]+/g, "");
  if (clean.length < 4 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(clean)) return undefined;
  if (/^[0-9]+$/.test(clean)) return undefined;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return bytesToReadable(bytes);
}

function htmlDecoded(text: string): string | undefined {
  if (!/&(?:#\d{1,7}|#x[0-9a-f]{1,6}|[a-z][a-z0-9]{1,31});/i.test(text)) return undefined;
  const result = decode("html", text);
  return result.ok && result.value !== text ? result.value : undefined;
}

function escapesDecoded(text: string): string | undefined {
  if (!/\\u[0-9a-f]{4}|\\u\{[0-9a-f]{1,6}\}|\\x[0-9a-f]{2}/i.test(text)) return undefined;
  const value = text.replace(
    /\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi,
    (whole, braced: string | undefined, unit: string | undefined, byte: string | undefined) => {
      const code = parseInt((braced ?? unit ?? byte)!, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    },
  );
  return value !== text ? value : undefined;
}

function jwtDecoded(text: string, now: number): Decoding | undefined {
  if (!/^(?:bearer\s+)?[\w-]+\.[\w-]+\.[\w-]*$/i.test(text)) return undefined;
  try {
    const jwt = decodeJwt(text);
    const times = describeClaimTimes(jwt.payload, now)
      .map(
        (time) =>
          `${time.claim}: ${time.iso} (${time.state === "expired" ? "expired " : time.state === "not-yet-valid" ? "not valid yet, " : ""}${time.relative})`,
      )
      .join("\n");
    return {
      id: "jwt",
      label: "JWT",
      value: JSON.stringify({ header: jwt.header, payload: jwt.payload }, null, 2),
      ...(times ? { note: times } : {}),
    };
  } catch {
    return undefined;
  }
}

/** Every decoding that turns the selection into readable text, most specific first. */
export function decodeSelection(input: string, now: number = Date.now()): Decoding[] {
  const text = input.trim();
  if (!text || text.length > MAX_DECODE_INPUT) return [];
  const out: Decoding[] = [];
  const url = urlDecoded(text);
  const layers: [string, string, string][] = [["", "", text]];
  if (url !== undefined) layers.push(["url-", "URL → ", url.trim()]);

  for (const [id, label, value] of layers) {
    const jwt = jwtDecoded(value, now);
    if (jwt) {
      out.push({ ...jwt, id: id + jwt.id, label: label + jwt.label });
      continue;
    }
    const base64 = base64Decoded(value);
    if (base64) {
      const pretty = prettyJson(base64.value);
      out.push({
        id: `${id}base64`,
        label: `${label}${base64.urlSafe ? "Base64URL" : "Base64"}${pretty.json ? " → JSON" : ""}`,
        value: pretty.value,
      });
    }
    const hex = hexDecoded(value);
    if (hex !== undefined) out.push({ id: `${id}hex`, label: `${label}Hex`, value: hex });
  }
  if (url !== undefined) out.splice(0, 0, { id: "url", label: "URL decoded", value: url });
  const html = htmlDecoded(text);
  if (html !== undefined) out.push({ id: "html", label: "HTML entities", value: html });
  const escapes = escapesDecoded(text);
  if (escapes !== undefined) out.push({ id: "escapes", label: "Unicode escapes", value: escapes });

  const seen = new Set<string>();
  return out.filter((decoding) => {
    if (seen.has(decoding.value)) return false;
    seen.add(decoding.value);
    return true;
  });
}

/** Elements whose selected text the decoder reads (the main content area). */
export const DECODE_SCOPE_ATTRIBUTE = "data-decode-scope";
const TEXT_INPUT_TYPES = new Set(["text", "search", "url"]);

/** The text currently selected inside a decode scope, or "" (password fields are never read). */
export function readSelectedText(): string {
  const active = document.activeElement;
  if (
    active instanceof HTMLTextAreaElement ||
    (active instanceof HTMLInputElement && TEXT_INPUT_TYPES.has(active.type))
  ) {
    if (!active.closest(`[${DECODE_SCOPE_ATTRIBUTE}]`)) return "";
    const { selectionStart: start, selectionEnd: end } = active;
    return start !== null && end !== null && end > start ? active.value.slice(start, end) : "";
  }
  const selection = window.getSelection();
  if (!selection || selection.isCollapsed || !selection.rangeCount) return "";
  const node = selection.getRangeAt(0).commonAncestorContainer;
  const element = node instanceof Element ? node : node.parentElement;
  if (!element?.closest(`[${DECODE_SCOPE_ATTRIBUTE}]`)) return "";
  return selection.toString();
}
