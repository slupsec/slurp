import type { HttpRequest } from "./traffic";

/** An insertion point as the Payload Analyst names it. */
export interface PayloadPoint {
  location: "query" | "path" | "json" | "form" | "header" | "cookie";
  name: string;
}

const MARK = "\u0000slurp-point\u0000";

function replacePair(text: string, name: string, value: string, encode: boolean): string {
  const parts = text ? text.split("&") : [];
  let found = false;
  const next = parts.map((part) => {
    const [raw = ""] = part.split("=", 1);
    let decoded = raw;
    try {
      decoded = decodeURIComponent(raw.replace(/\+/g, " "));
    } catch {
      /* keep raw */
    }
    if (found || decoded !== name) return part;
    found = true;
    return `${raw}=${encode ? encodeURIComponent(value) : value}`;
  });
  if (!found)
    next.push(`${encodeURIComponent(name)}=${encode ? encodeURIComponent(value) : value}`);
  return next.join("&");
}

function pointerParts(pointer: string): string[] {
  return pointer
    .split("/")
    .slice(1)
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
}

/**
 * Put `value` at `point`. With `mark`, the current value is wrapped in Intruder's § markers
 * instead (and `value` is ignored), so Intruder substitutes its payloads there.
 */
export function applyAtPoint(
  request: HttpRequest,
  point: PayloadPoint,
  value: string,
  mark = false,
): HttpRequest {
  const next: HttpRequest = { ...request, headers: { ...request.headers } };
  const wrap = (current: string) => (mark ? `§${current}§` : value);
  switch (point.location) {
    case "query": {
      const [beforeHash = "", hash] = request.url.split("#", 2);
      const at = beforeHash.indexOf("?");
      const base = at < 0 ? beforeHash : beforeHash.slice(0, at);
      const query = at < 0 ? "" : beforeHash.slice(at + 1);
      const current = new URLSearchParams(query).get(point.name) ?? "";
      const replaced = replacePair(query, point.name, mark ? MARK : value, !mark);
      next.url = `${base}?${mark ? replaced.replace(MARK, `§${encodeURIComponent(current)}§`) : replaced}${hash !== undefined ? `#${hash}` : ""}`;
      return next;
    }
    case "form": {
      const current = new URLSearchParams(request.body).get(point.name) ?? "";
      const replaced = replacePair(request.body, point.name, mark ? MARK : value, !mark);
      next.body = mark ? replaced.replace(MARK, `§${encodeURIComponent(current)}§`) : replaced;
      return next;
    }
    case "path": {
      const url = new URL(request.url);
      const segments = url.pathname.split("/");
      const index = Number(point.name);
      if (!Number.isInteger(index) || index < 1 || index >= segments.length)
        throw Error("No such path segment");
      const current = segments[index] ?? "";
      segments[index] = mark ? `§${current}§` : encodeURIComponent(value);
      const origin = request.url.slice(0, request.url.indexOf(url.pathname, url.origin.length));
      next.url = `${origin}${segments.join("/")}${url.search}${url.hash}`;
      return next;
    }
    case "json": {
      const body = JSON.parse(request.body) as unknown;
      const parts = pointerParts(point.name);
      const last = parts.pop();
      if (last === undefined) throw Error("Invalid JSON pointer");
      let parent = body as Record<string, unknown>;
      for (const part of parts) {
        parent = parent?.[part] as Record<string, unknown>;
        if (parent === null || typeof parent !== "object") throw Error("No such JSON location");
      }
      const current = parent[last];
      parent[last] = MARK;
      const text = JSON.stringify(body);
      const quoted = JSON.stringify(MARK);
      if (mark) {
        const raw =
          typeof current === "string"
            ? JSON.stringify(`§${current}§`)
            : `§${JSON.stringify(current ?? null)}§`;
        next.body = text.replace(quoted, raw);
      } else {
        // Keep the original type when the payload is a number or literal of the same kind.
        const literal =
          typeof current !== "string" && /^(-?\d+(\.\d+)?|true|false|null)$/.test(value);
        next.body = text.replace(quoted, literal ? value : JSON.stringify(value));
      }
      return next;
    }
    case "header": {
      const key =
        Object.keys(next.headers).find((k) => k.toLowerCase() === point.name.toLowerCase()) ??
        point.name;
      next.headers[key] = wrap(next.headers[key] ?? "");
      return next;
    }
    case "cookie": {
      const key = Object.keys(next.headers).find((k) => k.toLowerCase() === "cookie") ?? "Cookie";
      const cookies = (next.headers[key] ?? "")
        .split(";")
        .map((c) => c.trim())
        .filter(Boolean);
      let found = false;
      const updated = cookies.map((cookie) => {
        const [name = "", ...rest] = cookie.split("=");
        if (found || name !== point.name) return cookie;
        found = true;
        return `${name}=${wrap(rest.join("="))}`;
      });
      if (!found) updated.push(`${point.name}=${wrap("")}`);
      next.headers[key] = updated.join("; ");
      return next;
    }
  }
}

/** Replace `{{oast}}` with a full out-of-band callback URL. */
export function withOast(value: string, url: string): string {
  return value.replaceAll("{{oast}}", url);
}
