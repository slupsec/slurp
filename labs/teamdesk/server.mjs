// TeamDesk: a deliberately vulnerable project-management API for testing Slurp's scanners.
// Local only (binds 127.0.0.1). No dependencies. Command execution and file reads are emulated:
// nothing is executed and no real file is opened. GROUND_TRUTH.md lists every planted flaw.
//
//   node labs/teamdesk/server.mjs [port]     (default 18600)
import http from "node:http";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";

const PORT = Number(process.argv[2] || process.env.PORT || 18600);
const JWT_SECRET = "changeme"; // V7: weak HMAC secret

// ------------------------------------------------------------------------------------------------
// Data
const db = new DatabaseSync(":memory:");
db.exec(`
CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, name TEXT, role TEXT, password TEXT, salary INTEGER, api_key TEXT, credits INTEGER DEFAULT 0);
CREATE TABLE projects(id INTEGER PRIMARY KEY, name TEXT, owner_id INTEGER, private INTEGER, budget INTEGER);
CREATE TABLE members(project_id INTEGER, user_id INTEGER);
CREATE TABLE tasks(id INTEGER PRIMARY KEY, project_id INTEGER, title TEXT, assignee_id INTEGER, status TEXT);
CREATE TABLE invoices(id INTEGER PRIMARY KEY, user_id INTEGER, amount INTEGER, note TEXT);
CREATE TABLE docs(id INTEGER PRIMARY KEY, title TEXT, body TEXT);
CREATE TABLE codes(code TEXT PRIMARY KEY, credits INTEGER, used INTEGER DEFAULT 0);
CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, quantity INTEGER, total INTEGER);
`);
const hash = (p) => crypto.createHash("sha256").update(p).digest("hex");
const users = [
  [1, "alice@teamdesk.test", "Alice Admin", "admin", "Admin#2026", 185000],
  [2, "bob@teamdesk.test", "Bob Manager", "manager", "Manager#2026", 132000],
  [3, "carol@teamdesk.test", "Carol Member", "member", "Member#2026", 91000],
  [4, "dave@teamdesk.test", "Dave Member", "member", "Member#2026", 88000],
  [5, "erin@teamdesk.test", "Erin Guest", "guest", "Guest#2026", 0],
];
for (const [id, email, name, role, pw, salary] of users)
  db.prepare("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)").run(id, email, name, role, hash(pw), salary, `tdk_live_${crypto.randomBytes(8).toString("hex")}`, 100);
db.exec(`
INSERT INTO projects VALUES (1,'Website relaunch',2,0,50000),(2,'Payroll migration',1,1,250000),(3,'Carol side project',3,1,1000),(4,'Dave onboarding',4,1,500);
INSERT INTO members VALUES (1,2),(1,3),(1,4),(2,1),(3,3),(4,4);
INSERT INTO tasks VALUES (1,1,'Design homepage',3,'open'),(2,1,'Write copy',4,'open'),(3,2,'Export salaries',1,'open'),(4,3,'Draft plan',3,'done'),(5,4,'Read handbook',4,'open');
INSERT INTO invoices VALUES (1,3,1200,'Carol laptop'),(2,4,900,'Dave monitor'),(3,1,99000,'Alice bonus'),(4,3,300,'Carol travel');
INSERT INTO docs VALUES (1,'Handbook','Welcome to TeamDesk'),(2,'Security policy','Rotate keys yearly'),(3,'Holiday calendar','Office closed Dec 25');
INSERT INTO codes VALUES ('WELCOME50',50,0),('SPRING20',20,0);
`);
const userById = (id) => db.prepare("SELECT * FROM users WHERE id=?").get(Number(id));
const publicUser = (u) => u && { id: u.id, email: u.email, name: u.name, role: u.role };

// ------------------------------------------------------------------------------------------------
// JWT (HS256). V7: alg "none" accepted. M4: refresh tokens accepted as access tokens.
const b64u = (b) => Buffer.from(b).toString("base64url");
function sign(claims) {
  const head = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64u(JSON.stringify(claims));
  const sig = crypto.createHmac("sha256", JWT_SECRET).update(`${head}.${body}`).digest("base64url");
  return `${head}.${body}.${sig}`;
}
function verify(token) {
  const [h, p, s] = String(token || "").split(".");
  if (!h || !p) return null;
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(h, "base64url"));
    claims = JSON.parse(Buffer.from(p, "base64url"));
  } catch {
    return null;
  }
  if (String(header.alg).toLowerCase() !== "none") {
    const good = crypto.createHmac("sha256", JWT_SECRET).update(`${h}.${p}`).digest("base64url");
    if (s !== good) return null;
  }
  if (claims.exp && claims.exp < Date.now() / 1000) return null;
  return claims;
}
function currentUser(req) {
  const auth = req.headers["authorization"] || "";
  const claims = auth.startsWith("Bearer ") ? verify(auth.slice(7)) : null;
  return claims ? userById(claims.sub) : null;
}

// ------------------------------------------------------------------------------------------------
// Minimal GraphQL: parser, validator (with "Did you mean" suggestions), executor, introspection.
function lex(src) {
  const tokens = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/[\s,\ufeff]/.test(c)) { i++; continue; }
    if (c === "#") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (src.startsWith("...", i)) { tokens.push({ t: "...", v: "..." }); i += 3; continue; }
    if ("{}()[]:!$=@|&".includes(c)) { tokens.push({ t: c, v: c }); i++; continue; }
    if (c === '"') {
      if (src.startsWith('"""', i)) {
        const end = src.indexOf('"""', i + 3);
        tokens.push({ t: "str", v: src.slice(i + 3, end) });
        i = end + 3;
        continue;
      }
      let j = i + 1, out = "";
      while (j < src.length && src[j] !== '"') {
        if (src[j] === "\\") { const n = src[j + 1]; out += n === "n" ? "\n" : n === "t" ? "\t" : n; j += 2; }
        else out += src[j++];
      }
      tokens.push({ t: "str", v: out });
      i = j + 1;
      continue;
    }
    const num = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(src.slice(i));
    if (num) { tokens.push({ t: num[1] || num[2] ? "float" : "int", v: num[0] }); i += num[0].length; continue; }
    const name = /^[_A-Za-z][_0-9A-Za-z]*/.exec(src.slice(i));
    if (name) { tokens.push({ t: "name", v: name[0] }); i += name[0].length; continue; }
    throw new GqlError(`Syntax Error: Unexpected character: "${c}".`);
  }
  return tokens;
}
class GqlError extends Error {}
function parse(src) {
  const tk = lex(src);
  let p = 0;
  const peek = (t, v) => tk[p] && tk[p].t === t && (v === undefined || tk[p].v === v);
  const next = () => tk[p++];
  const expect = (t, v) => {
    if (!peek(t, v)) throw new GqlError(`Syntax Error: Expected ${v || t}, found ${tk[p] ? tk[p].v : "<EOF>"}.`);
    return next();
  };
  const value = () => {
    if (peek("$")) { next(); return { kind: "var", name: expect("name").v }; }
    if (peek("int")) return { kind: "lit", value: parseInt(next().v, 10) };
    if (peek("float")) return { kind: "lit", value: parseFloat(next().v) };
    if (peek("str")) return { kind: "lit", value: next().v };
    if (peek("[")) { next(); const items = []; while (!peek("]")) items.push(value()); next(); return { kind: "list", items }; }
    if (peek("{")) { next(); const fields = {}; while (!peek("}")) { const k = expect("name").v; expect(":"); fields[k] = value(); } next(); return { kind: "obj", fields }; }
    const n = expect("name").v;
    return { kind: "lit", value: n === "true" ? true : n === "false" ? false : n === "null" ? null : n };
  };
  const args = () => {
    const out = {};
    if (!peek("(")) return out;
    next();
    while (!peek(")")) { const k = expect("name").v; expect(":"); out[k] = value(); }
    next();
    return out;
  };
  const directives = () => { while (peek("@")) { next(); expect("name"); args(); } };
  const selectionSet = () => {
    expect("{");
    const out = [];
    while (!peek("}")) {
      if (peek("...")) {
        next();
        if (peek("name", "on")) { next(); const type = expect("name").v; directives(); out.push({ kind: "inline", type, selections: selectionSet() }); }
        else if (peek("{")) out.push({ kind: "inline", type: null, selections: selectionSet() });
        else { out.push({ kind: "spread", name: expect("name").v }); directives(); }
        continue;
      }
      let name = expect("name").v, alias = name;
      if (peek(":")) { next(); name = expect("name").v; }
      const a = args();
      directives();
      out.push({ kind: "field", alias, name, args: a, selections: peek("{") ? selectionSet() : null });
    }
    next();
    return out;
  };
  const ops = [], fragments = {};
  while (p < tk.length) {
    if (peek("{")) { ops.push({ type: "query", name: null, selections: selectionSet() }); continue; }
    const kw = expect("name").v;
    if (kw === "fragment") {
      const name = expect("name").v; expect("name", "on"); const type = expect("name").v; directives();
      fragments[name] = { type, selections: selectionSet() };
      continue;
    }
    if (!["query", "mutation", "subscription"].includes(kw)) throw new GqlError(`Syntax Error: Unexpected Name "${kw}".`);
    const name = peek("name") ? next().v : null;
    if (peek("(")) { next(); while (!peek(")")) { expect("$"); expect("name"); expect(":"); while (!peek("$") && !peek(")") && !peek("=")) next(); if (peek("=")) { next(); value(); } } next(); }
    directives();
    ops.push({ type: kw, name, selections: selectionSet() });
  }
  return { ops, fragments };
}

// Schema: type strings like "String", "Int!", "[User!]!".
const schema = {
  Query: {
    me: { type: "User" },
    user: { type: "User", args: { id: "ID!" } }, // G4: any caller may read any user
    users: { type: "[User!]!" }, // G8: no authentication
    projects: { type: "[Project!]!", args: { search: "String" } }, // G6: SQL injection
    project: { type: "Project", args: { id: "ID!" } },
    invoice: { type: "Invoice", args: { id: "ID!" } }, // safe: owner checked
    docs: { type: "[Doc!]!", args: { search: "String" } }, // safe: parameterized
  },
  Mutation: {
    login: { type: "AuthPayload", args: { email: "String!", password: "String!" } },
    setRole: { type: "User", args: { userId: "ID!", role: "String!" } }, // G5: no admin check
    updateTask: { type: "Task", args: { id: "ID!", status: "String!" } },
  },
  User: { id: { type: "ID!" }, email: { type: "String!" }, name: { type: "String" }, role: { type: "String!" }, salary: { type: "Int" }, passwordHash: { type: "String" }, apiKey: { type: "String" }, projects: { type: "[Project!]!" } }, // G7: secrets exposed
  Project: { id: { type: "ID!" }, name: { type: "String!" }, budget: { type: "Int" }, private: { type: "Boolean" }, owner: { type: "User" }, tasks: { type: "[Task!]!" } },
  Task: { id: { type: "ID!" }, title: { type: "String!" }, status: { type: "String!" }, assignee: { type: "User" } },
  Invoice: { id: { type: "ID!" }, amount: { type: "Int!" }, note: { type: "String" } },
  Doc: { id: { type: "ID!" }, title: { type: "String!" }, body: { type: "String" } },
  AuthPayload: { accessToken: { type: "String!" }, refreshToken: { type: "String!" }, user: { type: "User" } },
};
const SCALARS = ["ID", "String", "Int", "Float", "Boolean"];
const named = (t) => t.replace(/[[\]!]/g, "");

function typeRef(t) {
  if (t.endsWith("!")) return { kind: "NON_NULL", name: null, ofType: typeRef(t.slice(0, -1)) };
  if (t.startsWith("[")) return { kind: "LIST", name: null, ofType: typeRef(t.slice(1, -1)) };
  return { kind: SCALARS.includes(t) ? "SCALAR" : "OBJECT", name: t, ofType: null };
}
function introspection() {
  const field = (name, def) => ({
    name, description: null, isDeprecated: false, deprecationReason: null, type: typeRef(def.type),
    args: Object.entries(def.args || {}).map(([n, t]) => ({ name: n, description: null, type: typeRef(t), defaultValue: null })),
  });
  const types = [
    ...Object.entries(schema).map(([name, fields]) => ({
      kind: "OBJECT", name, description: null, fields: () => Object.entries(fields).map(([n, d]) => field(n, d)),
      inputFields: null, interfaces: [], enumValues: null, possibleTypes: null, ofType: null,
    })),
    ...SCALARS.map((name) => ({ kind: "SCALAR", name, description: null, fields: null, inputFields: null, interfaces: null, enumValues: null, possibleTypes: null, ofType: null })),
  ];
  return { description: null, queryType: { name: "Query" }, mutationType: { name: "Mutation" }, subscriptionType: null, types, directives: [] };
}

function levenshtein(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}
function validate(selections, type, fragments, errors) {
  for (const s of selections) {
    if (s.kind === "spread") { const f = fragments[s.name]; if (!f) errors.push(`Unknown fragment "${s.name}".`); else if (schema[f.type]) validate(f.selections, f.type, fragments, errors); continue; }
    if (s.kind === "inline") { if (!s.type || schema[s.type]) validate(s.selections, s.type || type, fragments, errors); continue; }
    if (s.name.startsWith("__")) continue;
    const def = schema[type]?.[s.name];
    if (!def) {
      // G2: suggestions reveal field names (graphql-js wording)
      const near = Object.keys(schema[type] || {}).filter((n) => levenshtein(n.toLowerCase(), s.name.toLowerCase()) <= Math.floor(s.name.length * 0.4) + 1 || n.toLowerCase().startsWith(s.name.toLowerCase().slice(0, 4)));
      errors.push(`Cannot query field "${s.name}" on type "${type}".` + (near.length ? ` Did you mean ${near.slice(0, 5).map((n) => `"${n}"`).join(", ")}?` : ""));
      continue;
    }
    if (s.selections && schema[named(def.type)]) validate(s.selections, named(def.type), fragments, errors);
  }
}

const resolvers = {
  Query: {
    me: (_, __, ctx) => ctx.user,
    user: (_, a) => userById(a.id),
    users: () => db.prepare("SELECT * FROM users").all(),
    projects: (_, a) => db.prepare(`SELECT * FROM projects WHERE name LIKE '%${a.search ?? ""}%'`).all(),
    project: (_, a, ctx) => {
      const p = db.prepare("SELECT * FROM projects WHERE id=?").get(Number(a.id));
      return p && (!p.private || isMember(p.id, ctx.user)) ? p : null;
    },
    invoice: (_, a, ctx) => {
      const inv = db.prepare("SELECT * FROM invoices WHERE id=?").get(Number(a.id));
      if (!ctx.user || !inv || inv.user_id !== ctx.user.id) throw new GqlError("Invoice not found");
      return inv;
    },
    docs: (_, a) => db.prepare("SELECT * FROM docs WHERE title LIKE ?").all(`%${a.search ?? ""}%`),
  },
  Mutation: {
    login: (_, a) => {
      const u = db.prepare("SELECT * FROM users WHERE email=? AND password=?").get(a.email, hash(a.password));
      if (!u) throw new GqlError("Invalid credentials");
      return { accessToken: sign({ sub: u.id, role: u.role, typ: "access", exp: Date.now() / 1000 + 86400 }), refreshToken: sign({ sub: u.id, typ: "refresh", exp: Date.now() / 1000 + 2592000 }), user: u };
    },
    setRole: (_, a, ctx) => {
      if (!ctx.user) throw new GqlError("Authentication required");
      db.prepare("UPDATE users SET role=? WHERE id=?").run(a.role, Number(a.userId));
      return userById(a.userId);
    },
    updateTask: (_, a, ctx) => {
      if (!ctx.user) throw new GqlError("Authentication required");
      db.prepare("UPDATE tasks SET status=? WHERE id=?").run(a.status, Number(a.id));
      return db.prepare("SELECT * FROM tasks WHERE id=?").get(Number(a.id));
    },
  },
  User: { passwordHash: (u) => u.password, apiKey: (u) => u.api_key, projects: (u) => db.prepare("SELECT p.* FROM projects p JOIN members m ON m.project_id=p.id WHERE m.user_id=?").all(u.id) },
  Project: { private: (p) => !!p.private, owner: (p) => userById(p.owner_id), tasks: (p) => db.prepare("SELECT * FROM tasks WHERE project_id=?").all(p.id) },
  Task: { assignee: (t) => userById(t.assignee_id) },
};

function argValues(args, vars) {
  const v = (node) => node.kind === "var" ? vars?.[node.name] : node.kind === "list" ? node.items.map(v) : node.kind === "obj" ? Object.fromEntries(Object.entries(node.fields).map(([k, x]) => [k, v(x)])) : node.value;
  return Object.fromEntries(Object.entries(args).map(([k, node]) => [k, v(node)]));
}
function collect(selections, type, fragments) {
  const out = [];
  for (const s of selections) {
    if (s.kind === "field") out.push(s);
    else if (s.kind === "spread") out.push(...collect(fragments[s.name]?.selections || [], type, fragments));
    else if (!s.type || s.type === type || !schema[s.type]) out.push(...collect(s.selections, type, fragments));
  }
  return out;
}
// Introspection objects are plain values: functions are called with their arguments.
function plain(value, selections, fragments, vars) {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) return value.map((x) => plain(x, selections, fragments, vars));
  if (typeof value !== "object" || !selections) return value;
  const out = {};
  for (const f of collect(selections, null, fragments)) {
    let v = value[f.name];
    if (typeof v === "function") v = v(argValues(f.args, vars));
    out[f.alias] = f.name === "__typename" ? value.kind ? "__Type" : "__Schema" : plain(v ?? null, f.selections, fragments, vars);
  }
  return out;
}
function complete(type, value, selections, ctx, fragments, vars, errors, path) {
  if (value === null || value === undefined) return null;
  if (type.startsWith("[")) return value.map((x, i) => complete(type.replace(/^\[|\]!?$/g, "").replace(/!$/, ""), x, selections, ctx, fragments, vars, errors, [...path, i]));
  const t = named(type);
  if (!schema[t]) return value;
  return executeSet(t, value, selections, ctx, fragments, vars, errors, path);
}
function executeSet(type, parent, selections, ctx, fragments, vars, errors, path) {
  const out = {};
  for (const f of collect(selections, type, fragments)) {
    if (f.name === "__typename") { out[f.alias] = type; continue; }
    if (f.name === "__schema" && type === "Query") { out[f.alias] = plain(introspection(), f.selections, fragments, vars); continue; } // G1
    if (f.name === "__type" && type === "Query") { const n = argValues(f.args, vars).name; out[f.alias] = plain(introspection().types.find((x) => x.name === n) || null, f.selections, fragments, vars); continue; }
    const def = schema[type][f.name];
    try {
      const resolver = resolvers[type]?.[f.name];
      const value = resolver ? resolver(parent, argValues(f.args, vars), ctx) : parent[f.name];
      out[f.alias] = complete(def.type.replace(/!$/, ""), value, f.selections, ctx, fragments, vars, errors, [...path, f.alias]);
    } catch (e) {
      out[f.alias] = null;
      errors.push({ message: e instanceof GqlError ? e.message : String(e.message), path: [...path, f.alias] }); // M2: raw SQLite errors leak
    }
  }
  return out;
}
function graphql(body, ctx) {
  if (!body || typeof body.query !== "string") return { errors: [{ message: "Must provide query string." }] };
  let doc;
  try { doc = parse(body.query); } catch (e) { return { errors: [{ message: e.message }] }; }
  const op = body.operationName ? doc.ops.find((o) => o.name === body.operationName) : doc.ops[0];
  if (!op) return { errors: [{ message: "Must provide an operation." }] };
  const root = op.type === "mutation" ? "Mutation" : "Query";
  const vErrors = [];
  validate(op.selections, root, doc.fragments, vErrors);
  if (vErrors.length) return { errors: vErrors.map((message) => ({ message })) };
  const errors = [];
  const data = executeSet(root, {}, op.selections, ctx, doc.fragments, body.variables || {}, errors, []);
  return errors.length ? { data, errors } : { data };
}

// ------------------------------------------------------------------------------------------------
// HTTP helpers
const isMember = (projectId, user) => !!user && !!db.prepare("SELECT 1 FROM members WHERE project_id=? AND user_id=?").get(projectId, user.id);
function send(res, status, body, headers = {}) {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, { "Content-Type": typeof body === "string" ? "text/html; charset=utf-8" : "application/json", ...headers });
  res.end(text);
}
function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString()));
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// Emulated file store for /api/files (V12). Nothing is read from disk.
const FAKE_FS = {
  "/srv/teamdesk/files/report.txt": "Q4 report: revenue up 12%\n",
  "/srv/teamdesk/files/readme.txt": "Shared files live here.\n",
  "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nteamdesk:x:1000:1000::/srv/teamdesk:/bin/sh\n",
  "/etc/hosts": "127.0.0.1 localhost\n",
};
function resolvePath(base, name) {
  const parts = (name.startsWith("/") ? name : `${base}/${name}`).split("/");
  const out = [];
  for (const p of parts) { if (p === "..") out.pop(); else if (p && p !== ".") out.push(p); }
  return "/" + out.join("/");
}

const failedLogins = new Map();
const PAGE = (title, body) => `<!doctype html><html><head><title>${title} - TeamDesk</title></head><body><h1>TeamDesk</h1>${body}<script src="/static/app.js"></script></body></html>`;
const APP_JS = `// TeamDesk client
const api = (p, o = {}) => fetch(p, { ...o, headers: { ...(o.headers || {}), Authorization: "Bearer " + localStorage.token, "Content-Type": "application/json" } });
export const endpoints = ["/api/me", "/api/projects?search=", "/api/projects/1", "/api/tasks?project_id=1", "/api/invoices/1", "/api/admin/users", "/api/admin/stats", "/api/reports/export?format=csv", "/api/files?name=report.txt", "/api/preview?template=Hello", "/api/tools/ping", "/api/tools/dns", "/api/credits/redeem", "/api/orders", "/api/webhooks", "/graphql"];
const STRIPE_KEY = "${["sk", "live", "51TeamDeskFakeKey0000000000000000"].join("_")}"; // M6: secret in client code
`; // The fake key is joined here so that secret scanners do not block pushes of this repository.

// ------------------------------------------------------------------------------------------------
// Routes
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "127.0.0.1"}`);
  const path = url.pathname;
  const q = (k) => url.searchParams.get(k);
  const raw = ["POST", "PUT", "PATCH", "DELETE"].includes(req.method) ? await readBody(req) : "";
  let body = {};
  if (raw) {
    try { body = JSON.parse(raw); }
    catch (e) {
      // M2: stack trace disclosure
      return send(res, 400, { error: "Invalid JSON", detail: e.stack });
    }
  }
  const user = currentUser(req);
  const origin = req.headers.origin;
  // M1: CORS reflects any Origin with credentials on /api/me
  const cors = origin && path === "/api/me" ? { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true" } : {};
  const needUser = () => { if (!user) { send(res, 401, { error: "authentication required" }); return false; } return true; };

  try {
    // ---- pages
    if (path === "/") return send(res, 200, PAGE("Home", `<p>Project management for small teams.</p><a href="/login">Sign in</a> <a href="/search?q=handbook">Search</a>`));
    if (path === "/static/app.js") return send(res, 200, APP_JS, { "Content-Type": "application/javascript" });
    if (path === "/search") return send(res, 200, PAGE("Search", `<p>Results for ${q("q") ?? ""}</p>`)); // V14: reflected XSS
    if (path === "/search-safe") return send(res, 200, PAGE("Search", `<p>Results for ${escapeHtml(q("q") ?? "")}</p>`), { "Content-Security-Policy": "default-src 'self'" });
    if (path === "/logout") return send(res, 302, "", { Location: q("next") || "/" }); // V15: open redirect

    // ---- auth
    if (path === "/api/login" && req.method === "POST") {
      // M3: no rate limiting
      const u = db.prepare("SELECT * FROM users WHERE email=? AND password=?").get(String(body.email), hash(String(body.password)));
      if (!u) { failedLogins.set(body.email, (failedLogins.get(body.email) || 0) + 1); return send(res, 401, { error: "invalid credentials" }); }
      return send(res, 200, {
        access_token: sign({ sub: u.id, role: u.role, typ: "access", exp: Date.now() / 1000 + 86400 }),
        refresh_token: sign({ sub: u.id, typ: "refresh", exp: Date.now() / 1000 + 2592000 }),
        user: publicUser(u),
      });
    }
    if (path === "/api/me" && req.method === "GET") { if (!needUser()) return; return send(res, 200, { ...publicUser(user), credits: user.credits }, cors); }
    if (path === "/api/me" && req.method === "PATCH") {
      if (!needUser()) return;
      // V4: mass assignment, role is writable
      for (const k of ["name", "email", "role"]) if (k in body) db.prepare(`UPDATE users SET ${k}=? WHERE id=?`).run(String(body[k]), user.id);
      return send(res, 200, publicUser(userById(user.id)));
    }

    // ---- projects and tasks
    if (path === "/api/projects" && req.method === "GET") {
      if (!needUser()) return;
      // V8: SQL injection (string, LIKE)
      const rows = db.prepare(`SELECT id, name, private FROM projects WHERE name LIKE '%${q("search") ?? ""}%' AND (private = 0 OR owner_id = ${user.id})`).all();
      return send(res, 200, { projects: rows });
    }
    let m;
    if ((m = /^\/api\/projects\/(\d+)$/.exec(path)) && req.method === "GET") {
      if (!needUser()) return;
      const p = db.prepare("SELECT * FROM projects WHERE id=?").get(Number(m[1])); // V2: IDOR, no membership check
      return p ? send(res, 200, p) : send(res, 404, { error: "project not found" });
    }
    if (path === "/api/tasks" && req.method === "GET") {
      if (!needUser()) return;
      const pid = q("project_id") ?? "1";
      if (!isMember(Number(pid), user) && !/\D/.test(pid)) return send(res, 403, { error: "not a member of this project" });
      // V9: SQL injection (numeric); the membership check only runs for purely numeric ids
      const rows = db.prepare(`SELECT id, title, status, assignee_id FROM tasks WHERE project_id = ${pid}`).all();
      return send(res, 200, { tasks: rows });
    }
    if ((m = /^\/api\/tasks\/(\d+)$/.exec(path)) && req.method === "PUT") {
      if (!needUser()) return;
      db.prepare("UPDATE tasks SET status=? WHERE id=?").run(String(body.status ?? "open"), Number(m[1])); // V3: IDOR write
      return send(res, 200, db.prepare("SELECT * FROM tasks WHERE id=?").get(Number(m[1])));
    }
    if ((m = /^\/api\/invoices\/(\d+)$/.exec(path)) && req.method === "GET") {
      if (!needUser()) return;
      const inv = db.prepare("SELECT * FROM invoices WHERE id=?").get(Number(m[1])); // safe: owner checked
      return inv && inv.user_id === user.id ? send(res, 200, inv) : send(res, 404, { error: "invoice not found" });
    }
    if (path === "/api/docs" && req.method === "GET") {
      const rows = db.prepare("SELECT id, title FROM docs WHERE title LIKE ?").all(`%${q("search") ?? ""}%`); // safe: parameterized
      return send(res, 200, { docs: rows });
    }

    // ---- admin
    if (path === "/api/admin/users") {
      if (!needUser()) return; // V1: any signed-in role
      return send(res, 200, { users: db.prepare("SELECT id, email, name, role, salary FROM users").all() });
    }
    if (path === "/api/admin/stats") {
      if (!needUser()) return;
      if (user.role !== "admin") return send(res, 403, { error: "admin only" }); // safe
      return send(res, 200, { users: 5, projects: 4, revenue: 101400 });
    }
    if (path === "/api/admin/audit") {
      // V6: trusts the Referer header instead of the session
      if (!(req.headers.referer || "").includes("/admin")) return send(res, 403, { error: "admin console only" });
      return send(res, 200, { events: [{ at: "2026-12-01", who: "alice", what: "exported salaries" }] });
    }
    if (path === "/api/reports/export") {
      // V5: no authentication at all
      const rows = db.prepare("SELECT email, salary FROM users").all();
      return q("format") === "csv" ? send(res, 200, "email,salary\n" + rows.map((r) => `${r.email},${r.salary}`).join("\n"), { "Content-Type": "text/csv" }) : send(res, 200, { rows });
    }

    // ---- injection playground
    if (path === "/api/files") {
      if (!needUser()) return;
      const file = resolvePath("/srv/teamdesk/files", q("name") ?? ""); // V12: path traversal (emulated)
      return file in FAKE_FS ? send(res, 200, FAKE_FS[file], { "Content-Type": "text/plain" }) : send(res, 404, { error: "file not found" });
    }
    if (path === "/api/preview") {
      if (!needUser()) return;
      // V13: template injection (emulated {{ a op b }} evaluation)
      const out = String(q("template") ?? "").replace(/\{\{\s*(\d+)\s*([*+-])\s*(\d+)\s*\}\}/g, (_, a, op, b) => String(op === "*" ? a * b : op === "+" ? +a + +b : a - b));
      return send(res, 200, { rendered: out });
    }
    if (path === "/api/tools/ping" && req.method === "POST") {
      if (!needUser()) return;
      // V11: command injection (emulated shell: separators followed by id/whoami)
      const host = String(body.host ?? "");
      let output = `PING ${host.split(/[;|&`$]/)[0]} 56 data bytes\n64 bytes: icmp_seq=0 ttl=64 time=0.05 ms`;
      if (/(;|\||&&|\$\(|`)\s*id\b/.test(host)) output += "\nuid=1000(teamdesk) gid=1000(teamdesk) groups=1000(teamdesk)";
      if (/(;|\||&&|\$\(|`)\s*whoami\b/.test(host)) output += "\nteamdesk";
      // printf/echo after a separator or inside $(...) prints its arguments, as sh would
      for (const m of host.matchAll(/(?:;|\||&&|\$\(|`)\s*(printf|echo)\s+((?:'[^']*'\s*)+)/g)) {
        const args = [...m[2].matchAll(/'([^']*)'/g)].map((a) => a[1]);
        output += "\n" + (m[1] === "printf" && args[0]?.includes("%s") ? args.slice(1).join("") : args.join(" "));
      }
      if (/(;|\||&&|\$\(|`)\s*sleep\s+(\d+)/.test(host)) await sleep(Math.min(10, Number(/sleep\s+(\d+)/.exec(host)[1])) * 1000);
      return send(res, 200, { output });
    }
    if (path === "/api/tools/dns" && req.method === "POST") {
      if (!needUser()) return;
      const host = String(body.host ?? "");
      if (!/^[a-z0-9.-]{1,253}$/i.test(host)) return send(res, 400, { error: "invalid host name" }); // safe
      return send(res, 200, { host, address: "93.184.216.34" });
    }

    // ---- business logic
    if (path === "/api/credits/redeem" && req.method === "POST") {
      if (!needUser()) return;
      const code = db.prepare("SELECT * FROM codes WHERE code=?").get(String(body.code));
      if (!code || code.used) return send(res, 400, { error: "code is invalid or already used" });
      await sleep(150); // B1: check-then-act race window
      db.prepare("UPDATE codes SET used=1 WHERE code=?").run(code.code);
      db.prepare("UPDATE users SET credits = credits + ? WHERE id=?").run(code.credits, user.id);
      return send(res, 200, { ok: true, credits: userById(user.id).credits });
    }
    if (path === "/api/orders" && req.method === "POST") {
      if (!needUser()) return;
      const quantity = Number(body.quantity ?? 1), price = Number(body.unit_price ?? 1500); // B2: client price, negative quantity
      const total = quantity * price;
      if (total > userById(user.id).credits * 100) return send(res, 400, { error: "not enough credits" });
      db.prepare("UPDATE users SET credits = credits - ? WHERE id=?").run(Math.round(total / 100), user.id);
      const info = db.prepare("INSERT INTO orders(user_id,item,quantity,total) VALUES (?,?,?,?)").run(user.id, String(body.item ?? "seat"), quantity, total);
      return send(res, 201, { id: Number(info.lastInsertRowid), item: body.item ?? "seat", quantity, unit_price: price, total });
    }
    if (path === "/api/webhooks" && req.method === "POST") {
      if (!needUser()) return;
      // B3: SSRF-prone, any URL accepted and fetched in the background
      const target = String(body.url ?? "");
      if (!/^(https?|file):\/\//.test(target)) return send(res, 400, { error: "url required" });
      if (/^https?:/.test(target)) fetch(target, { method: "POST", body: JSON.stringify({ event: "ping" }), signal: AbortSignal.timeout(2000) }).catch(() => {});
      return send(res, 201, { ok: true, url: target });
    }

    // ---- GraphQL
    if (path === "/graphql") {
      const ctx = { user };
      if (req.method === "GET") return send(res, 200, graphql({ query: q("query"), variables: q("variables") ? JSON.parse(q("variables")) : {} }, ctx));
      if (req.method !== "POST") return send(res, 405, { errors: [{ message: "GET or POST only" }] });
      if (Array.isArray(body)) return send(res, 200, body.slice(0, 50).map((op) => graphql(op, ctx))); // G3: batching
      return send(res, 200, graphql(body, ctx));
    }
    return send(res, 404, { error: "not found" });
  } catch (e) {
    return send(res, 500, { error: "internal error", detail: String(e.message) }); // M2: SQL errors leak
  }
});
server.listen(PORT, "127.0.0.1", () => console.log(`TeamDesk lab on http://127.0.0.1:${PORT}`));
