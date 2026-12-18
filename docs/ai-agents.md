# Slurp AI Agents — Thiết kế ý tưởng

> Trạng thái: đề xuất (chưa triển khai). Mục tiêu: biến AI Chat hiện tại (một trợ lý trả lời và đề xuất từng thao tác) thành một **pipeline nhiều agent** đi hết vòng kiểm thử: **Plan → Testcase → Payload → Scan → Verify → Report**, nhưng người dùng vẫn kiểm soát mọi thứ gửi ra target.

## 1. Nền móng đã có trong Slurp

| Thành phần | Dùng cho agent nào |
|---|---|
| History / sitemap, `search_history`, `get_request` | Recon, Planner |
| Scope & Filters, `set_scope` | Mọi agent (ranh giới cứng) |
| Auth profiles, `propose_login`, Authorization Matrix | Planner (vai trò), Verifier (IDOR/BAC) |
| Scan engine: ~100 `CheckId`, `ScanPlan`, `Finding` (`status`, `confidence`, `verification`, `evidenceIds`) | Scanner, Verifier |
| Intruder, Flows, GraphQL, Replay, **Send group (race)** | Payload, Verifier |
| OAST (`/api/scan/oast/probes`) | Payload (blind SSRF/XXE/RCE), Verifier |
| Scan Findings Report, DOM Audit Report | Reporter |
| Cơ chế `propose_*` + card xác nhận trong AI Chat | Cổng duyệt (approval gate) |
| MCP server (`crates/mcp-server`) | Cho agent bên ngoài (Claude Code, v.v.) dùng cùng công cụ |

Kết luận: **không cần engine mới để gửi request**. Agent chỉ là lớp điều phối, có bộ nhớ, đặt *phía trên* các công cụ sẵn có. Mọi request vẫn đi qua scan engine / replay sender đã có kiểm tra scope, ghim DNS và giới hạn tốc độ.

## 2. Kiến trúc tổng thể

```
                 ┌──────────────── Engagement (workspace) ────────────────┐
                 │  Scope · Rules of Engagement · Auth profiles · Budget   │
                 └─────────────────────────────┬───────────────────────────┘
                                               │
 ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌┴─────────┐   ┌──────────┐   ┌──────────┐
 │ 1 Recon  │──▶│ 2 Planner│──▶│ 3 Payload│──▶│ 4 Scanner│──▶│ 5 Verify │──▶│ 6 Report │
 │ & Model  │   │ +Testcase│   │ Analyst  │   │ Operator │   │  (Triage)│   │  Writer  │
 └──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘
       ▲              │  ▲            │              │              │
       └──────────────┘  └────────────┴── feedback ──┴──────────────┘
                     (Verifier trả "inconclusive" → Payload sinh biến thể mới)

        Orchestrator: state machine + hàng đợi task + approval gate + audit log
```

- **Orchestrator** (Rust, `crates/web-server/src/agents/`): giữ trạng thái engagement, giao task cho agent, áp budget, ghi audit log, chặn mọi hành động gửi request chưa được duyệt.
- **Agent** = (system prompt + bộ tool được phép + schema output có cấu trúc). Gọi model qua `/api/ai/chat` đã có (provider/profile hiện tại), nên dùng được Claude, OpenAI, local model.
- **Artifact** giữa các agent là **JSON có schema** (không phải văn bản tự do), lưu trong workspace để resume, diff, và cho người dùng sửa tay.

## 3. Các agent

### 3.1 Recon & Model Agent
**Đầu vào:** history trong scope, file JS đã capture, OpenAPI/GraphQL schema (nếu có), Flows.
**Việc làm:** dựng **Application Model**:
- Endpoint inventory (gộp theo template path `/users/{id}`), method, tham số, kiểu dữ liệu, content-type.
- Nhận diện object ID (int/UUID/slug), trường nhạy cảm (`role`, `price`, `balance`, `isAdmin`).
- Luồng nghiệp vụ (đăng nhập → giỏ hàng → thanh toán) suy ra từ thứ tự request và Flows.
- Công nghệ (framework, template engine, GraphQL, JWT alg) từ header/body/JS.
- Vai trò người dùng từ Auth profiles.

**Tool:** chỉ đọc — `search_history`, `get_request`, `list_flows`, `get_graphql`, JS endpoints.
**Output:** `app-model.json`.

### 3.2 Planner & Testcase Agent
**Đầu vào:** `app-model.json` + Rules of Engagement.
**Việc làm:** sinh **Test Plan** theo nhóm rủi ro, map vào OWASP WSTG / API Top 10 và vào `CheckId` có sẵn:

```jsonc
{
  "id": "TC-017",
  "title": "IDOR khi đọc đơn hàng của user khác",
  "category": "API1:BOLA",              // mapping chuẩn
  "target": { "method": "GET", "path": "/api/orders/{id}" },
  "hypothesis": "Server chỉ kiểm tra đăng nhập, không kiểm tra chủ sở hữu",
  "preconditions": ["profile:alice", "profile:bob", "order id của bob"],
  "technique": "authorization-matrix",   // hoặc checkId: "sql-boolean", "intruder", "send-group"...
  "steps": ["Login alice", "GET order của bob bằng token alice"],
  "expected_secure": "403/404",
  "oracle": { "type": "diff", "compare": "owner-vs-other", "ignore": ["date"] },
  "risk": "read-only",                  // read-only | state-changing | destructive
  "priority": "high"
}
```

- Ưu tiên test theo **giá trị nghiệp vụ × khả năng** (endpoint có ID + nhiều vai trò → BAC trước; endpoint thanh toán/coupon → race condition bằng Send group).
- Đánh dấu `risk` để Orchestrator biết testcase nào cần duyệt kỹ hơn (state-changing, destructive).
- UI: tab **Test Plan** dạng checklist; người dùng tick/bỏ, sửa, thêm testcase tay.

### 3.3 Payload Analyst Agent
**Việc làm** cho mỗi testcase active:
- Phân tích **ngữ cảnh chèn**: vị trí (query/JSON/header/path), kiểu dữ liệu, encoding chồng lớp (dùng chung logic của Selection Decoder: URL → Base64 → JSON), ngữ cảnh phản chiếu (HTML text/attr/JS string/template).
- Nhận diện **lớp lọc / WAF** từ response baseline (ký tự bị strip, lỗi 403 kiểu WAF) để chọn bypass trong `bypass-catalogue` sẵn có.
- Sinh **bộ payload nhỏ, có lý do** (ít nhưng đúng ngữ cảnh), kèm **oracle** để phân biệt thành công / thất bại: chuỗi canary duy nhất, độ trễ thời gian có đối chứng, cặp boolean true/false, OAST token.
- Chuẩn bị dữ liệu cho Intruder (payload set + vị trí) hoặc Replay tab / Send group.

**Nguyên tắc an toàn payload:** chỉ payload *chứng minh* (canary, `sleep` ngắn, đọc file vô hại như `/etc/hostname`, OAST callback), **không** payload phá hoại (xoá dữ liệu, `DROP`, fork bomb, ghi file webshell). Có danh sách chặn ở Orchestrator, không chỉ dựa vào prompt.

**Output:** `payload-set.json` gắn với testcase id.

### 3.4 Scanner Operator Agent
- Chuyển testcase → `ScanPlan` (chọn `checks`, `parameters`, `mode`, `policy`), hoặc → Intruder attack / Flow run / Matrix run / Send group.
- Chạy theo lô, tôn trọng **budget** (số request/phút, tổng request, concurrency) và scope.
- Theo dõi tiến độ, tự giảm tốc khi thấy 429/503, dừng khi lỗi tăng đột biến (tránh làm sập target).
- Gắn mọi request phát sinh với `testcase id` để truy vết.

### 3.5 Verifier / Triage Agent
Mục tiêu: **giảm false positive** — điểm yếu lớn nhất của scanner tự động.
- Với mỗi `Finding` trạng thái `suspected`:
  1. Lặp lại tối thiểu (2–3 lần) để loại nhiễu mạng/cache.
  2. **Đối chứng âm (negative control)**: payload vô hại cùng độ dài → hành vi phải khác.
  3. Kỹ thuật thứ hai độc lập (SQLi boolean xác nhận bằng time-based; XSS phản chiếu xác nhận bằng browser check `browser-xss`; SSRF xác nhận bằng OAST callback).
  4. BAC/IDOR: so sánh response giữa chủ sở hữu và người khác bằng `response-diff`, loại trường động.
- Cập nhật `Finding.status` → `verified` / `false_positive` / `needs_review` và điền `verification {method, outcome, reason}` (schema đã có sẵn).
- Đánh giá **severity theo ngữ cảnh** (CVSS 4.0 vector + giải thích), không chỉ theo loại lỗi.
- `inconclusive` → trả về Payload Analyst để thử biến thể (có giới hạn số vòng).

### 3.6 Report Writer Agent
- Gom finding `verified` (+ tuỳ chọn `needs_review` ở phụ lục), loại trùng theo `fingerprint`.
- Mỗi finding: tiêu đề, mức độ + CVSS vector, endpoint, **bước tái hiện** (raw request/response rút gọn từ `evidenceIds`), lệnh cURL, tác động nghiệp vụ, khuyến nghị sửa cụ thể theo framework phát hiện được, tham chiếu CWE/OWASP.
- Phần tổng quan: phạm vi, thời gian, testcase đã chạy / đạt / lỗi, **coverage matrix** (endpoint × nhóm test), những gì *chưa* kiểm.
- Xuất: Markdown, HTML, PDF, JSON (SARIF/DefectDojo) ; template theo kiểu pentest report hoặc bug bounty report.
- **Che dữ liệu nhạy cảm** (token, cookie, mật khẩu, PII) trước khi đưa vào báo cáo — dùng chung bộ `secret_rules`.

## 4. Cổng duyệt & an toàn (bắt buộc)

| Mức tự động | Agent được làm gì không cần hỏi |
|---|---|
| **Assist** (mặc định) | Đọc history, lập plan, sinh payload. Mọi lần gửi request → card `propose_*` như hiện tại. |
| **Semi-auto** | Tự chạy check **passive** và testcase `risk: read-only` trong scope + budget; `state-changing` vẫn hỏi. |
| **Auto (lab)** | Chạy cả state-changing, nhưng chỉ khi target là host được đánh dấu lab/staging trong engagement. `destructive` luôn bị chặn. |

Ràng buộc cứng do **Orchestrator (code)** thực thi, không phụ thuộc prompt:
- Scope allowlist; ngoài scope → từ chối ở tầng sender.
- Budget request + rate limit + kill switch toàn cục (nút **Stop all agents**).
- AI **không bao giờ thấy** giá trị mật khẩu/credential, chỉ thấy tên profile (giữ nguyên chính sách hiện có); API key không trả về đầy đủ.
- Nội dung response từ target là **dữ liệu không tin cậy**: bọc/đánh dấu khi đưa vào prompt, agent không làm theo chỉ dẫn nằm trong response (chống prompt injection từ target).
- Audit log bất biến: agent nào, testcase nào, request nào, ai duyệt.
- Không có tính năng vượt CAPTCHA, không payload phá hoại, không tấn công DoS.

## 5. Mô hình dữ liệu (lưu theo workspace)

```
~/.slurp/workspaces/<ws>/engagement/
  engagement.json      # scope, RoE, mức tự động, budget, model profile
  app-model.json       # Recon
  test-plan.json       # Planner (testcase + trạng thái: todo/running/pass/fail/blocked)
  payloads/TC-xxx.json # Payload Analyst
  runs/<run-id>.json   # liên kết tới ScanRun/Intruder/Flow có sẵn
  findings → dùng lại kho finding của Scan, thêm trường testcaseId, cvss
  reports/<date>.md|html|json
  audit.log
```

## 6. Giao diện

- Tab mới **Agents** (hoặc chế độ "Engagement" trong AI Chat):
  - Thanh tiến trình 6 bước, mỗi bước xem/sửa artifact.
  - **Test Plan board** (Todo / Running / Verified / False positive / Blocked).
  - Hàng chờ duyệt: các card `propose_*` gom lại, duyệt từng cái hoặc theo lô.
  - Bảng chi phí: token đã dùng, số request đã gửi / budget.
- Từ một request bất kỳ: chuột phải → **"Plan tests for this endpoint"** (chạy pipeline thu nhỏ cho 1 endpoint).

## 7. Lộ trình đề xuất

| Giai đoạn | Nội dung | Giá trị |
|---|---|---|
| **P1 – Plan & Report** (rủi ro thấp, không gửi request mới) | Recon + Planner + Report Writer trên dữ liệu đã có; xuất report Markdown/HTML từ finding hiện có | Có ngay test plan + báo cáo đẹp |
| **P2 – Verifier** | Triage finding `suspected` bằng tool sẵn có (replay, diff, OAST, browser check), cập nhật `verification` | Giảm false positive rõ rệt |
| **P3 – Payload Analyst** | Phân tích ngữ cảnh + sinh payload set cho Intruder/Replay/Send group | Test sâu theo ngữ cảnh |
| **P4 – Orchestrator đầy đủ** | Semi-auto, budget, resume, board UI, vòng feedback Verify → Payload | Chạy cả engagement |
| **P5 – MCP** | Lộ các bước agent qua MCP để agent bên ngoài dùng cùng pipeline | Tích hợp Claude Code / CI |

## 8. Đo chất lượng

- Bộ **benchmark lab local** (giống app race coupon đã dựng): mỗi lab có lỗi đã biết → đo recall, precision, số request, token.
- Theo dõi tỉ lệ finding bị người dùng đổi `verified → false_positive` để tinh chỉnh prompt/oracle.

## 9. Quyết định

1. Orchestrator chạy ở **backend Rust** (`crates/web-server/src/agents.rs`): job nền, mỗi workspace một job, có Stop.
2. **Model theo từng agent**: Settings → AI → AI Agents (Recon, Planner, Verifier, Payload analyst, Report writer); để trống thì dùng provider mặc định.
3. Báo cáo theo **chuẩn HackerOne**: Title, Asset, Weakness (CWE), Severity (CVSS 3.1 do Slurp tự tính từ vector), rồi Summary / Steps To Reproduce / Supporting Material/References / Impact (+ Remediation).
4. Tính năng thuộc bản **public**.

## 10. Trạng thái P1 (đã làm)

- Tab **AI Agents** (`/agents`): ghi chú phạm vi, danh sách host, 3 bước Recon → Plan → Report, thanh tiến trình + log + Stop.
- **Recon**: gom tối đa 1.500 request gần nhất (trong Scope hoặc host đã chọn, bỏ file tĩnh) thành tối đa 250 endpoint theo path template; chỉ gửi *tên* tham số/khóa/cookie cho AI, không gửi giá trị.
- **Planner**: tối đa 40 testcase, kiểm tra lại endpoint ID và check ID; mỗi testcase có trạng thái, ghi chú và nút mở request mẫu sang Replay (không tự gửi).
- **Report writer**: tối đa 10 finding mỗi lần; evidence được che (Authorization, Cookie/Set-Cookie, API key, JWT, token dài, khóa JSON nhạy cảm) trước khi gửi AI và trước khi đưa vào báo cáo; có Copy, tải `.md`, sửa tay.
- API: `GET/PUT /api/workspaces/:id/agents`, `POST /api/workspaces/:id/agents/run` (`recon` | `plan` | `pipeline` | `report`), `POST /api/workspaces/:id/agents/cancel`, `PUT /api/settings/ai-agents/:agent`.
- Chưa có: đưa tài liệu agent vào export workspace.

## 11. Trạng thái P2 – Verifier (đã làm)

- Tab **Findings & verify**: mỗi finding có nút **Verify** / **Payloads**, nhãn kết luận (Verified / False positive / Needs review + độ tin cậy) và chi tiết từng vòng.
- Vòng lặp: tối đa **3 vòng × 5 thí nghiệm**, tổng tối đa **15 request**. Vòng 1 luôn có thêm "Replay the original request" làm mốc.
- AI chỉ thấy request đã che; nó đề xuất *thay đổi* (`query`, `path`, `json` pointer, `form`, `header`, `cookie`), `profile` (tên auth profile hoặc `@anonymous`), `repeat` 1–3, `match`, `{{oast}}`. Slurp áp lên request thật (`agents/request_edit.rs`), host/scheme/port không bao giờ đổi. Không được đổi các header như Host.
- An toàn:
  - giá trị phá hoại, reverse shell, tải từ internet, hoặc delay > 10 s bị chặn trước khi hỏi;
  - host phải nằm trong danh sách Hosts/Scope;
  - mỗi vòng **chờ người dùng duyệt** (thẻ "Approve requests" liệt kê method, URL, thay đổi; cảnh báo với method ghi dữ liệu);
  - tùy chọn **Auto-approve: Read-only** chỉ tự duyệt khi mọi request là GET/HEAD/OPTIONS;
  - quá 30 phút không duyệt thì coi như từ chối.
- Kết quả đo: status, thời gian, kích thước, độ giống với mốc, có/không `match`, trích đoạn response đã che, callback OAST (chờ tối đa 10 s).
- Report writer dùng kết luận của Verifier thay cho `verification` của scanner.
- API: `run` stage `verify` (đúng 1 finding), `POST /api/workspaces/:id/agents/approve {approve}`; trạng thái job thêm `waiting` + `pending`.

## 12. Trạng thái P3 – Payload Analyst (đã làm)

- Nguồn: testcase có request mẫu (**Generate payloads** trong Test plan) hoặc finding (**Payloads** trong Findings & verify).
- Slurp tự liệt kê insertion point (path, query, JSON, form, header, cookie), đoán kiểu giá trị (int, uuid, email, url, jwt, base64, base64-json, json…), ngữ cảnh phản chiếu trong response đã lưu (json, html-text, html-attribute, js-string…) và dấu hiệu WAF. Giá trị nhạy cảm bị che trước khi gửi AI.
- AI trả về tối đa **8 set × 30 payload**, mỗi set gắn với 1 point có thật, kỹ thuật (`intruder` | `replay` | `send-group`), encoding và **oracle** (status / contains / absent / time / diff / oast / count). Set gắn với point không có thật bị bỏ. Payload nguy hiểm bị lọc và đếm ("N unsafe payloads removed").
- Tab **Payloads**:
  - **Send to Intruder**: đánh dấu §…§ đúng vị trí, nạp danh sách, encoding và match text;
  - **Open in Replay**: tối đa 10 tab;
  - **Create send group**: N tab giống nhau, gom thành send group cho race condition;
  - **Copy**.
  - `{{oast}}` được thay bằng URL OAST mới khi nạp.
  - Payload Analyst không tự gửi request nào.

**Kiểm thử end-to-end** (app shop local + LLM giả):

- Verifier gửi đúng 5 request sau khi duyệt, áp đúng token/cookie của profile `bob`, bỏ credential cho `@anonymous`, chặn `DROP TABLE`, kết luận verified.
- Reject thì 0 request được gửi.
- Không có token/cookie thật nào trong prompt gửi AI hoặc trong tài liệu agent.

## 13. Tuỳ chỉnh agent và chạy từ AI Chat (đã làm)

**Agent có sẵn** (Recon, Planner, Verifier, Payload analyst, Report writer):
- chọn provider/model riêng;
- thêm **hướng dẫn riêng** (tối đa 8.000 ký tự), được nối vào cuối system prompt trong `<tester-instructions>`; nó không ghi đè scope, quy tắc an toàn hay định dạng trả lời;
- không xoá được; "Delete" trên API chỉ reset về mặc định.

**Agent tự tạo** (tối đa 30, lưu trong cài đặt AI nên dùng chung cho mọi workspace):
- gồm tên, mô tả, hướng dẫn (bắt buộc), model;
- **đầu vào** (đều đã che secret): Application model / Test plan / 1 testcase (kèm request mẫu nếu có) / 1 finding;
- **đầu ra**:
  - **Markdown note**: lưu ở `outputs`, tối đa 50, xem/copy/tải `.md`/xoá;
  - **Testcases**: thêm vào cuối plan, đánh số tiếp, gắn nhãn "by <agent>";
  - **Payload sets**: chỉ khi đầu vào là testcase hoặc finding; lưu cạnh các set của Payload analyst, id `<agent>:<target>`.
- Agent tự tạo không bao giờ gửi request.

**Chỗ quản lý:**
- Settings → AI → AI Agents: model, Customize, Delete, New agent;
- AI Agents → tab **Custom agents**: New agent, sửa/xoá, chọn testcase/finding rồi Run, Customize agent có sẵn, danh sách Documents.

**AI Chat** có các tool:
- `list_agents`
- `run_agent` (chờ tối đa 90 s)
- `get_agent_job`
- `get_agent_results` (model / plan / verifications / payloads / outputs / reports)
- `propose_agent_approval`: thẻ duyệt request của Verifier ngay trong chat
- `save_custom_agent` (tạo/sửa agent, sửa hướng dẫn agent có sẵn). Xoá agent chỉ làm trong UI.

**API:**
- `POST /api/settings/ai-agents`
- `PUT|DELETE /api/settings/ai-agents/:agent`
- `run` stage `custom` với `agent` (+ `testcase` hoặc `findings`)

## 14. Workflow do người dùng tự dựng (đã làm)

Trang AI Agents không còn các phase cố định (Recon → Plan → Report). Thay vào đó là **Workflow**:

- Người dùng tự thêm, đổi tên, xoá, sắp xếp **phase** và **step** (tối đa 12 phase, 40 step).
- Mỗi step chọn một agent bất kỳ: built-in (recon, planner, verifier, payloads, reporter) hoặc agent tự tạo. Có thể tạo agent mới ngay trong step ("+ New agent…").
- Step đọc testcase hoặc finding có **target**: lọc theo status, priority/severity, danh sách id, giới hạn 1–20 và "bỏ qua mục agent này đã làm". Target được chọn lúc step chạy, nên step sau thấy kết quả của step trước.
- Chạy cả workflow, một phase hoặc một step (kể cả step đang tắt). Các step chạy tuần tự, dừng ở step lỗi. Verifier vẫn hỏi duyệt request như trước.
- Trạng thái lần chạy gần nhất của từng step lưu trong `stepStatus`. Workflow mặc định giống bố cục cũ; nút "Template" khôi phục nó.
- Backend: `agents/workflow.rs` (kiểm tra hợp lệ, chọn target, chạy). API: `PUT /api/workspaces/:id/agents {workflow}`, `POST …/agents/run {stage:"workflow", phase?, step?}`.
- AI Chat: `get_workflow`, `save_workflow`, `run_workflow`.
