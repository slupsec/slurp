import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ChatMarkdown } from "@/components/chat-markdown";

const reply = `phải lỗi SQL.

### 3. Comparator chỉ mask đúng một chỗ reflection

Summary ghi: *"Only the selected HTML input value"*. Finding \`reflection\` xác nhận **500 lặp lại được** trong khi \`sort\` **không** bị gắn cờ.

---

## Hai nhóm còn lại

- **\`auth-access\` (medium)** — cũng gần như chắc chắn false positive
- **\`reflection\`** (info, confirmed)
  - nested item

1. Dùng baseline
2. Gửi lại

| Check | Status |
|---|---|
| \`sql-boolean\` | passed |

> Ghi chú **quan trọng**

\`\`\`http
GET /products?q=&sort=' HTTP/1.1
Host: 127.0.0.1:8088
\`\`\`

[docs](https://example.com/a) [bad](javascript:alert(1)) <img src=x onerror=alert(1)>`;

describe("ChatMarkdown", () => {
  it("renders headings, emphasis, code, rules, lists, tables, quotes and code blocks", () => {
    const { container } = render(<ChatMarkdown text={reply} />);
    expect(screen.getByRole("heading", { level: 3 }).textContent).toBe("3. Comparator chỉ mask đúng một chỗ reflection");
    expect(screen.getByRole("heading", { level: 2 }).textContent).toBe("Hai nhóm còn lại");
    expect([...container.querySelectorAll("strong")].map((e) => e.textContent)).toContain("500 lặp lại được");
    expect(container.querySelector("em")?.textContent).toBe('"Only the selected HTML input value"');
    expect([...container.querySelectorAll("p code, li code")].map((e) => e.textContent)).toEqual(
      expect.arrayContaining(["reflection", "sort", "auth-access"]),
    );
    expect(container.querySelector("hr")).not.toBeNull();
    expect(container.querySelectorAll("ul").length).toBe(2);
    expect(container.querySelectorAll("ol > li").length).toBe(2);
    expect(container.querySelector("td")?.textContent).toBe("sql-boolean");
    expect(container.querySelector("blockquote strong")?.textContent).toBe("quan trọng");
    expect(container.querySelector("pre")?.textContent).toContain("sort=' HTTP/1.1\nHost: 127.0.0.1:8088");
    expect(container.textContent).not.toMatch(/###|\*\*|^---$/m);
  });

  it("never turns reply text into live HTML or unsafe links", () => {
    const { container } = render(<ChatMarkdown text={reply} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain("<img src=x onerror=alert(1)>");
    const links = [...container.querySelectorAll("a")];
    expect(links.map((a) => a.getAttribute("href"))).toEqual(["https://example.com/a"]);
    expect(links[0]?.getAttribute("rel")).toContain("noopener");
  });
});
