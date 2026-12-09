import { describe, expect, it } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { decodeSelection } from "@/lib/selection-decode";
import { SelectionDecoderPanel } from "@/components/selection-decoder";

const b64url = (value: string) =>
  btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

describe("decodeSelection", () => {
  it("decodes a JWT payload segment as Base64URL JSON", () => {
    const payload = b64url('{"uid":"admin","exp":1700000000}');
    const [first] = decodeSelection(payload);
    expect(first?.label).toMatch(/^Base64(URL)? → JSON$/);
    expect(JSON.parse(first!.value)).toEqual({ uid: "admin", exp: 1700000000 });
  });

  it("decodes a whole JWT with claim times", () => {
    const token = `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url('{"sub":"1","exp":1700000000}')}.sig`;
    const [jwt] = decodeSelection(`Bearer ${token}`, 1_800_000_000_000);
    expect(jwt?.label).toBe("JWT");
    expect(JSON.parse(jwt!.value).payload.sub).toBe("1");
    expect(jwt?.note).toContain("exp: 2023-11-14T22:13:20.000Z (expired");
  });

  it("URL-decodes and then decodes Base64 inside", () => {
    const decodings = decodeSelection("eyJhIjoxfQ%3D%3D");
    expect(decodings.map((d) => d.label)).toEqual(["URL decoded", "URL → Base64 → JSON"]);
    expect(decodings[0]!.value).toBe("eyJhIjoxfQ==");
  });

  it("decodes URL encoding, hex, HTML entities and unicode escapes", () => {
    expect(decodeSelection("a%20b%2Fc")[0]).toMatchObject({ label: "URL decoded", value: "a b/c" });
    expect(decodeSelection("48656c6c6f")).toContainEqual(
      expect.objectContaining({ label: "Hex", value: "Hello" }),
    );
    expect(decodeSelection("&lt;b&gt;")[0]).toMatchObject({ label: "HTML entities", value: "<b>" });
    expect(decodeSelection("\\u0041\\x42")[0]).toMatchObject({ value: "AB" });
  });

  it("ignores ordinary words and binary garbage", () => {
    expect(decodeSelection("password")).toEqual([]);
    expect(decodeSelection("Authorization")).toEqual([]);
    expect(decodeSelection("1234567890")).toEqual([]);
    expect(decodeSelection("/w==AAAA")).toEqual([]);
  });
});

describe("SelectionDecoderPanel", () => {
  const select = async (node: Node) => {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection()!;
    selection.removeAllRanges();
    selection.addRange(range);
    await act(async () => {
      fireEvent.mouseUp(document);
      await new Promise((resolve) => requestAnimationFrame(() => resolve(null)));
    });
  };

  it("opens with decodings for text selected inside the decode scope", async () => {
    render(
      <>
        <main data-decode-scope>
          <span data-testid="token">{b64url('{"uid":"admin"}')}</span>
        </main>
        <span data-testid="outside">{b64url('{"uid":"other"}')}</span>
        <SelectionDecoderPanel />
      </>,
    );
    await select(screen.getByTestId("outside"));
    expect(screen.queryByRole("complementary", { name: "Decoder" })).toBeNull();

    await select(screen.getByTestId("token"));
    const panel = screen.getByRole("complementary", { name: "Decoder" });
    expect(panel.textContent).toContain('"uid": "admin"');

    fireEvent.click(screen.getByRole("button", { name: "Close decoder" }));
    expect(screen.queryByRole("complementary", { name: "Decoder" })).toBeNull();
  });

  it("reads selections in text areas but never in password fields", async () => {
    render(
      <>
        <main data-decode-scope>
          <textarea aria-label="Raw" defaultValue="x=a%20b" />
          <input aria-label="Secret" type="password" defaultValue="a%20b" />
        </main>
        <SelectionDecoderPanel />
      </>,
    );
    const secret = screen.getByLabelText("Secret") as HTMLInputElement;
    secret.focus();
    secret.select();
    await act(async () => {
      fireEvent.mouseUp(document);
      await new Promise((resolve) => requestAnimationFrame(() => resolve(null)));
    });
    expect(screen.queryByRole("complementary", { name: "Decoder" })).toBeNull();

    const raw = screen.getByLabelText("Raw") as HTMLTextAreaElement;
    raw.focus();
    raw.setSelectionRange(2, 7);
    await act(async () => {
      fireEvent.mouseUp(document);
      await new Promise((resolve) => requestAnimationFrame(() => resolve(null)));
    });
    expect(screen.getByRole("complementary", { name: "Decoder" }).textContent).toContain("a b");
  });
});
