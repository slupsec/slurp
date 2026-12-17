import { describe, expect, it } from "vitest";
import { applyAtPoint, withOast } from "@/lib/payload-apply";

const base = {
  method: "POST",
  url: "https://shop.test/api/orders/7?coupon=SAVE&x=1#frag",
  headers: { Cookie: "sid=abc; theme=dark", "X-Trace": "1" },
  body: '{"amount":100,"user":{"id":5,"email":"a@b.test"}}',
};

describe("applyAtPoint", () => {
  it("sets values at every kind of point", () => {
    expect(applyAtPoint(base, { location: "query", name: "coupon" }, "A&B").url).toBe(
      "https://shop.test/api/orders/7?coupon=A%26B&x=1#frag",
    );
    expect(applyAtPoint(base, { location: "path", name: "3" }, "8").url).toBe(
      "https://shop.test/api/orders/8?coupon=SAVE&x=1#frag",
    );
    expect(
      JSON.parse(applyAtPoint(base, { location: "json", name: "/user/id" }, "6").body).user.id,
    ).toBe(6);
    expect(
      JSON.parse(applyAtPoint(base, { location: "json", name: "/user/id" }, "6'").body).user.id,
    ).toBe("6'");
    expect(applyAtPoint(base, { location: "cookie", name: "theme" }, "x").headers["Cookie"]).toBe(
      "sid=abc; theme=x",
    );
    expect(
      applyAtPoint(base, { location: "header", name: "x-trace" }, "2").headers["X-Trace"],
    ).toBe("2");
    const form = { ...base, body: "a=1&b=2" };
    expect(applyAtPoint(form, { location: "form", name: "b" }, "x y").body).toBe("a=1&b=x%20y");
    expect(base.headers["Cookie"]).toBe("sid=abc; theme=dark");
  });

  it("marks the point for Intruder", () => {
    expect(applyAtPoint(base, { location: "query", name: "coupon" }, "", true).url).toBe(
      "https://shop.test/api/orders/7?coupon=§SAVE§&x=1#frag",
    );
    expect(applyAtPoint(base, { location: "path", name: "3" }, "", true).url).toContain(
      "/orders/§7§?",
    );
    expect(applyAtPoint(base, { location: "json", name: "/user/email" }, "", true).body).toContain(
      '"email":"§a@b.test§"',
    );
    expect(applyAtPoint(base, { location: "json", name: "/amount" }, "", true).body).toContain(
      '"amount":§100§',
    );
    expect(
      applyAtPoint(base, { location: "cookie", name: "sid" }, "", true).headers["Cookie"],
    ).toBe("sid=§abc§; theme=dark");
    expect(() => applyAtPoint(base, { location: "path", name: "9" }, "x")).toThrow();
  });

  it("puts the OAST URL in place", () => {
    expect(
      withOast("http://{{oast}}/x".replace("http://", ""), "https://o.test/slurp-oast/1"),
    ).toBe("https://o.test/slurp-oast/1/x");
  });
});
