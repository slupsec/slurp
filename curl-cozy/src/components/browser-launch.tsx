import { useState } from "react";
import { Globe } from "lucide-react";
import { toast } from "sonner";
import { authorizedFetch } from "@/lib/api-auth";
import { API_BASE } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

type Opened = { browser: string; proxy: string; url: string };

async function openProxiedBrowser(url?: string): Promise<Opened> {
  const response = await authorizedFetch(`${API_BASE}/api/browser/open`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(url ? { url } : {}),
  });
  const body = (await response.json().catch(() => ({}))) as Partial<Opened> & { error?: string };
  if (!response.ok) throw new Error(body.error || "Could not open the browser");
  return body as Opened;
}

async function launch(url?: string) {
  try {
    const opened = await openProxiedBrowser(url);
    toast.success(`${opened.browser} opened through Slurp (${opened.proxy})`);
  } catch (error) {
    toast.error(error instanceof Error ? error.message : "Could not open the browser");
  }
}

export function OpenBrowserButton({ compact = false }: { compact?: boolean }) {
  const [busy, setBusy] = useState(false);
  return (
    <Button
      variant="outline"
      size="sm"
      title="Open a browser that sends its traffic through Slurp"
      aria-label="Open browser"
      disabled={busy}
      onClick={async () => {
        setBusy(true);
        await launch();
        setBusy(false);
      }}
    >
      <Globe className="size-4" />
      <span className={compact ? "hidden sm:inline" : undefined}>Open browser</span>
    </Button>
  );
}

export function BrowserSettings() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <section className="mt-8 space-y-3 border-b border-border pb-6" aria-label="Slurp browser">
      <h2 className="text-sm font-medium">Slurp browser</h2>
      <p className="text-xs leading-5 text-muted-foreground">
        Opens Chrome, Chromium, Edge or Brave with its own profile, proxied through this Slurp
        listener. It trusts the Slurp CA for its own traffic only, so nothing is added to your
        system or browser certificate store. Logins and extensions in this profile are kept between
        launches. Localhost is captured too.
      </p>
      <form
        className="flex max-w-xl gap-2"
        onSubmit={async (event) => {
          event.preventDefault();
          setBusy(true);
          await launch(url.trim() || undefined);
          setBusy(false);
        }}
      >
        <Input
          aria-label="Start page"
          placeholder="https://example.com (optional)"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
        />
        <Button type="submit" variant="outline" size="sm" disabled={busy}>
          <Globe className="size-4" />
          Open browser
        </Button>
      </form>
      <p className="text-xs leading-5 text-muted-foreground">
        Set <code>SLURP_BROWSER_PATH</code> to use another Chromium-based browser. Firefox is not
        supported: point it at the proxy manually and import the CA certificate into its own store.
      </p>
    </section>
  );
}
