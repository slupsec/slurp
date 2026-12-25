[← Back to README](../README.md)

# AI in Slurp

Slurp works fully without AI. Add a provider when you want help reading traffic, planning tests or writing reports.

## AI providers

**Settings → AI providers** stores an API key and model for ChatGPT (OpenAI), Claude (Anthropic), Gemini (Google), DeepSeek and a local OpenAI-compatible server such as Ollama, LM Studio or vLLM (`http://127.0.0.1:11434/v1` by default). **Load models** lists the chat models the key can use, **Test** sends one short prompt, and **Use as default** picks the provider Slurp's AI features will call.

- Keys are kept in `~/.slurp/ai-providers.json`, readable only by your user. The UI and API only ever show the last four characters, and MCP clients cannot read them.
- Cloud providers always use their official endpoint, so a saved key cannot be sent anywhere else. Only the local server URL can be changed.
- Calls go straight to the provider, not through the Slurp proxy, so keys never appear in HTTP History.

## AI Chat

**AI Chat** in the header opens a chat panel on the right side of the window that talks to the default provider. It stays open while you move between pages and shows code blocks with a copy button. Every conversation is saved to `~/.slurp/ai-chats/` (owner-only files, kept on this machine and never part of a workspace export); the clock button lists past chats to search, reopen or delete, and **New chat** starts a fresh one. The 200 most recent chats are kept.

The AI can look at your work through read-only tools: search HTTP History and read a request and its response, list and read Replay tabs, and list Dashboard scan findings. It can create or update **Profiles** for several test accounts (for example admin, user A and user B) from requests captured while signed in as each one: Slurp copies the `Authorization`/API key/CSRF headers and cookies into the profile itself, so the AI only sees header and cookie names, never their values. If you give the AI a username and password instead, it drafts the login request as a Replay tab and shows a **Send and save profile** card; when you click it, Slurp sends the login and keeps the cookies and the token from the JSON response (`access_token`, `token`, `jwt`…) in that account's profile. A token or cookie you paste into the chat can also be saved straight into a profile. It can also **propose** a passive or active scan of a request. The proposal appears as a card, and nothing is sent until you click **Review and configure scan** and start the scan yourself. **Hide cookies and auth headers from the AI** (on by default) replaces `Authorization`, `Cookie`, `Set-Cookie`, API key and CSRF header values with their length before anything reaches the provider. Long bodies are cut to 6,000 characters.

AI Chat can also prepare Intruder attacks, Flows, GraphQL queries and WebSocket tabs, and read or change Intercept and Scope. Anything that sends traffic or deletes saved work shows a card and runs only when you click it.

## AI Agents

The **AI Agents** page runs a workflow of agents over a workspace. Each agent can use its own provider and model.

| Agent | What it does |
|---|---|
| Recon | Maps endpoints, roles and flows from captured traffic |
| Planner | Writes prioritized testcases that use Slurp's tools |
| Payload analyst | Reads insertion points and filter hints, then prepares payload sets for Intruder, Replay or a send group |
| Verifier | Re-tests a scan finding with targeted requests |
| Report writer | Drafts a report with a computed CVSS v3.1 score |

- Build your own phases and steps, add extra instructions to a built-in agent, or define custom agents.
- Only the Verifier sends requests. Each round waits for your approval, unless you let it approve read-only requests itself.
- Requests stay on the engagement's hosts, and credentials are redacted before anything reaches the AI provider.
