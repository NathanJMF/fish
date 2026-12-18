---
name: fish
description: Drive Fish's headless Keeper-native Agent Browser Runtime via MCP tools or the ultra-low-token `fish` CLI (and Owner Plane admin CLI), including zero-leak Keeper `mint_secret_ref` (--consumer fish) -> `browser_fill_secret` logins, LAN self-signed TLS approval, adblock enforcement, and remote human takeover via Fishtank Global View.
---

# Fish Agent Browser Skill

Use **Fish** (`fish` CLI / `fish mcp`) whenever you need a live, headless, Keeper-native browser session monitored by **Fishtank** (the Owner Global View desktop dashboard) — especially for LAN routers and internal web UIs with self-signed TLS certificates, Keeper-backed zero-leak logins, network-layer ad/malware protection, or flows that require seamless remote human takeover (CAPTCHA, MFA, TLS certificate pinning, HTTP 401 auth, payments).

## 1. Dual-Plane Architecture & Authentication

Fish strictly isolates **Agent Plane** automation from **Owner Plane** administration:

### Agent Plane (Browser Automation & MCP)
- **Endpoint:** Loopback-only HTTP by default (`http://127.0.0.1:17420`). Every HTTP and MCP request requires `Authorization: Bearer ftk_<64-hex>` (query parameters such as `?token=` are always rejected).
- **Environment variables:**
  - `FISH_URL` — Agent Plane base URL (default: `http://127.0.0.1:17420`)
  - `FISH_TOKEN` — Per-agent bearer token (`ftk_...`, fallback: owner-only `~/.fish/token`, e.g. `/home/user/.fish/token` or `C:\Users\user\.fish\token`)
- **MCP clients (stdio bridge):** run `fish mcp` (forwards newline-delimited JSON-RPC over `stdin`/`stdout` to `POST ${FISH_URL}/mcp` with Bearer auth, allowing many concurrent agents to share one Fish daemon cleanly).
- **Streamable HTTP MCP:** `POST ${FISH_URL}/mcp` with `Content-Type: application/json` and `Authorization: Bearer ${FISH_TOKEN}`.
- **Session isolation:** Each agent token can only inspect and drive sessions it created. Owner-created sessions (`ownerOnly: true`) are strictly invisible to agent tokens unless explicitly opened with `shareWithAgents: true`.

### Owner Plane (Node Administration & Fishtank Global View)
- **Endpoint:** Mandatory TLS 1.3 HTTPS/WSS (`https://127.0.0.1:17421` by default). Every Owner HTTP request requires `X-Fish-Protocol: 1` and `Authorization: Bearer fown_<64-hex>` (or Owner Client CA mTLS). Cross-plane tokens (`ftk_` on Owner Plane or `fown_` on Agent Plane) are always rejected.
- **Environment variables (for `fish` admin subcommands):**
  - `FISH_OWNER_URL` — Owner Plane HTTPS URL (default: `https://127.0.0.1:17421`)
  - `FISH_OWNER_TOKEN` — Owner bearer token (`fown_...`, fallback: owner-only `~/.fish/owner-token`)
  - `FISH_OWNER_CA_CERT` — Optional path to Fish Server CA PEM certificate
  - `FISH_OWNER_CERT_SHA256` — Optional 64-hex leaf certificate SHA-256 pin (auto-detected from `~/.fish/runtime.json` when connecting to local loopback `https://127.0.0.1:17421`)

## 2. Core Browser Loop (Low-Token ARIA Refs)

1. Open a session: `browser_open` (returns `session.sessionId`, `ariaEpoch`, `controlEpoch`).
2. Navigate: `browser_navigate` (allowed schemes ONLY: `http:`, `https:`, `about:blank`).
3. Snapshot the page: `browser_snapshot` (returns compact YAML ARIA tree with `@e1` / `@f1e4` refs and `ariaEpoch`). Prefer `interactiveOnly: true` on large pages.
4. Act using refs + `epoch`: `browser_click`, `browser_type`, `browser_select`, `browser_press`, `browser_scroll`, `browser_wait`, `browser_handle_dialog`, `browser_upload_file`.
   - Always pass the latest `ariaEpoch` as `epoch` to prevent acting on stale elements after navigation, pause/resume, or human handback.
   - If a tool returns `stale_ref`, call `browser_snapshot` again and retry with the new ref and `ariaEpoch`.
5. Inspect visually only when needed: `browser_screenshot` (`annotated: true` adds Set-of-Mark badges in Main Process; secret inputs are always redacted).
6. Close when finished: `browser_close` (detaches debugger, clears storage/auth cache, and zeroizes session redactors and frame caches).

### Compact MCP Tools (21)

| Category | Tools |
| --- | --- |
| Lifecycle | `browser_open`, `browser_list`, `browser_close` |
| Multi-Tab | `browser_tabs`, `browser_tab_new`, `browser_tab_switch`, `browser_tab_close` |
| Navigation & Wait | `browser_navigate`, `browser_wait`, `browser_handle_dialog` |
| Observation | `browser_snapshot`, `browser_screenshot`, `browser_evaluate` |
| Interaction | `browser_click`, `browser_type`, `browser_select`, `browser_press`, `browser_scroll`, `browser_upload_file` |
| Security & Human | `browser_fill_secret`, `browser_ask_human` |

> **Note:** Six specialized tools (`browser_select`, `browser_scroll`, `browser_wait`, `browser_evaluate`, `browser_handle_dialog`, `browser_upload_file`) are intentionally MCP-only and not exposed as standalone CLI subcommands. All existing tools (`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_fill_secret`, etc.) automatically target the session's current `activeTabId`.

### Multi-Tab & Popup Semantics
- Each session supports up to **12 open tabs** (and up to **48 total tabs** across the runtime) sharing the same isolated RAM-only Electron partition (cookies, auth, TLS pins, and `@fish/adblock` rules).
- Page popups (`window.open` / `target="_blank"`) open as managed tabs inside the same session (respecting `background-tab` disposition), inherit session-wide `secretTainted` state, and are pre-filtered by `@fish/adblock` `evaluatePopup` + URL scheme allowlists.
- `browser_tabs` is read-only and lock-free. `browser_tab_new` enforces `allowLanTargets` scope before dispatch and maps malware blocks to `adblock_malware_blocked`.
- Switching or closing the active tab advances the session-wide monotonic `ariaEpoch` and invalidates stale `@e1` refs from the previous tab; always run `browser_snapshot` after switching tabs.
- Closing the last remaining tab automatically replaces it with a fresh `about:blank` tab (exempt from tab caps) so the session and any active Fishtank takeover stay alive.

### Live Agent Cursor & Click Telemetry (`v0.3.1` / `pointer.v1`)
- Fish v0.3.1 advertises Owner Protocol `v1.2` and the `pointer.v1` capability in `GET /api/v1/owner/info` and Owner WebSocket `welcome`.
- Agent-driven actions (`click`, `dblclick`, `hover`, `move`, `fill`, `fill_secret`, `type`, `select`, `scroll`) broadcast lightweight out-of-band `agent.pointer` WebSocket events (`sessionId`, `tabId`, viewport-clamped `(x, y)`, `viewportWidth`, `viewportHeight`, `action`, optional clipped `box`, `ts`) strictly to subscribed Owner WS viewers with zero target-page DOM injection.
- **Zero-leak & takeover isolation:** `agent.pointer` payloads never include typed text, form values, selected options, `secretRef` tokens, or element labels; events are never emitted during `human_control`, `paused`, or active `privacy.mask`, and newly subscribed viewers replay only a fresh active pointer (5-second TTL).

### `fish` CLI Cheat Sheet

#### Agent Plane Browser Commands
```bash
fish open https://example.com --label docs
fish list
fish tabs sess_1 [--json]
fish tab-new sess_1 https://example.org [--no-activate] [--json]
fish tab-switch sess_1 tab_abc123 [--json]
fish tab-close sess_1 tab_abc123 [--json]
fish navigate sess_1 https://router.example.local     # alias: fish goto
fish snapshot sess_1 --interactive                    # alias: fish snap
fish click sess_1 @e4 --epoch 2
fish type sess_1 @e2 "hello" --clear --submit --epoch 2
fish press sess_1 Enter --ref @e2 --epoch 3
fish screenshot sess_1 --annotated --out ./page.png
fish fill-secret sess_1 @e1 kpref_<64-hex> --submit-ref @e2 --field password --epoch 3
fish ask-human sess_1 "Complete MFA prompt in Fishtank Global View" --reason mfa
fish close sess_1
fish mcp
```

#### Owner Plane Admin Commands
```bash
fish status [--json]
fish node info [--json]
fish token list [--json]
fish token create --kind agent --label ci-worker --allow-keeper-fill --allow-lan-targets [--allow-file-upload] [--json]
fish token create --kind owner --label dashboard-workstation [--json]
fish token revoke <tokenId> [--json]
fish adblock stats [--json]
fish adblock enable
fish adblock disable
fish adblock bypass docs.example.com .internal.example.org
fish session pause sess_1 --reason "Manual inspection"
fish session resume sess_1
fish session tabs sess_1 [--json]
fish tls pins [--json]
fish tls revoke https://10.10.0.1
```

Pass `--json` before or after any subcommand for raw JSON output.

## 3. Zero-Leak Two-Step Keeper Login (Example Router UI)

Never ask the operator for a raw password in chat and never type secrets with `browser_type`. Use Keeper Tier 3 single-use opaque `secretRef` tokens (`kpref_<64-hex>`) bound to the exact page origin and consumer `fish`.

> **Security invariant:** Calling `browser_fill_secret` permanently sets `secretTainted: true` on the session (and any child popups) for its entire lifetime. `browser_evaluate` is hard-blocked afterwards, screenshots and live Fishtank screencasts mask all password/tainted inputs (`data-fish-masked="1"`), and snapshots redact secret values as `[REDACTED:keeper]`. Agent tokens default to `allowKeeperFill: false` unless explicitly granted.

### Step-by-Step: Logging into `https://192.0.2.10` (`router.example.local`)

1. **Open the LAN router UI** (requires token scope `allowLanTargets: true`):
   ```json
   { "name": "browser_open", "arguments": { "url": "https://192.0.2.10", "label": "example-router" } }
   ```
   - If the router serves a self-signed certificate not yet pinned (and its resolved IP is outside `trustedLanCidrs`), the session enters `needs_human` with `needsHumanReason: "tls_pin"`. Call `browser_ask_human` (or wait for the operator to approve the fingerprint in Fishtank's `TlsPinDialog`), then continue.
2. **Capture the login snapshot** to locate the password field and submit button:
   ```json
   { "name": "browser_snapshot", "arguments": { "sessionId": "sess_1", "interactiveOnly": true } }
   ```
   Example output:
   ```yaml
   - document "Example Router":
     - textbox "Local Password" [ref=@e1]
     - button "LOG IN" [ref=@e2]
   ```
3. **Mint a single-use opaque `secretRef` from Keeper** (scoped to the exact origin `https://192.0.2.10` and consumer `--consumer fish`):
   - Call Keeper's `mint_secret_ref` with `consumer: "fish"`, `origin: "https://192.0.2.10"`, `field: "password"` (or via CLI: `keeper mint-secret-ref --consumer fish --origin https://192.0.2.10 --field password ...`).
   - Keeper returns an opaque token `kpref_<64-hex>` — the agent never sees the secret value.
   - *(Migration note: `FISH_KEEPER_CONSUMER_ID` defaults to `fish` on Fish daemons.)*
4. **Inject & submit via `browser_fill_secret`** (requires token scope `allowKeeperFill: true`):
   ```json
   {
     "name": "browser_fill_secret",
     "arguments": {
       "sessionId": "sess_1",
       "ref": "@e1",
       "secretRef": "kpref_<64-lowercase-hex>",
       "epoch": 2,
       "submitRef": "@e2",
       "expectedField": "password"
     }
   }
   ```
   Fish acquires a non-preemptible `keeper_fill` lock, pauses screencast delivery (`privacy.mask`), redeems `secretRef` over Keeper's local owner-only Consumer Pipe (`consumer_id: "fish"`), verifies the target subframe origin and `<input type="password">` element, injects the secret in-process via CDP `Input.insertText`, marks `secretTainted: true`, and clicks `@e2`.
5. **Re-snapshot the authenticated dashboard** (`browser_snapshot`) using the incremented `ariaEpoch`.

## 4. Session States, Error Semantics & Owner Takeover

### `paused` / `session_paused` (HTTP `409`, `retryable: true`)
- A session enters `paused` when an owner runs `fish session pause <sessionId>`, pauses the tile in Fishtank Global View, or when a remote takeover WebSocket disconnects and its 45-second reconnect grace timer expires (fail-closed pause).
- While `paused`, agent mutating/navigation tools and new `browser_ask_human` calls return `session_paused` (`retryable: true`). `browser_list` and `browser_close` remain allowed, and any already-parked `browser_ask_human` waiters stay waiting.
- Once the owner runs `fish session resume <sessionId>` (or completes a Fishtank takeover and clicks **Hand Back**), `controlEpoch` and `ariaEpoch` increment and the session returns to `idle`. Always re-run `browser_snapshot` before acting again.

### `keeper_fill` / `keeper_fill_active` (HTTP `409`, `retryable: true`)
- While `browser_fill_secret` is actively redeeming and injecting a secret, the session lock is held `nonPreemptible` in state `keeper_fill`.
- Concurrent `browser_ask_human`, owner `POST /pause`, and remote `takeover.acquire` requests fail fast with `keeper_fill_active` (`retryable: true`) rather than interrupting secret injection mid-flight. Retry once the fill finishes.

### `adblock_malware_blocked`
- Fish includes a native network-layer dual-engine blocker (`@fish/adblock`) enforcing a built-in malware/phishing ruleset across main-frame navigations and all subresources, plus an ads/trackers ruleset on non-main-frame subresources.
- If `browser_navigate` (or a popup) targets a known malware domain, Fish cancels the request at Stage 3 and returns `adblock_malware_blocked`.
- Agents cannot disable or bypass malware blocking. Standard `fish adblock bypass <domain>` only bypasses the ads/trackers engine for subresources; malware overrides require an explicit owner-local `allowMalwareDomains` entry in `~/.fish/config.json`.

### Human Takeover & Fishtank Global View (`browser_ask_human`)
When encountering a CAPTCHA, hardware/SMS MFA, untrusted LAN TLS certificate (`tls_pin`), HTTP 401 dialog (`auth_401`), or payment confirmation, hand control to the human operator rather than guessing or looping:

```json
{
  "name": "browser_ask_human",
  "arguments": {
    "sessionId": "sess_1",
    "reason": "mfa",
    "message": "Enter the 6-digit authenticator code in Fishtank Global View and click Hand Back when on the dashboard.",
    "timeoutMs": 300000
  }
}
```

- While the operator holds interactive control in **Fishtank Global View** (`human_control`), agent mutations return `human_control_active` (`retryable: true`).
- When the operator clicks **Hand Back**, `controlEpoch` and `ariaEpoch` increment and `browser_ask_human` resolves with `{ resolved: true, humanNote, url, title, ariaEpoch, controlEpoch }`.
- Always run a fresh `browser_snapshot` after handback before clicking or typing.

### LAN Self-Signed TLS Approval & `trustedLanCidrs`
- Public HTTPS sites always require standard CA trust (self-signed public certs are never prompt-bypassable).
- For private RFC1918 LAN targets (`allowLanTargets: true`), operators can either:
  1. Approve individual self-signed leaf SHA-256 pins interactively in Fishtank's `TlsPinDialog` (session or persistent up to 30 days; inspect/revoke via `fish tls pins` and `fish tls revoke <origin>`), or
  2. Configure canonical RFC1918 subnets via `FISH_TRUSTED_LAN_CIDRS` or `trustedLanCidrs` in `~/.fish/config.json` (e.g. `["10.10.0.0/24"]`).
