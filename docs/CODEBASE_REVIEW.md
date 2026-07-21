# gstack — Codebase Review (TypeScript surface)

_Date: 2026-06-30 · Scope: `browse/` server + security modules, design CLI, extension JS,
build scripts. Prompt-template prose was out of scope._

## Verdict

No directly-exploitable, high-severity hole. The security architecture is genuinely
well-built: default-deny CDP allowlist, constant-time root-token compare, the dual-listener
local/tunnel separation, and layered content-security sanitization. The findings below are
hardening gaps — several are "one refactor away" from becoming real because tunnel safety
leans on check *ordering* rather than a fail-closed primitive. The Unicode surrogate
sanitization wiring and the WebSocket `Sec-WebSocket-Protocol` echo were verified correct.

---

## Medium

### G1 — Tunnel pair-agents get `admin` scope by default, and `eval` is on the tunnel allowlist
- **Status:** CONFIRMED
- **Location:** `browse/src/server.ts:1644-1646,281`, `browse/src/read-commands.ts:190-199`

`/pair` defaults setup-key scopes to `['read','write','admin','meta']` (admin is granted
unless `--restrict`), and `eval` is in `TUNNEL_COMMANDS`. A remote agent over the public
ngrok URL therefore passes both the tunnel-command allowlist and the scope check for `eval`,
which runs page-context JS via `page.evaluate`. Mitigating: `eval` is file-based and reads
JS from a path restricted to temp/cwd, and no file-write command is on the tunnel allowlist,
so a remote agent can only execute JS files already present on the host. The inline `js`
command is correctly excluded. The code hint at `server.ts:766` ("re-pair with `--admin`")
implies admin should be opt-in — the default contradicts it.

**Fix:** drop `eval` from `TUNNEL_COMMANDS`, or make admin scope opt-in for `/pair`.

### G2 — `getTokenInfo` authenticates the root token; tunnel safety depends on check ordering
- **Status:** CONFIRMED
- **Location:** `browse/src/token-registry.ts:324-337`, `browse/src/server.ts:1340-1352`

`validateToken`/`validateScopedToken` returns a root-privileged `TokenInfo` for the root
token. On the tunnel surface root is blocked only because `isRootRequest(req)` runs *before*
`getTokenInfo`. The `/command`, `/batch`, and `/file` handlers call `getTokenInfo` with no
surface re-check, relying entirely on the upfront filter. Any future tunnel-reachable path,
or a reorder, immediately grants root.

**Fix:** make `getTokenInfo` reject the root token (force callers to use `isRootRequest`
explicitly), or have it carry the surface and refuse root on the tunnel.

---

## Low

- `/file` and `/batch` are gated by *any* scoped token, sitting before the root-only gate;
  `/file` has a minor TOCTOU (validates the realpath at `server.ts:2055`, then serves the raw
  `filePath`). Fix: serve `Bun.file(realpathSync(filePath))`.
- WS upgrade accepts any `chrome-extension://*` origin when `BROWSE_EXTENSION_ID` is unset
  (`terminal-agent.ts:32,269`); auth then rests solely on the PTY token. The file header
  claims origin validation is "REQUIRED (not defense-in-depth)" — not enforced by default.
- `validTokens` in `terminal-agent.ts` never expires un-connected PTY tokens (`:37,221,418`).
- `pruneExpired` scans only the first 20 entries; the "O(1) amortized" comment isn't
  guaranteed for the expiry path under churn (`sse-session-cookie.ts:104-119`).
- Dead `/sidebar-chat` entry still in `TUNNEL_PATHS` (`server.ts:266`) — endpoint was ripped.
- URL blocklist uses substring `.includes()` (over/under-matches) and is warn-only by
  default (`content-security.ts:338-360,274-278`).

---

## Verified clean

- Unicode surrogate-sanitization egress: all four documented points wired correctly, with the
  replacer running inside `JSON.stringify` (not post-stringify).
- WebSocket auth: the `Sec-WebSocket-Protocol` echo matches the `gstack-pty.` prefix handling.
- CDP allowlist is default-deny; root-token compare is constant-time.
