# Fork notes

This branch keeps its product changes narrow and uses the upstream release pipeline wherever
possible. The current fork-specific behavior is:

- the MCP Apps browser bridge, including reconnect recovery;
- a required upstream proxy stored in the OS credential store, with a kill switch, for HTTP,
  Responses and Realtime WebSocket clients, and a loopback command proxy for agent commands
  and MCP servers, with an optional macOS login agent for Rex and SSH sessions;
- startup `[env]` loading in the CLI binary; and
- native TUI settings control compatible with BUSY Codex protocol version 1.

The current base is upstream `rust-v0.180.0` (`cc8ab2ea56`). The fork version is
`0.180.0-fork.1`. This port starts from the released `0.177.3-fork.1` (`f4146fc65f`).
It preserves upstream embedded storage and MCP search negotiation. BUSY controls follow
the selected backend and its task's agent tree. The metrics exporter retains the upstream
transport choice while enforcing the required proxy.

MCP Apps context follows start, steer, and cloud admission. Browser views and native
settings confirmations remain bound to their owning backend, and views carry the MCP
registration's environment. Since 0.177.3 the fork follows upstream for MCP App UI
metadata: tool catalogs keep `ui.resourceUri` whether or not a client negotiated MCP Apps
(earlier fork releases stripped it). App-only tools remain available to the browser.

## Local report links

Codex 0.180.0 supplies OSC 8 file links for visible document labels in supported
terminals. In Rex, Command-click follows the terminal's file link. When Codex
receives a local click, it opens HTML reports in the default browser. A source
location such as `report.html#L12` opens at the requested line in the sidebar.
Remote workspaces and unsupported desktop sessions keep the existing restrictions.

This fork also backports [#70404](https://github.com/openai/codex/pull/70404) so a
small pointer movement within a cell preserves a click. It adapts the local target
normalization from [eb4d5967a9](https://github.com/openai/codex/commit/eb4d5967a93c981344d8bf4952d1a6fd5304adec)
for paths wrapped in backticks or angle brackets.

## macOS login agent

Copy the entire **Codex CLI** folder to a permanent, writable location. With
the proxy already configured, run the following once from that folder as the
logged-in user. No administrator access is required.

```sh
./scripts/codex-login-agent.sh install
```

After the next reboot, sign in to the macOS desktop once. Start Codex normally
from Rex, SSH, or Terminal. The agent runs until logout and uses the existing
login Keychain item. It does not unlock Keychain, save the login password,
or run before graphical login. If the login Keychain remains locked in the
desktop session, macOS may still require you to unlock it there.

The CLI and standalone App Server authenticate the agent in both directions
using the local user ID, kernel audit token and code signature. Each process
keeps its own loopback listener and transfers accepted connections over a
private Unix socket. The agent reads the upstream secret and applies it to its
own requests. Each connection to the agent has separate thread routing state.
The LaunchAgent plist contains no secrets.

The agent serves the selected `CODEX_HOME` and its normal `config.toml`. A
different home or custom `CODEX_FORK_CONFIG` keeps the standard credential
store path. Use the GUI session for credential changes. Run `codex proxy agent-status`
to check the agent without printing the proxy address. After moving the CLI
folder, run the installer again. To revert to direct Keychain access, run
`./scripts/codex-login-agent.sh uninstall` and restart Codex. The credential
remains in Keychain.

## Required upstream proxy

Codex's own traffic uses one upstream proxy whose full URL, credentials included, lives in the OS
credential store (the macOS Keychain item `Codex Fork Proxy`, one account per canonical
`CODEX_HOME`). The URL is held only in process memory: it never enters the process environment,
`config.toml`, shell snapshots, rollouts, logs or feedback reports, so agent commands cannot read
it. Codex creates the Keychain item itself, so other programs (including `security`) need
explicit approval to read it. Development builds signed differently ask for that approval once.

```shell
codex proxy import   # move HTTP(S)_PROXY/ALL_PROXY/NO_PROXY from [env] into the Keychain
codex proxy set      # store a URL read from stdin (hidden on a terminal)
codex proxy status   # show the proxy without credentials and its direct destinations
codex proxy clear
```

`set`, `clear` and `import` refuse to run inside a Codex agent session (`CODEX_THREAD_ID` or
`CODEX_SESSION_ID` present), so an agent cannot redirect or remove the proxy through them.

Destinations that bypass the proxy are configured without secrets:

```toml
[proxy]
direct = ["192.168.0.0/16", "100.64.0.0/10", "fd7a:115c:a1e0::/48", ".ts.net"]
```

Loopback (`localhost`, `127.0.0.1`, `::1`) is always direct. Entries may be domains (matching
subdomains), IP addresses or CIDR ranges; addresses must be loopback, private, CGNAT or
link-local. OpenAI destinations (`openai.com`, `openai.org`, `chatgpt.com`,
`chatgpt-staging.com`, `oaistatic.com`, `oaiusercontent.com`, `sentry.io`) and `*` are
rejected and never bypass the proxy.

**Kill switch.** Release builds refuse to start any network-capable subcommand when no proxy is
stored or the credential store cannot be read. `codex proxy`, `completion`, `app-server proxy` (a local socket relay) and
`--version` still run. `CODEX_FORK_DANGEROUSLY_ALLOW_DIRECT=1` is the only override. Debug builds
use a stored proxy the same way but start without one, so tests with temporary Codex homes run
unchanged; `CODEX_FORK_REQUIRE_PROXY=1` gives them release behavior. Proxy variables in `[env]`
stop startup with a pointer to `codex proxy import`, and inherited `*PROXY*` variables that carry
credentials are removed before any child process starts. The standalone `codex-app-server` uses
the same credential-store startup, or adopts its parent Codex process's loopback gateway.

**Live changes.** Running processes, including the app-server daemon, reload the proxy and
`[proxy] direct` within about two seconds after `codex proxy set|clear|import` (which touch
`$CODEX_HOME/.codex-fork-proxy-revision`) or an edit of `config.toml`. HTTP clients open a fresh
connection using the current direct list. Requests that need the upstream proxy go through the
loopback gateway, which adds upstream credentials on its own connection. A failed reload, including a
cleared credential, keeps the previous proxy; a running process never falls back to direct.

**Agent commands and MCP servers.** Programs started by Codex never receive the upstream proxy.
Each Codex process with a required proxy serves a loopback command proxy
(`codex-command-proxy`), and agent commands (`create_env`) and MCP stdio servers receive
`HTTP(S)_PROXY`/`ALL_PROXY` pointing at it, `NO_PROXY` for loopback and
`NODE_USE_ENV_PROXY=1`. The proxy username identifies the caller: `thread-<id>` for an agent
thread's commands and `codex` for everything else. The fixed public value `codex-local`
lets Git and Python send this identity as Basic authentication to the loopback gateway.
Per connection, OpenAI destinations always
use the upstream proxy, loopback and `[proxy] direct` connect directly, package registries
(npm, Yarn, PyPI, crates.io, Go, Homebrew, ghcr.io, RubyGems, Maven Central) connect directly
for agent threads, and everything else uses the upstream proxy unless the calling thread
changed its own routing:

```shell
codex proxy route status
codex proxy route packages          # restore direct package registries
codex proxy route add example.com
codex proxy route remove example.com
codex proxy route default direct    # or proxy
```

These requests go to `http://codex-proxy.invalid/routing` through the caller's command proxy,
affect only that thread's commands until the process restarts, and are refused for OpenAI
destinations and for callers without a thread identity, so MCP servers and Codex's own traffic
keep their routing. Failures answer `502` with `X-Codex-Proxy: upstream-failed` or
`direct-failed`. The generated loopback identity URLs are preserved when starting nested
Codex commands. `codex proxy set|import` also install the
`codex-proxy-routing` skill into `$CODEX_HOME/skills`, which tells agents how to diagnose and
adjust their routing and never to bypass the proxy. Hooks keep Codex's environment and receive
no proxy. Under a sandboxed permission profile without network access, commands cannot reach
the loopback proxy either.

The required proxy replaces environment and system proxy discovery for every route, including
legacy transport-default clients and the WebSocket dialer. Connection, authentication and TLS
failures do not retry a direct route; destinations that cannot be configured are sent to an
unusable proxy instead. OTLP/HTTP exporters use the required proxy, OTLP/gRPC refuses to
initialize because Tonic cannot honor it, and WebRTC voice is refused because its media uses UDP.
`/feedback` diagnostics redact credentials in any reported proxy variable. This is application
routing, not a system firewall: in `danger-full-access`, programs started by the agent can
still open direct connections.

[`scripts/run-codex-fork.sh`](scripts/run-codex-fork.sh) provides a Codex-only launch boundary. It:

1. enables native TUI control unless explicitly disabled; and
2. executes `bin/codex` in a release package or `codex-rs/target/release/codex` in a source
   checkout. Environment loading and validation belong to the binary.

The CLI still loads other `[env]` entries before starting its runtime; inherited variables take
precedence. An unreadable explicitly selected `CODEX_FORK_CONFIG` or malformed TOML stops every
CLI subcommand without printing its contents. Use `CODEX_FORK_CONFIG` to select another file for
startup loading and `[proxy] direct`, and `CODEX_FORK_BINARY` to select another binary in the
launcher. Neither is a config.toml key.

Without a required proxy (debug builds or the override), explicit environment proxies take
precedence over system routing as before, and the managed command proxy refuses direct fallback
when its enabled HTTP(S) upstream is invalid or unavailable. Realtime uses the same connector and
session HTTP factory as Responses, including TLS-to-proxy and custom certificate authorities.

## Native TUI settings control (Unix)

The raw binary opts in with `CODEX_TUI_CONTROL=1`. This fork's launcher enables
it by default; `CODEX_TUI_CONTROL=0` disables it. Each TUI publishes a private
`$CODEX_HOME/tui-control/<pid>-<instance>/session.json` rendezvous record and a
same-user Unix socket. The endpoint belongs to the displayed TUI, including
cached task switches; no title parsing, keyboard injection, or external
app-server proxy is involved. The initial implementation is Unix-only.

The JSONL protocol is version 1. `status/read` returns the current task ID,
effective model/effort, service tier, supported effort choices, visible model choices, collaboration mode, focus,
readiness, activity and context usage. `status/subscribe` sends an initial
snapshot and subsequent changes. Responses are wrapped in `{"result": ...}`.
The `revision` changes when the control target or its settings/readiness/focus
change; activity and context-only updates do not invalidate a settings request.

Submit `effort/set` with a UUID `requestId`, `expectedThreadId`,
`expectedRevision`, and an explicit `effort`. The TUI checks selection, focus,
readiness, model support and native task ownership, then uses the existing
thread settings operation. Explicit supported Max/Ultra values are permitted;
keyboard shortcut behavior is unchanged. This changes next-turn settings and
preserves Plan mode and unrelated settings without persisting global defaults.

Submit `fast/set` with the same request identity/selection fields and an explicit
`enabled` boolean. `status/read` advertises `serviceTier` and `fastServiceTier`;
the latter is null when the current model/account cannot select Fast. Enabling
uses the advertised tier ID; disabling sends explicit `default` routing, so a
Fast-by-default model stays disabled. The ordinary settings notification confirms
the change. Both commands preserve the visible Plan mask, including before its
first turn, without writing config.toml. Existing CLI processes must restart to
load this endpoint.

Submit `model/set` with the same request identity/selection fields and explicit
`model` and `effort` values. The `models` snapshot array advertises each visible
picker entry as `model`, `name`, `levels`, and `default`. The endpoint rejects
models or effort values outside this catalog, preserves the visible Plan mask,
and confirms both settings through the ordinary native settings event. This
command does not start a turn or persist global defaults.

`request/read` with the same `requestId` reports `pending`, `applied`,
`rejected`, or `unconfirmed`. Applied means a matching native settings event
was observed (or the requested setting already held). Queued does not mean
applied. Terminal outcomes include an `outcome` object. A disconnect/lost event
stream or a 30-second confirmation deadline is unconfirmed, not success.
The last 64 requests are retained for the lifetime of that TUI instance.
Repeating an identical retained request returns its result without another
write; reusing its ID with different parameters is rejected. Unknown/expired
IDs must not be blindly resubmitted. One settings request can be pending at once across all controls.

Rendezvous directories are private and owner-checked; peers must have the same
UID. Frames are bounded to 4096 bytes, connections to eight, and writes have a
deadline. Clean exit removes only that instance's own files. Conversation,
approval, prompt, tool, and account-credential APIs are not exposed here.

## Local release identity

Local release builds should use a nonzero, fork-qualified SemVer version such as
`0.180.0-fork.1`. Shipping the workspace placeholder `0.0.0` can activate fixtures and
announcements intended only for test builds.

For Apple Silicon releases, use Cargo's `release` profile with
`CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO=packed` and set `STABLE_GIT_COMMIT` to
the release commit. Archive the dSYMs before stripping and signing each binary.
Sign and notarize both images, staple and validate the tickets, then compute
the download checksums. The fork defaults to one Cargo job. On a build worker,
use `CARGO_BUILD_JOBS` to select the desired parallelism.

### Matching V8 and Rust bindings on Apple Silicon

Use the sandboxed archive and generated bindings from the same Bazel build.
The published 152.2.0 pair for this target has a different inline typed-array
limit from the native engine. The package builder selects the source pair
automatically when no V8 overrides are set. For direct Cargo builds, run the
following in Bash from the repository root on the build worker.

```bash
set -e
pair=$(mktemp)
GITHUB_ENV="$pair" python3 codex-rs/scripts/build_cargo_v8.py aarch64-apple-darwin
while IFS= read -r setting; do export "$setting"; done < "$pair"
rm "$pair"
cd codex-rs
just test -p codex-v8-poc --target aarch64-apple-darwin --features sandbox --run-ignored all
```

Keep the exported values for compilation. The full workspace also needs
GStreamer 1.28 or later for the voice helper. Use
`just test --features codex-v8-poc/sandbox` so the V8 checks use the same
sandbox setting as Code Mode. The separate `codex-v8-poc` checks above
include the CppGC layout tests for the source-built pair.

The in-process voice tests negotiate TCP and UDP over `127.0.0.1` with
multicast DNS disabled. They require no inbound LAN access. This applies
only to the test peers. The normal voice transport keeps its network settings.

The 0.163.0-fork.2 thread identity fix is retained: unified exec and the exec-server
reapply their command-proxy environment after setting the final `CODEX_THREAD_ID`.
Agent routing commands use a `thread-<id>` identity, not the Codex client's identity.

## Required proxy validation (2026-10-18, macOS Apple Silicon)

- Crates touched by the credential-store proxy (required-proxy, HTTP client, OTel, feedback,
  WebRTC, config, CLI): 1,185 tests ran; the one failure was an upstream CLI queue test that
  read the developer's own `CODEX_HOME`. It now uses a temporary home; 8 of 8 passed on recheck.
- Crates touched by the command proxy (command-proxy, required-proxy, protocol, rmcp-client,
  CLI): 1,285 tests ran and passed, 10 skipped.
- A Keychain item created by `codex proxy set` lists only the creating `codex` binary for
  decryption (`cdhash` for ad-hoc builds); `security` is not trusted.
- End to end with a debug build, a temporary `CODEX_HOME` and a fake upstream proxy: child
  commands received only the credential-free command proxy; plain HTTP and CONNECT reached the
  upstream with `Proxy-Authorization`; an upstream refusal surfaced as `502` with
  `X-Codex-Proxy: upstream-failed`; `codex proxy route add` sent a host direct without touching
  the upstream; `route default direct` still sent `api.openai.com` upstream; `route add
  chatgpt.com` and `codex proxy set` inside an agent session were refused.

The full workspace suite, the TUI suite, native Linux/Windows checks and a live TUI session
with a real upstream proxy were not run.

## Port and outbound-proxy validation (2026-11-18, macOS Apple Silicon)

- Rebased onto stable `rust-v0.170.0`, retaining the latest released fork's
  `451a69980f` Keychain, command-gateway and final thread-identity changes, plus
  MCP Apps and BUSY protocol-v1 adaptations.
- Independent source review compared the actual previous release and audited HTTP,
  Responses, login, analytics/Sentry, OTLP logs/traces/metrics, WebSocket, managed
  HTTP/CONNECT/SOCKS/MITM, MCP, Git, downloads, helpers, DNS diagnostics and QUIC.
  All reported blocking findings were fixed and the final diff was approved.
- Closed SDK/default-client and exceptional-Direct bypasses. Required proxy selection
  is authoritative; unsupported gRPC/QUIC routes refuse before direct networking.
  Proxy TLS precedes authentication; proxy credentials never enter an HTTPS origin
  request. Managed routes preserve destination policy and native/custom CA trust.
- Child environments use a credential-free gateway, including common client aliases;
  MCP overrides, dotenv and Git rewrites/promisor remotes cannot silently replace it.
  Standalone network helpers require a valid local parent gateway in strict mode.
- The scoped 24-package run executed 10,345 tests: 10,341 passed initially, including
  three retry successes. The four failures were fixed (HTTP proxy auth, a SOCKS
  fixture, and the source-build executor-version expectation); all 424 selected
  rechecks passed. The full workspace suite was not run.
- All 35 mocked BUSY client/model-menu/effort tests passed. Clippy checked the affected
  packages plus standalone app-server/exec with warnings denied. Config schema and
  Bazel lock regeneration produced no drift.

The traffic guarantee covers the fork's supported transports and children that honor
proxy configuration. Explicit `[proxy] direct`, localhost/IPC and permitted command
package destinations remain intentional exceptions. Arbitrary third-party programs
that ignore proxy settings require an OS firewall for an absolute egress guarantee.
Managed network profiles keep their own stricter listener policy rather than the
ordinary command gateway's per-thread routing; hostname connections refuse when
remote DNS cannot preserve local IP or approval restrictions. No firewall policy or
live BUSY device was changed for this validation. Native Windows/Linux checks and a
new live browser MCP Apps A-to-B-to-A end-to-end test were not run.

## Superseded candidate (2026-11-17)

The unreleased 0.169.0 candidate ran 8,314 affected tests, with its seven fixture/snapshot
failures fixed and all 31 selected rechecks passing, plus 35 BUSY client tests. Its
source review incorrectly compared only with 0.160.0 and missed the subsequent
Keychain/command-proxy features in 0.163.0-fork.2. It was not published. Those tests
remain historical evidence, not validation of this 0.170.0 release.

## Port validation (2026-10-03, macOS Apple Silicon)

- Rebased the previous release onto stable upstream `rust-v0.160.0`. Preserved
  upstream network permits, revocation handling, private-IP proxy routing policy,
  and Windows TLS validation while retaining the fork's fail-closed proxy routes.
- Adapted MCP resource/status requests to new optional fields and updated new
  upstream connection tests to supply client extensions.
- Ran 7,519 tests across CLI, TUI, config, HTTP, WebSocket, API, network-proxy,
  telemetry, MCP, and app-server-client: 7,517 passed; only two update-dialog
  snapshots needed the new fork version. Reviewed those two one-line changes;
  all seven update-dialog tests passed on recheck. Ten tests were skipped.
- The BUSY Codex native-client, effort, and model-menu suites passed all 35 tests.
- Config schema regeneration and `just bazel-lock-update` completed without drift.
- Scoped `just fix` and `just fmt` completed. Clippy retained one unrelated
  upstream unused-import warning in `codex-core`; the fork added no warnings.

The full workspace suite was omitted at the user's request. Native Windows/Linux
checks were not run. Final build and signing checks are recorded with the release.

## Port validation (2026-09-23, macOS Apple Silicon)

- Rebased the 19 fork commits onto stable upstream `rust-v0.156.1` and adapted new
  daemon connection and test call sites to retain MCP Apps capabilities.
- Preserved Windows platform TLS validation when Realtime uses the shared
  proxy-aware connector. An invalid custom CA still fails without falling back
  to system trust; that path has regression coverage.
- The affected-crate run covered 7,253 tests. After adapting diagnostic fixtures,
  reviewing three TUI snapshots, and removing inherited proxy variables from the
  test runner, all 164 selected rechecks passed, including every initial failure.
  The additional diagnostic regression also passed. Production proxy handling
  was not relaxed.
- The diagnostic tests use a valid explicit startup configuration to exercise
  upstream doctor's handling of malformed regular configuration. A separate CLI
  regression verifies that malformed startup configuration still blocks both
  doctor modes without exposing credentials.
- Scoped `just fix` completed without warnings; `just fmt` completed successfully.
- `just write-config-schema` and `just bazel-lock-update` produced no schema or
  Bazel lock drift.
- macOS 27 rejects some Rust proc-macro dylibs stripped during compilation. Local
  test builds used `CARGO_PROFILE_DEV_STRIP=none` and
  `CARGO_PROFILE_TEST_STRIP=none`, with debug information and incremental builds
  disabled to limit disk usage. Release uses the unchanged upstream profile and
  strips binaries only after archiving their symbols.

The full workspace suite and native Windows/Linux checks were not run. Signing,
notarization, and final artifact checks are recorded with the release artifacts.

## Port validation (2026-09-17, macOS Apple Silicon)

- The affected-crate run covered config, network-proxy, API, MCP, TUI, CLI and
  app-server-client: 5,728 tests ran. The two CLI failures were fixed and rechecked;
  four unchanged terminal-color tests passed after removing the test runner's
  `NO_COLOR` override. Their snapshots did not need changes.
- The subsequent CLI, HTTP/WebSocket and targeted core Realtime/system-proxy run
  passed all 710 selected tests. Regression tests verify that a reachable origin
  receives no connection when a configured proxy is unavailable or rejects it.
- The remaining 22 network-proxy failures are DNS-environment dependent: this Mac
  resolves public test names such as `example.com` to `240.0.2.17`, so existing
  destination-policy checks reject them before forwarding. The destination policy
  was not weakened to make these tests pass.
- BUSY Codex's native client/model-menu/effort suites passed all 35 tests. An isolated
  live TUI also passed effort, Fast and model roundtrips, Plan/config preservation,
  focus checks, reconnect/replay recovery and stale-task rejection. No model prompt
  was submitted and no physical Bar workers were restarted.
- All 63 OTEL tests passed, including a subprocess regression verifying that gRPC
  logs, traces and metrics refuse every supported spelling of the proxy environment
  variables without connecting to an otherwise reachable collector.
- Config schema generation and `just bazel-lock-update` completed; the Bazel lock
  remained unchanged. The ordinary CLI binary reports `0.154.0-fork.1`.

The full workspace suite and native Windows/Linux checks were not run. This port
does not replace the installed binary or publish the branch automatically.
