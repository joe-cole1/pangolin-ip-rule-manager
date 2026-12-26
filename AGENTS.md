# AGENTS.md

## What this project is

`pangolin-ip-rule-manager` bootstraps network trust for devices that cannot authenticate
through SSO. A family member visits a trigger URL on their phone (already authenticated
via Pangolin). The app reads their public IP, adds a temporary bypass rule in Pangolin
for specific protected resources (e.g., Jellyfin), and optionally adds the IP to the
CrowdSec allowlist. A TV on the same network can then reach Jellyfin without going
through SSO. Rules expire automatically via a configurable TTL.

This runs in production with no staging environment on an Oracle VPS alongside Pangolin,
Traefik, CrowdSec, and Portainer. Pangolin going down means all services go offline.
Every change is high-stakes.

---

## Repository structure

```
pangolin-ip-rule-manager/
├── app.py                   # Entry point: config, state, cleanup loop, target coordination
├── config_utils.py          # Shared env parsing and UTC ISO timestamp helpers
├── request_handler.py       # HTTP handler (factory pattern): IP extraction, routing, HTML pages
├── pangolin_connector.py    # All Pangolin API interaction: PangolinContext dataclass, retry logic
├── crowdsec_connector.py    # CrowdSec integration via cscli subprocess
├── templates/
│   ├── _base.css            # Shared base CSS inlined into HTML templates
│   ├── checkin.html         # HTML check-in status page template
│   └── error.html           # HTML error page template
├── scripts/                 # CI/image smoke and Pangolin compatibility probe scripts
├── docs/                    # Architecture contracts, compatibility guide, upgrade & release notes
├── requirements.txt         # Dev dependencies (pytest, ruff) — not used in the runtime image
├── pyproject.toml           # Ruff linter and formatter configuration
├── Dockerfile               # Trimmed Python 3.14 Alpine runtime; docker-cli included for CrowdSec via docker exec
├── docker-entrypoint.sh     # Non-root /data volume initialization and permission tightening
├── docker-compose.yml       # Reference compose file — actual deployment uses Portainer
├── config.env.sample        # Every environment variable with inline documentation
└── tests/
    ├── conftest.py                 # sys.path setup and shared pytest fixtures
    ├── helpers.py                  # Shared test helpers (app reload, fake HTTP mocks, test servers)
    ├── test_app.py                 # App-level unit + integration tests
    ├── test_request_handler.py     # HTTP handler, IP extraction, /update, HTML, and log sanitization tests
    ├── test_pangolin_connector.py  # Pangolin connector unit tests
    ├── test_crowdsec.py            # CrowdSec connector unit tests
    ├── test_socket_proxy.py        # Static checks of the socket proxy rules in docker-compose.yml
    ├── test_compatibility_harness.py # Tests for the Pangolin compatibility and image smoke scripts
    └── compatibility/              # Disposable Docker Compose Pangolin compatibility harness
```

There is no `Makefile`. `pyproject.toml` configures development tooling. The
application uses Python stdlib only — no pip dependencies at runtime.

---

## Environment variables

All configuration is injected at runtime via environment variables.
**Never hardcode credentials.** See `config.env.sample` for the canonical reference.

### Hard required — startup aborts without these

| Variable | Description |
|---|---|
| `PANGOLIN_URL` | Pangolin Integration API base URL, e.g. `https://api.yourdomain.com` |
| `RESOURCE_IDS` | Comma-separated resource IDs to protect, e.g. `1,2` |
| `PROXY_SHARED_SECRET` | High-entropy secret configured in the app and the Pangolin resource's `X-Proxy-Secret` custom request header |

### Required for core functionality — startup warns and continues without these

| Variable | Description |
|---|---|
| `PANGOLIN_TOKEN` | Pangolin API token. Missing → prominent warning; all API calls raise immediately. |
| `ORG_ID` | Pangolin organisation ID. Missing → startup resource listing skipped. |

### Optional with defaults

| Variable | Default | Description |
|---|---|---|
| `LISTEN_PORT` | `8080` | HTTP listen port inside the container |
| `RETENTION_MINUTES` | `1440` | Minutes before an IP rule expires (default: 1 day) |
| `CLEANUP_INTERVAL_MINUTES` | `60` | How often the cleanup loop runs |
| `RULE_PRIORITY` | `0` | Pangolin rule priority |
| `RULES_CACHE_TTL_SECONDS` | `3600` | Cache TTL for Pangolin rule existence checks |
| `RATE_LIMIT_SECONDS` | `300` | Minimum seconds between Pangolin API fan-out calls per `(IP, user_id, user)` (`0` disables) |
| `STATE_FILE` | `/data/state.json` | Persistent state path — must be on a mounted volume |
| `SITE_NAME` | _(empty)_ | Optional label shown in the HTML check-in and error pages |
| `UPDATE_ENDPOINT_ENABLED` | `false` | Enables `/update?ip=...` endpoint (disabled by default) |
| `DEBUG_LOG_HEADERS` | `false` | Logs request headers with sensitive names redacted and control characters sanitized |
| `REDIRECT_TO_LAUNCHER` | `false` | Redirects browsers to Pangolin Resource Launcher after successful check-in |
| `REDIRECT_DELAY_SECONDS` | `3` | Seconds to display success page before redirecting (`0` = immediate HTTP 302) |
| `PANGOLIN_DASHBOARD_URL` | _(empty)_ | Override launcher URL (auto-derived from `PANGOLIN_URL` and `ORG_ID` when empty) |

### CrowdSec (all optional, disabled by default)

| Variable | Default | Description |
|---|---|---|
| `CROWDSEC_ENABLED` | `false` | Enable CrowdSec integration |
| `CROWDSEC_ALLOWLIST_NAME` | `pangolin-ip-rule-manager` | Allowlist name in CrowdSec |
| `CROWDSEC_CACHE_TTL_SECONDS` | `3600` | Cache TTL for CrowdSec allowlist membership checks |
| `CROWDSEC_CMD_PREFIX` | _(empty)_ | Command prefix, e.g. `docker exec crowdsec` |
| `CROWDSEC_CSCLI_BIN` | `cscli` | Path to the cscli binary inside the CrowdSec container |

---

## Running tests

```bash
pytest
```

Tests live in `tests/test_app.py` (app-level), `tests/test_request_handler.py`
(HTTP handler, IP extraction, `/update`, templates, and sanitization),
`tests/test_pangolin_connector.py` (Pangolin connector),
`tests/test_crowdsec.py` (CrowdSec connector),
`tests/test_socket_proxy.py` (socket proxy rules), and
`tests/test_compatibility_harness.py` (harness scripts). Shared fixtures live in
`tests/conftest.py` (which also sets up `sys.path`) and shared helpers live in
`tests/helpers.py`. All unit tests use `monkeypatch` to avoid real subprocess or
network calls — no live instance or credentials are needed to run the suite.

Live Pangolin compatibility checks are separate from ordinary pytest. See
`docs/pangolin-compatibility.md` and the endpoint inventory in
`docs/pangolin-api-contracts.md`. The Compose harness creates its own disposable
Pangolin, organization, users, resources, and scoped credentials on an internal
network; no production URL or credentials are accepted. CE and EE image identity
must be verified; EE uses no activated license and does not test licensed features.
The source workflow runs manually or via owner-applied labels; the VPS repository
also reuses a pinned harness commit in Pangolin update PR validation.
Synthetic identity-header tests do not
replace manual Traefik/Badger authentication checks.

---

## Linting

The project uses **ruff** (not flake8).

Check for violations:

```bash
ruff check .
ruff format --check .
```

Auto-fix and reformat:

```bash
ruff check --fix .
ruff format .
```

The CI workflow (`python-package.yml`) checks submitted source without rewriting
it on both pushes and PRs. It runs the pinned tools from `requirements.txt` on
the exact Python patch version read from `Dockerfile`. Fix lint and formatting
locally; CI does not open automatic style-fix PRs.

---

## Release preparation

[GitHub Releases](https://github.com/joe-cole1/pangolin-ip-rule-manager/releases)
and their tags are the source of truth for published versions; `master` may
contain unreleased changes. Release-note drafts live in `docs/releases/`, and
version-specific migration instructions live in `docs/upgrading.md`.

Compare the last published tag with the release commit before drafting notes.
Describe only included changes, distinguish new breaking changes from historical
prerequisites, and link to the applicable migration steps from the README.
Keep deployment changes separate from maintainer-only CI changes. Do not label
an unreleased version as the current release. Start a new release cycle from
the latest `master`.

---

## Behavioral rules for agents

These apply to every session. Do not deviate without explicit instruction.

### Before generating anything

- **Read every file before suggesting changes.** Never work from memory on file
  contents.
- **Verify before stating.** Do not assume version numbers, import names, or
  variable names — check the source.
- **Ask rather than assume** when intent is ambiguous or scope is unclear.
- **State the plan before acting.** Name which files will be touched and why.
  Wait for confirmation before generating code.

### When making changes

- **Worktree and scope discipline.** Inspect branch and worktree state before
  making changes, flag unexpected pre-existing changes, and do not broaden scope,
  fix unrelated defects, or introduce unrelated formatting churn.
- **One concern per commit.** Lint fixes, logic changes, and new features each
  get their own commit and their own PR. Do not bundle.
- **Commit message format:** single subject line only — no body text.
  Multi-line commit messages collapse in the GitHub web UI.
- **Flag anything that needs test validation.** Changes touching IP extraction,
  TTL logic, Pangolin API calls, CrowdSec integration, or the authorization
  chain must be validated against the test instance before going to production.
- **Never rewrite a file unnecessarily.** Prefer targeted edits.

### Before pushing to an existing branch

- **MANDATORY gate: call `pull_request_read` before every push to a branch associated with a PR.** No exceptions. Do this even if the PR was just opened in the same session. Check `state` and `merged`. If either shows the PR is closed or merged, stop immediately, fetch master, branch fresh, and open a new PR.
- **Always verify the PR is still open before pushing.** Use `pull_request_read`
  (GitHub MCP) to check `state` and `merged` before adding commits to any branch
  that has or had a PR. If the PR is merged or closed, create a new branch from
  the current `master` and open a fresh PR instead.
- **Treat "Create a pull request" in push output as a red flag.** This message
  means the branch did not previously exist on the remote — the original was
  likely deleted after merge. Stop, check master, and open a new PR.
- **Git safety guardrails.** Never merge, enable auto-merge, force-push,
  rewrite shared history, push directly to `master`, or delete remote branches
  unless explicitly authorized.

### Code conventions

- **Python 3.14, stdlib only.** No new pip runtime dependencies.
- **Linter:** ruff. Run `ruff check .` before presenting changes.
- **Fail-closed everywhere.** If the proxy secret is absent or invalid, either
  identity header is absent or malformed, the header pair does not match Pangolin,
  or any Pangolin authorization call fails, nothing is whitelisted and no resources are written to state.
  For an authorised user, `created_by_us: true` is saved before each rule is created. It is
  withdrawn only once Pangolin is known not to have created the rule.
  (An IP with no state entry gets one before auth, with `last_seen` and empty
  `resources`, so the request is logged. An existing entry must not be changed
  before auth: `last_seen` drives expiry. Both are intentional and must be preserved.)
- **OR logic for access.** A user is authorised for a resource if their role
  matches OR they are directly assigned. Both paths must be checked.
  This mirrors Pangolin's `isUserAllowedToAccessResource()`.

---

## Secrets discipline

- All secrets (Pangolin token, API credentials) live in Bitwarden first, then
  are injected at runtime via Docker environment variables or Portainer secrets.
- **Never suggest hardcoding a credential** — not in code, not in a test, not
  as a placeholder value.
- If a credential appears anywhere in code, a log line, an error message, or a
  diff: **flag it immediately before continuing.**
- Test credentials are in a separate Bitwarden note from live credentials.
  The test container runs on a different port behind a throwaway Pangolin URL.
  **Never mix test and live credentials.**
- Any suggested change touching live API calls should specify which environment
  to validate against before deploying to production.

---

## Release flow

1. Create the `dev` branch fresh from `master`. Never reuse a dev branch across
   release cycles — Dependabot PRs land on `master` and accumulated divergence
   causes merge pain.
2. Make changes on `dev`.
3. Open PR: `dev` → `master`.
4. Squash merge.
5. Tag the release commit after the release notes and upgrade guidance are merged.
6. GitHub Actions (`docker-publish.yml`) triggers on release publish and builds
   a multi-arch image (`linux/amd64`, `linux/arm64`) pushed to
   `ghcr.io/joe-cole1/pangolin-ip-rule-manager:<version>`.

Branch protection is active on `master` (PR required, no force push, no
deletion). A GitHub Actions workflow auto-force-resets `dev` to `master` on
release publish. Release notes are auto-generated from PR labels per
`.github/release.yml`.

**Production mutation boundary:** Git PR or shipping approval does **not**
authorize live production mutation, release tagging/publication, Portainer
redeploys, container restarts/recreations, Pangolin/CrowdSec/Traefik mutation,
or secret/config changes. Any live production action requires explicit user
authorization for that exact action.

**PR labels for release notes** — each PR must carry exactly one label so the
auto-generated release notes are accurate. Valid labels and their categories:

| Label | Release notes category |
|---|---|
| `enhancement` / `feature` / `new` | Enhancements |
| `bug` / `fix` | Bug Fixes |
| `security` | Security |
| `dependencies` / `chore` / `documentation` | Miscellaneous |

One concern per PR. Bundling multiple concerns into one PR causes inaccurate
release notes regardless of labels.

---

## Architecture notes

These are load-bearing design decisions. Do not change them without explicit
discussion.

### IP extraction (`request_handler.py` → `_get_real_ip`)

Header precedence: `X-Real-IP` → `X-Forwarded-For` (first value only) →
socket address. Each header value is validated with `ipaddress.ip_address()`
and rejected if not globally routable. Non-global or unparseable header values
are logged and skipped. The socket address is used only if neither header was sent,
and only if it is globally routable: every request arrives through the proxy, so the
socket address is normally the proxy's and a rule for it would not help the client.
If no public client IP is found, a check-in changes nothing (no state entry or API
call): browsers get an HTTP 400 page, other clients still get the image.

### Authorization chain (`app.py` → `add_ip_to_targets`)

1. `X-Proxy-Secret` must exactly match required `PROXY_SHARED_SECRET`.
   Missing or invalid → HTTP 403 before any state write or API call.
2. Exactly one non-empty `Remote-User-Id` and one non-empty `Remote-User` must be
   present (set by Badger v1.4.1+ after Pangolin user authentication).
   Absent, duplicated, or malformed → fail-closed. No rules are created; no resources are written to state.
   (A new IP is recorded with `last_seen` and empty `resources` for logging. An
   existing entry's `last_seen` is not renewed.)
3. `pg_filter_resources_for_user` searches the organization `List Users`
   endpoint using `Remote-User`. The result's permanent `id` and `username`
   must exactly match `Remote-User-Id` and `Remote-User` before current roles
   are accepted. The API key therefore requires `List Users`; the broken
   `Get Organization User` integration route is not used.
4. For each configured resource, role match OR direct-user assignment is checked.
   Any API error → fail-closed.
5. Empty effective resource list → fail-closed.
6. Only resources the user is authorised for receive the rule.

### State and cleanup

State persists to `STATE_FILE` as JSON. Each IP entry records `last_seen`
(UTC ISO) and a `resources` dict tracking `created_by_us` (and optional
`rule_id` when returned by Pangolin, backwards-compatibly) per resource.
Each resource entry also has its own `last_seen`, which decides when its rule expires.
A check-in renews the IP and only the resources the user is currently authorised for;
renewing the others would keep access the user has lost. The IP's `last_seen` decides
CrowdSec expiry, and is used for entries saved before resources had timers. Change
timers only through `renew_timers`, which gives those entries the IP's old time first.
The cleanup thread runs every `CLEANUP_INTERVAL_MINUTES`. Pangolin rules are
only deleted if `created_by_us: true` — targeting the stored `rule_id` when
present, or falling back to active `IP` / `ACCEPT` rules matching the canonical
IP for entries without `rule_id`. If deletion fails, the record is
retained and retried next cycle. CrowdSec expiration is always attempted
regardless of `created_by_us`. If it cannot be confirmed, the IP's record is kept so
the next cycle retries it; this must not delay removal of the Pangolin rule. An
unreadable allowlist is not proof that the IP is gone.

`ensure_ip_rule` saves `created_by_us: true` before it creates a rule, so a crash or
a lost reply cannot leave a rule that cleanup does not own. After a failed attempt it
looks for the rule before trying again, and stores no `rule_id`, so cleanup removes
every active `IP` / `ACCEPT` rule for that IP on that resource. Do not store a
`rule_id` or skip the check in that case.

When `ensure_ip_rule` finds a pre-existing rule in Pangolin (created externally
or from a previous run), it records `created_by_us: false` and calls
`save_state()` immediately. This keeps the on-disk state consistent with
in-memory state even when no new rule is created.

### Late import in `app.py`

The `from request_handler import (...)` block later in `app.py` is placed after
app configuration, state/logging helpers, and target helpers so
`ImageRequestHandler` wiring sees initialized module definitions. Moving the
import block to the top of the file risks breaking startup order. Do not move it
without checking module initialization order.

### XSS guard in `/update` error page (`request_handler.py`)

User-supplied values embedded in HTML responses must be escaped with
`html.escape()`. The `raw_ip` parameter in the `/update?ip=...` error path
is a deliberate example — it uses `html.escape(raw_ip)` to prevent reflected
XSS. Do not remove this or inline user-controlled strings into HTML without
escaping them first.

### Known limitations (not bugs, do not treat as defects)

- Phone and TV must share the same public IP. Inherent to the design.
- No structured logging. `print()` to stdout only. Improvement deferred.
- CrowdSec is optional and additive. A CrowdSec failure does not block a
  Pangolin success from being reported to the user.

---

## Test environment

- A test container is available on a separate port with a throwaway Pangolin URL.
- Test credentials are in a separate Bitwarden note from live credentials.
- **Never mix test and live credentials.**
- Before running any test that would touch the CrowdSec allowlist, confirm
  whether the test environment is using a mock or a live CrowdSec instance.
- Any change to IP extraction, TTL logic, or API interactions must be validated
  in the test environment before deploying to production.
