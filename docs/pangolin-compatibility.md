# Pangolin compatibility testing

Validated on GitHub-hosted Ubuntu against Pangolin 1.24.0, 1.26.0, 1.27.2, and
1.28.3 (CE and EE).
This replaces PR #141's external-instance probe. No production endpoints,
credentials, CrowdSec, or deployment files are used.

## Architecture decision

Use Docker Compose with two containers: an official CE or EE Pangolin SQLite image and
a Python runner using the application's digest-pinned Python base image. Both
join a fresh `internal: true` network. No ports are published, no socket is
mounted, and neither container needs elevated capabilities. Pangolin's database
and generated files occupy a disposable named volume. Credentials are randomly
generated for each run, passed through process memory/environment and stdin,
and discarded after teardown. No credential files are written. The repository
is mounted read-only.

The requested release tag and edition are validated before running. Only numbered
release tags, including prereleases such as `1.25.0-rc.0`, are accepted; a leading
`v` and surrounding whitespace are removed. Image names, URLs, `latest`, and shell
syntax are rejected. The image repository is fixed to `ghcr.io/fosrl/pangolin`.
CE uses the numbered tag; EE uses `ee-<version>` from that same official repository.
The known CE 1.24.0 baseline retains its checked-in manifest digest. Other images
are pulled by tag, resolved through Docker's image metadata, and locked to that
digest before Compose starts. The exact image is recorded in the job summary.
Retagging upstream can change the digest on a later run, but cannot change the
image selected within a run. The running server's `/api/v1/server-info` version
is checked independently after login, along with `build == oss` for CE or
`build == enterprise` for EE. EE also reports whether a license is active.
A missing artifact, wrong edition or version mismatch fails; there is no CE
fallback for an EE failure or external endpoint fallback.

EE runs use the real Enterprise image without activating a license. The core
organization, user, resource and IP-rule APIs used here are available without
license activation. No license keys, license-server calls, database modifications
to unlock features or licensing bypasses are supplied by the harness. These checks
cover the updater's core APIs in EE; they do not certify licensed shared-policy,
OIDC revalidation, session-management or other Enterprise-only features.

Supported bootstrap sequence, verified in both upstream release sources:

1. Enable `flags.enable_integration_api`; provide `PANGOLIN_SETUP_TOKEN` and
   `SERVER_SECRET`. Wait for the Integration API health endpoint with a bounded
   timeout. Explicitly check that initial setup is incomplete.
2. `PUT /api/v1/auth/set-server-admin`, with the generated setup token, creates
   the administrator. `POST /api/v1/auth/login` establishes a cookie session.
   Mutating dashboard requests supply Pangolin's required CSRF header.
3. Use that authenticated dashboard API to create the organization, local site,
   public HTTP resource, and organization-scoped API key. Assign exactly the
   application's eight action permissions and verify that the key is not root.
   Additional test users follow the supported create-invite →
   `PUT /api/v1/auth/signup` → `POST /api/v1/invite/accept` flow; no SMTP is used.
4. Authenticate to the Integration API with `Bearer <keyId>.<keySecret>` and
   look up/list the new resource. For Pangolin 1.29.0 and later, verify both
   the standalone `/v1` route and the dashboard `/api/v1/integration` route.
5. Run the real application connector, state cleanup, and HTTP-handler checks
   through the dashboard route on 1.29.0 and later, or the standalone route on
   earlier versions. Remove and verify removal of every container, volume, and
   network bearing this exact generated Compose project label.

No database editing, browser bootstrap, interactive CLI, mail server, or public
DNS is required. `compatibility.invalid` is metadata only. Traefik and Gerbil
are unnecessary for these API checks; the local site has no tunnel. Pangolin
still tries public-IP discovery at startup; lack of egress is expected and the
readiness budget accommodates those bounded attempts. Telemetry, update
notifications, and ACME synchronization are disabled in this test config.

The environment root-key hook `PANGOLIN_ROOT_API_KEY` exists in both versions,
but does not grant action permissions by itself. The authenticated dashboard
API avoids needing a root API key at all. The removed `USERS_SERVERADMIN_*`
bootstrap method is explicitly unsupported upstream and is not used here.

Source references (review the matching paths at each pinned release):

- [1.24.0 source](https://github.com/fosrl/pangolin/tree/a235635d9e5a6431ea426431e3e862e965928cd3)
- [1.25.0-rc.0 source](https://github.com/fosrl/pangolin/tree/0842e6df53e898759ed05b77086ddd3c673b6149)
- [1.29.0 Integration API route definitions](https://github.com/fosrl/pangolin/blob/1.29.0/server/lib/integrationApiPaths.ts)
- `server/setup/ensureSetupToken.ts`, `server/routers/auth/setServerAdmin.ts`,
  `server/routers/auth/login.ts`, `server/routers/external.ts`,
  `server/routers/apiKeys/`, `server/lib/readConfigFile.ts`,
  `server/integrationApiServer.ts`, and `install/config/docker-compose.yml`.

## Manual execution

On a disposable Linux development machine with Docker Engine, Compose v2, and
Python 3.12 or newer:

```sh
python3 scripts/pangolin_compatibility.py --version 1.24.0
python3 scripts/pangolin_compatibility.py --version 1.25.0-rc.0
python3 scripts/pangolin_compatibility.py --version 1.29.0 --edition ce
python3 scripts/pangolin_compatibility.py --version 1.29.0 --edition ee
```

The script uses the local default Docker context, rejects a remote TCP endpoint,
ignores production environment variables and `.env`, and creates its own unique
project. Never run the inner probe directly against another deployment.

Use Actions → Pangolin compatibility → Run workflow. Paste the tag from the
[official release page](https://github.com/fosrl/pangolin/releases) into
`pangolin_version` (default `1.29.0`). Choose `both` (the default), `ce` or `ee`
under `edition`; each edition runs in its own job. Keep `compare_baseline` checked to also
run 1.24.0 in each selected edition; its CE image is digest-pinned. Uncheck it to
test only the entered version. Selecting 1.24.0 runs each edition once. The local
CLI defaults to `--edition ce` for compatibility with existing callers.
No source edits are needed to try
a new release. The input selects the actual container, not an informational
version label. A valid-looking tag with no published image fails during image
resolution. Future releases may need bootstrap changes; a failure must be
investigated rather than treated automatically as an application regression.

To validate a workflow change before merge, select its branch when dispatching.
Alternatively, the repository owner can manually apply the
`pangolin-compatibility` label to a same-repository PR. This **label event only**
uses both editions of the default candidate (1.29.0) and baseline; commits and ordinary PR
events do not launch it.
Remove and reapply the label to run again. The workflow has read-only repository
permissions, does not receive repository secrets, and does not persist checkout
credentials. No schedule is enabled.

## Coverage and diagnosis

The suite verifies installation, unattended admin/resource/user provisioning,
scoped-token authentication, all eight runtime API contracts, role and direct-user
authorization, IP ACCEPT creation/priority/enabled state, repeated registration,
owned-rule expiry, recovery from a lost creation reply, external IP/METHOD
preservation, and state reload across a simulated restart. The real application functions and HTTP handler are used.
Negative cases verify invalid keys (401), missing permissions (403), missing
resources (404), repeated rejection, creation denial, and deletion retry state
retained across restart. Invalid identity pairs and denied roles must create no
rules; missing/invalid proxy secrets and missing/duplicate/mismatched identity
headers are sent to the actual local HTTP handler with synthetic headers.
The host script distinguishes configuration, image pull, startup, and test
failures and prints a redacted tail of Pangolin logs. The provisioning client
omits API response bodies from errors. Existing application error messages may
appear during live negative tests; container environments and credential-bearing
configuration are never dumped.
An unconditional workflow step repeats project-scoped teardown after failure
or cancellation. Runner disposal is the final fallback for a forcibly killed job.

Existing `pytest` tests are synthetic API/HTTP tests and do not prove a live
Pangolin release works. Image smoke tests in `docs/verification.md` verify the
application image in a network-disabled container, also without live Pangolin.
Neither is a Traefik/Badger end-to-end authentication test. No SSO login, OIDC
provider, forwarded identity header authenticity, tunnel traffic, or actual
resource bypass enforcement is tested by this two-container topology. The
selected image's actual edition is verified. Enterprise license activation,
licensed feature gates and Enterprise policy overrides are not exercised.

To rehearse failure handling, select `exercise_failure` when dispatching, or
apply the owner-only `pangolin-compatibility-failure` PR label. This deliberately
fails after real bootstrap and must produce a failed run, visible summary,
redacted diagnostics, and successful teardown. It is also available locally:

```sh
python3 scripts/pangolin_compatibility.py --version 1.24.0 --fail-after-bootstrap
```

API unavailability, malformed response injection, partial multi-resource failures,
rate-limit internals, IP-header validation, and optional CrowdSec behavior remain
in ordinary unit tests. Live checks use no mocked API responses; the lost-reply check
discards one real response after Pangolin has created the rule. Test IPs at the
connector boundary are documentation-reserved; HTTP rejection tests send a
public address as a label in `X-Real-IP` and connect only to loopback. The simulated restart reloads the real JSON state and
clears caches; it does not restart a deployed application container. Production
HTTPS startup is not run or relaxed. See [API inventory](pangolin-api-contracts.md)
for consumed fields, existing unit coverage, and pre-existing limitations.

To add a live check, extend `tests/compatibility/live_checks.py`, use the generated
fixtures and actual application calls, verify upstream effects as well as state,
and emit a named PASS only after all assertions in that category finish. To test
a new release, enter its tag when dispatching and inspect the resolved digest,
bootstrap, checks and teardown. If bootstrap fails, compare that release's
official source with the documented setup contracts. Updating the known baseline
is a separate reviewed change to `BASELINE_VERSION` and `BASELINE_IMAGE` in
`scripts/pangolin_compatibility.py`. Never add an arbitrary API URL override.

Scheduling remains deliberately disabled. After sustained successful manual
runs, add a weekly schedule and narrowly scoped infrastructure-change triggers
in a separate reviewed change. Keep compatibility execution separate from ordinary unit and
container CI.

The VPS repository can reuse this runner at a full immutable source commit from
its stack-owned Pangolin CI. That integration derives baseline and candidate
versions from the PR's Compose diff and runs CE and EE independently for each.
It does not dispatch this repository's workflow or use production credentials.
The application code tested is the code at the pinned harness commit, not a
separately deployed updater image. Updating that source pin requires review.

Result interpretation: both pass means no regression in tested functionality;
baseline pass/candidate fail needs upstream investigation; both fail suggests a
harness or common application issue; baseline fail/candidate pass needs review
of version-specific behavior or baseline setup. A bootstrap, image-pull, or
cleanup failure is not itself evidence of an upstream API regression.

## Validation evidence

These hosted runs passed every test category. Runs #56 and #77 did not re-run the
`1.24.0` baseline:

- 2026-12-26 (UTC): [`1.28.3` CE and EE (#77)](https://github.com/joe-cole1/pangolin-ip-rule-manager/actions/runs/51979452707)
- 2026-11-30 (UTC): [`1.27.2` CE and EE (#56)](https://github.com/joe-cole1/pangolin-ip-rule-manager/actions/runs/46532963760)
- 2026-11-22 (UTC): [`1.24.0` and `1.26.0`, CE and EE](https://github.com/joe-cole1/pangolin-ip-rule-manager/actions/runs/45075014166)

| Test category | 1.24.0 CE | 1.24.0 EE | 1.26.0 CE | 1.26.0 EE | 1.27.2 CE | 1.27.2 EE | 1.28.3 CE | 1.28.3 EE |
|---|---|---|---|---|---|---|---|---|
| Bootstrap | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| API authentication | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| Resource discovery | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| User and role lookup | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| IP rule creation | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| Duplicate prevention | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| Rule ownership | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| Rule deletion | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| Authorization (API and synthetic HTTP boundary) | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |
| Cleanup (application state and Docker resources) | Pass | Pass | Pass | Pass | Pass | Pass | Pass | Pass |

Run #77 tested commit `79bf4a9`, before the v3.3.0 fixes in #202 and #204 were merged.
The v3.3.0 release commit (`3ae636d`) passed the full suite in a local Docker run on
2026-12-26 (UTC), on `1.24.0` and `1.28.3`, CE and EE. That run included the check for
recovery from a lost creation reply, which the hosted runs above predate.

Earlier baseline evidence on 2026-10-20:
- [Initial live matrix](https://github.com/joe-cole1/pangolin-ip-rule-manager/actions/runs/39375565861)
  passed all 10 categories above on `1.24.0` and `1.25.0-rc.0`.
- [Deliberate failure rehearsal](https://github.com/joe-cole1/pangolin-ip-rule-manager/actions/runs/39375585096)
  failed after successful bootstrap on both versions, as intended. Both summaries
  showed the intentional failure and successful removal of containers, volumes,
  and networks; the logged setup token was redacted. The normal-run flag defaults
  to false. No failure was converted into a successful workflow conclusion.

Local validation: 478 pytest tests passed on Python 3.14 (`Dockerfile` uses
3.14.10); repository-wide Ruff 0.17.5 linting and formatting pass. Compose
configuration was validated by the hosted compatibility runs. This workspace has
no Docker Engine, so live execution was performed on GitHub rather than claimed
as a local test. CodeQL and both native (`amd64` and `arm64`) application image
smoke jobs passed on [PR #185](https://github.com/joe-cole1/pangolin-ip-rule-manager/pull/185).
