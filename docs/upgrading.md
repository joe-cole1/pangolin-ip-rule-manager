# Upgrade guide

Choose the instructions for the version you are running, rather than repeating
every historical migration. [GitHub Releases](https://github.com/joe-cole1/pangolin-ip-rule-manager/releases)
lists published versions and their release notes.

| Upgrade path | Migration required |
|---|---|
| v3.2.2 → v3.3.0 | None for the app. If you use the CrowdSec socket proxy, [replace it](#replace-the-crowdsec-socket-proxy). Then [check for leftover access](#v330-upgrading-from-v322). |
| v3.2.1 → v3.2.2 | None. This is a security fix, so upgrade as soon as you can. |
| v3.2.0 → v3.2.1 | None. Before you recreate the container, [check that the app can save its state](#before-you-upgrade-to-v321). |
| v3.1.x → v3.2.0 | None. No new environment variables, API permissions, Compose settings, or state-file changes. Review the behavior changes and verification steps below. |
| v3.0.0 or v3.0.1 → v3.1.0 | No breaking schema or API permission changes for valid v3.0.x configs. Review the pre-flight checks, deployment, and verification steps below. |
| v2.x or earlier → v3.x | Complete the v3.0.0 breaking changes below before replacing the container. |

When skipping versions, apply each row between your version and the target
version, oldest first.

If your `/data` volume was first used by v2.4.0 or earlier, also check its
ownership, even if you have upgraded since. See
[Fix `/data` volume ownership](#fix-data-volume-ownership).

If you use the CrowdSec socket proxy from v3.2.2 or earlier, replace it. See
[Replace the CrowdSec socket proxy](#replace-the-crowdsec-socket-proxy).

## Use the dashboard Integration API on Pangolin 1.29.0 or later

You can keep your existing standalone `PANGOLIN_URL` while that endpoint is enabled.
To switch to the dashboard route, use a version of this app that supports it and
set `PANGOLIN_URL=https://pangolin.example.com/api/v1/integration` using your
dashboard domain. The standard Pangolin Traefik configuration already routes
this path. Your existing API token and action permissions apply to both routes.

After switching, check that startup lists your configured resources and that a
test check-in creates an IP rule on the expected resource. If you use launcher
redirects, check that the browser lands on the organization launcher.

## Replace the CrowdSec socket proxy

Skip this section if `CROWDSEC_ENABLED` is `false` and you do not run a socket proxy.

Up to v3.2.2, the `socket-proxy` example in `docker-compose.yml` set `CONTAINERS`,
`EXEC`, and `POST` to `1`. `docker exec` needs parts of those API sections, but
the settings allow the whole sections. Anything that can reach the proxy can
create privileged containers and run commands in any container, which amounts to
root on the Docker host. To use this, an attacker must first control the app
container or another container on the proxy's network.

The new example accepts only the `cscli` commands this app runs in the CrowdSec
container. This is a Compose change, so it works with your current app version.

1. In your Compose configuration, replace the whole `socket-proxy` service with the
   one from [`docker-compose.yml`](../docker-compose.yml), uncommented. Keep your
   own service, container, and network names if they differ. Remove the old
   `CONTAINERS`, `EXEC`, `PING`, and `POST` variables; they no longer do anything.
2. If your CrowdSec container is not named `crowdsec`, change the name in both
   `/containers/crowdsec/` rules. `CROWDSEC_CMD_PREFIX` must be
   `docker exec <name>` without extra options.
3. Check that only this app and the proxy use the proxy's network, and that the
   proxy publishes no ports. If another service uses the proxy, give that service
   its own; this one refuses its requests.
4. Redeploy the proxy, then restart the app and check its log:

   ```sh
   docker logs pangolin-ip-rule-manager 2>&1 | grep crowdsec
   ```

   Expect `container 'crowdsec' is running` and `cscli OK`. The message
   `Docker /version returned 403 Forbidden` is expected.
5. Confirm that other requests are refused. This must print `403 Forbidden`:

   ```sh
   docker exec pangolin-ip-rule-manager docker exec crowdsec id
   ```

6. Check in and confirm that CrowdSec shows as added.

If `cscli` calls fail with `403 Forbidden` after an app upgrade, its Docker CLI may
send a different request than the rules expect. Update the `socket-proxy` service
from the `docker-compose.yml` of the version you run. Pangolin check-ins keep
working in the meantime.

To roll back, restore the previous `socket-proxy` service. This restores the broad
access too.

## Fix `/data` volume ownership

Images up to v2.4.0 ran as root. Since v2.4.1 the app runs as the non-root user
`100:101`. Docker does not change the ownership of a volume that already holds
data, so a volume first used by v2.4.0 or earlier can still belong to root. The
app then cannot save its state, and logs:

```text
[WARN] State file directory is not writable: /data
[state] failed to save state: [Errno 13] Permission denied: '/data/tmp….tmp'
```

Check-ins still create Pangolin rules, but their records are kept in memory only.
**Do not restart or recreate the container before fixing this.** A restart loses
the unsaved records. The app then treats the rules it created as external and
never deletes them, so those IP addresses keep their access indefinitely.

The commands below assume the container is named `pangolin-ip-rule-manager`. Run
them on the Docker host while the app is running.

1. Confirm the cause:

   ```sh
   docker exec pangolin-ip-rule-manager sh -c 'id; ls -lnd /data; ls -ln /data'
   ```

   Continue if `id` shows `uid=100` and `gid=101`, and `/data` shows owner `0 0`.
   If `id` shows a different user, do not change the volume. Remove the `user:`
   override from your Compose configuration or set it to `user: "100:101"`.
2. Back up the state file. Skip this step if `/data` contains no `state.json`:

   ```sh
   docker cp pangolin-ip-rule-manager:/data/state.json ./state.json.bak
   ```

3. Correct the ownership with a temporary container that uses the same image and
   volume:

   ```sh
   docker run --rm --user 0:0 --volumes-from pangolin-ip-rule-manager \
     --entrypoint chown \
     "$(docker inspect -f '{{.Image}}' pangolin-ip-rule-manager)" \
     -R 100:101 /data
   ```

4. Open the check-in page once. Every check-in saves all records held in memory,
   including those that failed to save earlier. Then repeat the command from
   step 1. `state.json` should have a current timestamp and owner `100 101`, and
   the log should show no new `failed to save state` lines. It is now safe to
   restart the container.
5. Look for rules left behind by earlier restarts. Compare the IP rules on your
   managed resources in Pangolin with the saved state:

   ```sh
   docker exec pangolin-ip-rule-manager cat /data/state.json
   ```

   The app does not remove an IP rule that is missing from this file or marked
   `"created_by_us": false`. Delete any such rule that you did not add yourself.
   A device that still needs access can check in again, but this can take up to
   `RULES_CACHE_TTL_SECONDS` (one hour by default) to work, because the app
   caches the rule list.

## v3.3.0: upgrading from v3.2.2

This release fixes several ways that access could outlast its expiry, and stops
check-ins from devices that Pangolin sees at a private address. See the
[release notes](releases/v3.3.0.md) for the behavior changes. There are no new
environment variables or Pangolin API permissions.

1. If you use the CrowdSec socket proxy, [replace it](#replace-the-crowdsec-socket-proxy).
   You can do this before or after upgrading the app.
2. Follow the [Deploy](#deploy) steps in the v3.1.0 section, using the image
   `ghcr.io/joe-cole1/pangolin-ip-rule-manager:3.3.0` once it is published. Keep
   the `/data` volume. The state file gains a timer for each resource; existing
   records keep their current expiry time.
3. Check in as an authorized user, and confirm that **Your IP** under
   **Technical details** is your real public IP. If you see *"Can't check in from
   this connection"* on a normal Internet connection, Traefik is not receiving the
   real client IP.
4. [Check for leftover access](releases/v3.3.0.md#check-for-leftover-access) from
   earlier versions. Upgrading does not remove it.

To return to v3.2.2, follow the [Roll back](#roll-back) steps; no state-format
conversion is needed. Rolling back brings the fixed problems back. v3.2.2 does not
update the new timers, so if you upgrade again, some access may expire early.
Checking in again restores it.

## v3.2.2: upgrading from v3.2.1

This security release stops rejected check-ins from extending an IP address's
existing access. See
[GHSA-2x95-x3x2-j52f](https://github.com/joe-cole1/pangolin-ip-rule-manager/security/advisories/GHSA-2x95-x3x2-j52f)
for the affected versions and impact.

Follow the [Deploy](#deploy) steps in the v3.1.0 section, using the image
`ghcr.io/joe-cole1/pangolin-ip-rule-manager:3.2.2` once it is published. Then check
in as an authorized user to confirm that access still works.

Upgrading does not immediately remove access that was already extended. Without
another authorized check-in, it expires after `RETENTION_MINUTES` (one day by
default) and is removed by the next cleanup run.

To return to v3.2.1, follow the [Roll back](#roll-back) steps; no state-format
conversion is needed. Rolling back brings the flaw back.

## v3.2.1: upgrading from v3.2.0

This release makes the startup warning for an unwritable `/data` volume explain
the risk and link to the fix. Nothing else in the app changes. It does not repair
the volume: the app runs without root and cannot change root-owned files.

### Before you upgrade to v3.2.1

Recreating the container deletes its logs and any records it could not save, so
check first:

```sh
docker logs pangolin-ip-rule-manager 2>&1 | grep -E "State file directory is not writable|failed to save state"
```

- **No output:** upgrade as usual.
- **Any output:** follow [Fix `/data` volume ownership](#fix-data-volume-ownership)
  before upgrading, including its last step, which finds rules left behind by
  earlier restarts.

### Deploy, verify, and roll back v3.2.1

Follow the [Deploy](#deploy) steps in the v3.1.0 section, using the image
`ghcr.io/joe-cole1/pangolin-ip-rule-manager:3.2.1` once it is published. Startup
logs should not contain `State file directory is not writable`. To return to
v3.2.0, follow the [Roll back](#roll-back) steps; no state-format conversion is
needed.

## v3.2.0: upgrading from v3.1.x

This release makes the bare domain, such as `https://checkin.yourdomain.com/`,
the check-in URL. URLs ending in `.png` or `.gif` keep working, so existing
bookmarks, shared links, and CSS embeds do not need to change. There are no new
environment variables, Pangolin API permissions, Compose settings, or state-file
format changes, and the authorization chain, Pangolin API calls, and CrowdSec
integration are unchanged. The image's Python runtime moves from 3.14.10 to
3.14.11; Python is included in the image, so the Docker host does not need a
Python upgrade.

Upgrading from v3.0.x? The [v3.1.0 pre-flight checks](#pre-flight-checks) also
apply to you.

### What changes in v3.2.0

| Request | v3.1.x | v3.2.0 |
|---|---|---|
| `/` (the bare domain) | `403 Forbidden`; log `[error] Root path forbidden: /` | Check-in |
| `/apple-touch-icon.png`, including its size and `-precomposed` variants | Check-in | Empty `404`, no check-in |
| Any other path that does not end in `.png` or `.gif` | `404` page *"This URL isn't a valid check-in path"*; log `[error] Invalid path (not .png/.gif): …` | `404` *"Page not found"* page that links to the check-in page; log `[warn] Not a check-in path: …` |
| Paths ending in `.png` or `.gif`, `/update`, `/healthz`, `/favicon.ico` | Unchanged | Unchanged |

- **The proxy-secret check is unchanged.** Requests without a valid
  `X-Proxy-Secret` still get a bare `403 Forbidden` before any state write or
  Pangolin API call, on every path except `/healthz`, `/favicon.ico`, and the
  `apple-touch-icon` paths.
- **Opening the bare domain now checks in.** Anything that loads it through an
  authenticated Pangolin session counts, such as a bookmark to the domain root
  or a restored browser tab. That grants the same access as any other check-in
  by that user, for the public IP of the network the device is on.
- **iOS home-screen icon fetches no longer count as check-ins.** iOS and Safari
  request `apple-touch-icon` images on their own; they now receive an empty
  `404`.
- **Log alerts.** If you alert or filter on `Root path forbidden` or
  `Invalid path (not .png/.gif)`, update those rules. The first no longer
  appears, and the second is replaced by `[warn] Not a check-in path:`.

### Deploy v3.2.0

Follow the [Deploy](#deploy) steps in the v3.1.0 section, using the image
`ghcr.io/joe-cole1/pangolin-ip-rule-manager:3.2.0` once it is published. Record
the currently deployed image tag or digest first, back up the `/data` volume,
and keep the existing configuration and volume.

### Verify v3.2.0

- Confirm the container becomes healthy and startup logs contain no state-load
  or state-write errors.
- On a phone, open the bare domain (`https://checkin.yourdomain.com/`) through
  normal Pangolin user authentication. Check the HTML result, confirm the log
  shows `New request from … path: /`, and inspect the managed resource's IP
  rule.
- Open an existing link that ends in `.png` or `.gif`. It should still check in.
- If you use the [CSS embed](../README.md#invisible-check-in-via-css), load that
  web UI and confirm the log shows a `New request from …` line for its path.
- Open a path that is not a check-in URL, such as `/not-a-check-in-page`, in a
  browser. It should show the *"Page not found"* page with a link to the
  check-in page, and no rule should be created.

### Roll back from v3.2.0

Follow the [Roll back](#roll-back) steps in the v3.1.0 section with the image
you recorded. No state-format conversion is needed between v3.1.x and v3.2.0.
After rolling back, the bare domain returns `403 Forbidden` again, so anyone
using it must switch to a URL that ends in `.png` or `.gif`, such as
`/checkin.png`.

## v3.1.0: upgrading from v3.0.x

This release adds security and transport hardening, fail-closed `/update` JSON
status codes, stricter startup validation, bounded HTTP worker concurrency with
graceful `SIGTERM` shutdown, state persistence and cleanup concurrency fixes,
IPv4-mapped IPv6 unwrapping, CrowdSec CIDR/socket-proxy hardening, and the
Python 3.14.10 runtime. Valid `v3.0.x` configurations require no new environment
variables, API permissions, Compose settings, or state-file format changes.
Python is included in the image; the Docker host does not need a Python
upgrade.

### Pre-flight checks

Confirm existing `v3.0.x` deployments satisfy these tightened checks before
upgrading:

- **Startup configuration validation (`self_check()`):** Startup now rejects
  non-integer numeric env vars, non-positive or duplicate `RESOURCE_IDS`,
  whitespace-only `PROXY_SHARED_SECRET`, non-`https://` `PANGOLIN_URL`, invalid
  `PANGOLIN_DASHBOARD_URL`, out-of-range `LISTEN_PORT` (`0–65535`), values below
  minimums (`RETENTION_MINUTES < 1`, `CLEANUP_INTERVAL_MINUTES < 1`,
  `RULES_CACHE_TTL_SECONDS < 1`, `CROWDSEC_CACHE_TTL_SECONDS < 1`,
  `RATE_LIMIT_SECONDS < 0`, `REDIRECT_DELAY_SECONDS < 0`), and invalid
  `CROWDSEC_ALLOWLIST_NAME` values when CrowdSec is enabled. Secrets shorter
  than 32 characters emit a prominent startup warning.
- **`/update` JSON status codes:** Automated callers querying `/update?ip=...`
  without `Accept: text/html` now receive HTTP `403` on authorization denial
  and HTTP `502` on Pangolin upstream failure (instead of `200`). CrowdSec
  status remains additive inside HTTP `200` responses when Pangolin succeeds.
- **Outbound HTTP transport:** Pangolin API requests strictly enforce
  `https://` matching `PANGOLIN_URL`, ignore ambient `HTTP_PROXY`/`HTTPS_PROXY`
  environment variables, disable HTTP redirects, and cap responses at 4 MiB.
- **CrowdSec & optional `socket-proxy`:** Host-CIDR removal (`ip/32` /
  `ip/128`) works cleanly without touching broader CIDRs, startup tolerates
  Docker `/version` `403 Forbidden` responses from least-privilege proxies, and
  the reference `socket-proxy` in `docker-compose.yml` now enables `PING: 1`,
  `read_only: true`, `cap_drop: [ALL]`, and resource limits.

### Deploy

1. Record the currently deployed image tag or digest. Stop the app briefly and
   back up its persistent `/data` volume and deployment configuration using your
   normal backup process. Preserve the existing volume throughout the upgrade.
2. After the release image is published, set the app's image to
   `ghcr.io/joe-cole1/pangolin-ip-rule-manager:3.1.0`. Explicit version tags make
   deployment and rollback easier to track than `latest`.
3. Pull the image and recreate only the app service. From the directory
   containing your existing Compose configuration:

   ```sh
   docker compose pull pangolin-ip-rule-manager
   docker compose up -d --no-deps --force-recreate pangolin-ip-rule-manager
   ```

   In Portainer, update the existing stack's image and redeploy with image
   pulling enabled. Keep the existing environment, network, and volume settings.
   A normal container restart does not install a new image. Do not delete the
   data volume or run `docker compose down -v`.
4. Verify the deployment before removing the previous image or backup.

### Verify

- Confirm the container becomes healthy and startup logs contain no state-load
  or state-write errors. Container health alone does not test Pangolin access.
- Open the check-in URL through normal Pangolin user authentication. Check the
  HTML result and inspect the managed resource's IP rule; HTTP 200 or a returned
  image alone does not prove access was granted.
- Confirm the reported public IP is correct, only resources permitted to that
  user gain access, and the saved state reflects the check-in. If CrowdSec is
  enabled, verify its result too.
- Use the [disposable compatibility suite](pangolin-compatibility.md) to exercise
  rule creation, expiry, ownership preservation, and state reload before changing
  Pangolin versions. Proxy authentication still requires the
  [manual proxy checks](../README.md#upgrade-validation).

The state-persistence fix keeps the HTTP handler and cleanup code attached to the
same loaded state. It preserves valid records already on disk, but cannot
reconstruct records or timestamps lost before this upgrade. If you observed
missing registrations or stale expiry times, compare saved state with the rules
on managed resources before relying on their cleanup. An existing rule without
ownership state is treated as external and is not automatically claimed or
deleted by the manager.

### Roll back

Select the previously recorded image tag or digest and repeat the pull/recreate
steps with the same configuration and persistent volume. No state-format
conversion is needed between v3.0.x and v3.1.0 versions. Restore the backup only if the
state itself needs recovery, with the app stopped; restoring it discards
registrations made after that backup. Rolling back also restores that version's
known bugs, including the restart persistence issue in v3.0.1.

## v3.0.0 breaking changes: upgrading from v2.x

These requirements were introduced in **v3.0.0**. They also apply when skipping
directly from v2.x or an older release to v3.1.0. Existing v3 installations that
already completed the migration do not need new credentials or permissions.

1. **Upgrade Badger to v1.4.1 or newer.** It must forward both `Remote-User-Id`
   and `Remote-User` after Pangolin user authentication. Keep the check-in
   resource behind user authentication; PIN, passcode, email, or header-only
   resource authentication does not provide this user identity.
2. **Add List Users to the app's existing organization API key.** In Pangolin,
   open **Organization → API Keys**, select the key, open **Permissions**, enable
   **List Users** under **Organization**, and save. The token value does not
   change, so `PANGOLIN_TOKEN` does not need replacement. Keep the key limited
   to the [documented permissions](../README.md#api-token-permissions); do not
   enable **Allow All** or use a root key. The old **Get Organization User**
   permission is no longer used and may be removed after the upgrade.
3. **Configure the proxy secret.** Follow
   [Set the Pangolin Proxy Secret](../README.md#set-the-pangolin-proxy-secret).
   Set `PROXY_SHARED_SECRET` in the app and the identical value as the check-in
   resource's `X-Proxy-Secret` **Custom Request Header**. Keep the secret out of
   Custom Response Headers and keep the app port private.
4. Back up state, pull the target image, recreate the container, and verify an
   authenticated check-in as described above. A missing prerequisite makes
   check-ins fail closed rather than granting broader access.

For the original release context, see the
[v3.0.0 release notes](https://github.com/joe-cole1/pangolin-ip-rule-manager/releases/tag/v3.0.0).
