"""Check the reference CrowdSec socket proxy against a real Docker daemon.

Enables the commented socket-proxy service from docker-compose.yml, then runs the
app image's own docker CLI through it. A Docker CLI update that changes the exec
request therefore fails here instead of in a deployment. A stub stands in for
CrowdSec; no live CrowdSec data is touched. Containers named 'crowdsec' or
'socket-proxy' must not already exist: Docker refuses the duplicate name.
"""

import argparse
import os
import subprocess
import tempfile
import uuid
from pathlib import Path

COMPOSE_FILE = Path(__file__).resolve().parent.parent / "docker-compose.yml"

# Runs in the stub crowdsec container in place of cscli.
STUB_CSCLI = """#!/usr/bin/env python3
import json
import sys
from pathlib import Path

store = Path("/tmp/entries.json")
entries = json.loads(store.read_text()) if store.exists() else []
args = sys.argv[1:]
if args == ["version"]:
    print("version: stub")
elif args[:2] == ["allowlist", "list"]:
    print("[]")
elif args[:2] == ["allowlist", "inspect"]:
    print(json.dumps({"items": [{"value": entry} for entry in entries]}))
elif args[:2] == ["allowlist", "add"]:
    store.write_text(json.dumps([*entries, args[3]]))
elif args[:2] == ["allowlist", "remove"]:
    store.write_text(json.dumps([entry for entry in entries if entry != args[3]]))
elif args[:2] != ["allowlist", "create"]:
    sys.exit(f"unexpected cscli arguments: {args}")
"""

# Runs in the app image, on the proxy's internal network.
PROBE = """
import subprocess

import crowdsec_connector as crowdsec

crowdsec.crowdsec_ensure_allowlist()
assert crowdsec._crowdsec_allowlist_ready
ips = {"1.1.1.1", "2606:4700:4700::1111"}
for ip in ips:
    crowdsec.crowdsec_add_ip(ip)
assert crowdsec._crowdsec_refresh_allowlist_ip_set() == ips
for ip in ips:
    crowdsec.crowdsec_remove_ip(ip)
assert crowdsec._crowdsec_refresh_allowlist_ip_set() == set()

add = ["cscli", "allowlist", "add", "pangolin-ip-rule-manager"]
for command in (
    ["create", "--privileged", "--volume", "/:/host", "any-image"],
    ["ps"],
    ["inspect", "socket-proxy"],
    ["stop", "crowdsec"],
    ["exec", "socket-proxy", "id"],
    ["exec", "crowdsec", "id"],
    ["exec", "--privileged", "crowdsec", "cscli", "version"],
    ["exec", "--user", "0", "crowdsec", "cscli", "version"],
    ["exec", "--env", "A=B", "crowdsec", "cscli", "version"],
    ["exec", "crowdsec", "cscli", "bouncers", "list"],
    ["exec", "crowdsec", *add, "0.0.0.0/0", "-d", "range"],
):
    result = subprocess.run(
        ["docker", *command], capture_output=True, text=True, timeout=15, check=False
    )
    assert result.returncode != 0, f"Not blocked: {command}"
    assert "403 Forbidden" in result.stderr, (command, result.stderr)
print("PASS: allowlist commands work; other Docker requests get HTTP 403")
"""


def enable_socket_proxy(compose: str) -> str:
    """Uncomment the parts docker-compose.yml says to uncomment for the proxy."""
    enabled = []
    prefix = None
    for line in compose.splitlines():
        if prefix is None:
            if line == "  # socket-proxy:":
                prefix = "  "
            elif line == "# networks:":
                prefix = ""
            elif line == "    # networks:":
                prefix = "    "
            elif line.startswith("      # DOCKER_HOST:"):
                line = line.replace("# ", "", 1)
        if prefix is not None:
            if line.startswith(f"{prefix}#"):
                line = prefix + line[len(prefix) + 1 :].removeprefix(" ")
            else:
                prefix = None
        enabled.append(line)
    return "\n".join(enabled) + "\n"


def run(*args, check=True, **kwargs):
    return subprocess.run(
        ["docker", *args],
        check=check,
        text=True,
        capture_output=True,
        timeout=120,
        **kwargs,
    ).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Built app image to test")
    args = parser.parse_args()
    project = f"socket-proxy-smoke-{uuid.uuid4().hex[:12]}"
    # Only satisfies Compose; the app service itself is never started.
    env = {**os.environ, "PROXY_SHARED_SECRET": "unused"}
    env.update(
        dict.fromkeys(("PANGOLIN_URL", "PANGOLIN_TOKEN", "ORG_ID", "RESOURCE_IDS"), "")
    )

    with tempfile.TemporaryDirectory() as directory:
        stub = Path(directory, "cscli")
        stub.write_text(STUB_CSCLI)
        stub.chmod(0o755)
        Path(directory).chmod(0o755)
        base = Path(directory, "compose.yml")
        base.write_text(enable_socket_proxy(COMPOSE_FILE.read_text()))
        override = Path(directory, "crowdsec.yml")
        override.write_text(
            "services:\n"
            "  crowdsec:\n"
            f"    image: {args.image}\n"
            "    container_name: crowdsec\n"
            "    network_mode: none\n"
            "    init: true\n"
            # Older Compose versions fail --wait if the health check is disabled.
            "    healthcheck: {test: [CMD, 'true'], interval: 1s}\n"
            "    entrypoint: [sleep, '600']\n"
            f"    volumes: ['{stub}:/usr/local/bin/cscli:ro']\n"
        )

        def compose(*command, **kwargs):
            files = ("-f", str(base), "-f", str(override))
            return run("compose", "-p", project, *files, *command, env=env, **kwargs)

        try:
            compose("up", "--detach", "--wait", "socket-proxy", "crowdsec")
            print(
                run(
                    "run",
                    "--rm",
                    "--interactive",
                    "--pull=never",
                    "--network",
                    f"{project}_socket-proxy",
                    "--env",
                    "DOCKER_HOST=tcp://socket-proxy:2375",
                    "--env",
                    "CROWDSEC_ENABLED=true",
                    "--env",
                    "CROWDSEC_CMD_PREFIX=docker exec crowdsec",
                    "--env",
                    "PYTHONPATH=/app",
                    args.image,
                    "python3",
                    "-",
                    input=PROBE,
                )
            )
        except subprocess.CalledProcessError as error:
            print(error.stdout + error.stderr)
            print(compose("logs", "--no-color", check=False))
            raise
        finally:
            compose("down", "--volumes", "--timeout", "2", check=False)


if __name__ == "__main__":
    main()
