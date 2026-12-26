"""Static checks for the CrowdSec socket proxy rules in docker-compose.yml.

scripts/socket_proxy_smoke.py tests the same rules with HAProxy and Docker.
"""

import json
import re

import pytest

import crowdsec_connector
from scripts.socket_proxy_smoke import COMPOSE_FILE, enable_socket_proxy

ENABLED = enable_socket_proxy(COMPOSE_FILE.read_text())
ALLOWLIST = "pangolin-ip-rule-manager"


def acl(name):
    """Return one ACL's pattern, with Compose's '$$' unescaped."""
    pattern = re.search(rf"acl {name} \S+ -m reg '(.+)'$", ENABLED, re.MULTILINE)
    return re.compile(pattern.group(1).replace("$$", "$"))


def exec_body(command, **changes):
    """Build the request body the docker CLI sends for 'docker exec crowdsec ...'."""
    fields = {
        "User": "",
        "Privileged": False,
        "Tty": False,
        "AttachStdin": False,
        "AttachStderr": True,
        "AttachStdout": True,
        "DetachKeys": "",
        "Env": None,
        "WorkingDir": "",
        "Cmd": command,
    }
    return json.dumps({**fields, **changes}, separators=(",", ":"))


def test_socket_proxy_block_is_disabled_by_default():
    compose = COMPOSE_FILE.read_text()
    assert "\n  socket-proxy:" not in compose
    assert "\n  socket-proxy:\n    image: tecnativa/docker-socket-proxy:" in ENABLED
    assert "\nnetworks:\n  socket-proxy:\n    internal: true\n" in ENABLED
    assert "\n      DOCKER_HOST: tcp://socket-proxy:2375\n" in ENABLED
    assert "\n    networks:\n      - default\n      - socket-proxy\n" in ENABLED


def test_every_cscli_command_the_app_runs_is_allowed(monkeypatch):
    sent = []

    def fake_cscli(args):
        sent.append(args)
        # Fail lookups so the plural and plain-text fallbacks run too.
        return (1, "", "") if "list" in args else (0, "", "")

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec x")
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", ALLOWLIST)
    monkeypatch.setattr(crowdsec_connector, "_crowdsec_allowlist_ready", False)
    monkeypatch.setattr(crowdsec_connector, "_crowdsec_allowlist_last_failed_ts", 0.0)
    monkeypatch.setattr(
        crowdsec_connector,
        "_crowdsec_cache",
        {"ts": 0.0, "failed_ts": 0.0, "ip_set": set()},
    )
    monkeypatch.setattr(
        crowdsec_connector, "_run_docker_cmd", lambda args: (0, "true", "")
    )
    monkeypatch.setattr(crowdsec_connector, "run_cscli", fake_cscli)
    for ip in ("1.1.1.1", "2606:4700:4700::1111"):
        crowdsec_connector.crowdsec_add_ip(ip)
        crowdsec_connector.crowdsec_remove_ip(ip)

    kinds = {args[1] if len(args) > 1 else args[0] for args in sent}
    assert kinds == {"version", "list", "create", "inspect", "add", "remove"}
    allowed = acl("cscli_command")
    for args in sent:
        assert allowed.search(exec_body(["cscli", *args])), args


@pytest.mark.parametrize(
    "body",
    [
        exec_body(["sh"]),
        exec_body(["cscli", "version"], Privileged=True),
        exec_body(["cscli", "version"], User="0"),
        exec_body(["cscli", "version"], Env=["A=B"]),
        exec_body(["cscli", "version"], ConsoleSize=[1, 1]),
        # Docker decodes field names case-insensitively and keeps the last one.
        exec_body(["cscli", "version"], cmd=["sh"]),
        exec_body(["cscli", "version"], privileged=True),
        exec_body(["cscli", "version"]) + '{"Cmd":["sh"]}',
        exec_body(["cscli", "bouncers", "list"]),
        exec_body(["cscli", "allowlist", "delete", ALLOWLIST]),
        exec_body(["cscli", "allowlist", "add", ALLOWLIST, "0.0.0.0/0", "-d", "x"]),
        exec_body(["cscli", "allowlist", "inspect", "--config", "-o", "json"]),
        exec_body(["cscli", "allowlist", "inspect", ALLOWLIST, "-o", "json", "-c"]),
    ],
)
def test_other_exec_requests_are_refused(body):
    assert not acl("cscli_command").search(body)


@pytest.mark.parametrize(
    "path",
    [
        "/v1.47/containers/create",
        "/v1.47/containers/json",
        "/v1.47/containers/portainer/exec",
        "/v1.47/containers/crowdsec2/exec",
        "/v1.47/containers/crowdsec/../portainer/exec",
        "/v1.47/containers/crowdsec/archive",
        "/v1.47/containers/crowdsec/start",
        "/v1.47/events",
        "/v1.47/images/create",
    ],
)
def test_other_docker_paths_are_refused(path):
    names = ("ping", "crowdsec_lookup", "crowdsec_exec", "exec_start", "exec_result")
    assert not any(acl(name).search(path) for name in names)


def test_rules_deny_by_default():
    rules = re.findall(r"^ +(http-request .+)$", ENABLED, re.MULTILINE)
    assert rules == [
        "http-request allow if METH_GET ping",
        "http-request allow if METH_GET crowdsec_lookup",
        "http-request allow if METH_POST crowdsec_exec cscli_command",
        "http-request allow if METH_POST exec_start",
        "http-request allow if METH_GET exec_result",
        "http-request deny",
    ]
