"""
Unit tests for crowdsec_connector.py.

All tests use monkeypatch to avoid real subprocess calls. No live CrowdSec
instance or network access is required to run this suite.
"""

import json
import subprocess
import time as _time

import pytest


@pytest.fixture(autouse=True)
def reset_crowdsec_module_state():
    """Reset mutable module-level globals before and after each test.

    crowdsec_connector carries mutable globals — _crowdsec_allowlist_ready,
    _crowdsec_allowlist_last_failed_ts, and _crowdsec_cache — that are mutated
    in place by the functions under test. Resetting them here keeps tests fully
    isolated without requiring a module reload between every case.
    """
    import crowdsec_connector

    with crowdsec_connector._cache_lock:
        crowdsec_connector._crowdsec_allowlist_ready = False
        crowdsec_connector._crowdsec_allowlist_last_failed_ts = 0.0
        crowdsec_connector._crowdsec_cache["ts"] = 0.0
        crowdsec_connector._crowdsec_cache["failed_ts"] = 0.0
        crowdsec_connector._crowdsec_cache["ip_set"] = set()
    yield
    with crowdsec_connector._cache_lock:
        crowdsec_connector._crowdsec_allowlist_ready = False
        crowdsec_connector._crowdsec_allowlist_last_failed_ts = 0.0
        crowdsec_connector._crowdsec_cache["ts"] = 0.0
        crowdsec_connector._crowdsec_cache["failed_ts"] = 0.0
        crowdsec_connector._crowdsec_cache["ip_set"] = set()


# ---------------------------------------------------------------------------
# run_cscli — subprocess wrapper
# ---------------------------------------------------------------------------


def test_run_cscli_success(monkeypatch):
    """Successful run returns (0, stripped-stdout, "")."""
    import crowdsec_connector

    class FakeResult:
        returncode = 0
        stdout = "  output text  "
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: FakeResult())
    rc, out, err = crowdsec_connector.run_cscli(["allowlist", "list"])
    assert rc == 0
    assert out == "output text"
    assert err == ""


def test_run_cscli_nonzero_return(monkeypatch):
    """Non-zero returncode is returned as-is with stderr."""
    import crowdsec_connector

    class FakeResult:
        returncode = 1
        stdout = ""
        stderr = "something failed"

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: FakeResult())
    rc, _out, err = crowdsec_connector.run_cscli(["allowlist", "list"])
    assert rc == 1
    assert err == "something failed"


def test_run_cscli_file_not_found(monkeypatch):
    """FileNotFoundError (cscli not on PATH) returns (127, "", "cscli not found")."""
    import crowdsec_connector

    monkeypatch.setattr(
        subprocess, "run", lambda cmd, **kw: (_ for _ in ()).throw(FileNotFoundError())
    )
    rc, out, err = crowdsec_connector.run_cscli(["allowlist", "list"])
    assert rc == 127
    assert out == ""
    assert "not found" in err


def test_run_cscli_timeout(monkeypatch):
    """TimeoutExpired returns (1, "", non-empty error string)."""
    import crowdsec_connector

    def raise_timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 15)

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    rc, out, err = crowdsec_connector.run_cscli(["allowlist", "list"])
    assert rc == 1
    assert out == ""
    assert err


def test_run_cscli_generic_exception(monkeypatch):
    """Unexpected exception returns (1, "", str(exception))."""
    import crowdsec_connector

    def raise_generic(cmd, **kw):
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(subprocess, "run", raise_generic)
    rc, _out, err = crowdsec_connector.run_cscli(["allowlist", "list"])
    assert rc == 1
    assert "unexpected failure" in err


# ---------------------------------------------------------------------------
# crowdsec_allowlist_exists
# ---------------------------------------------------------------------------


def test_allowlist_exists_found_via_json(monkeypatch):
    """JSON list output containing the name returns True."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (0, '[{"name": "pangolin-ip-rule-manager"}]', ""),
    )
    assert (
        crowdsec_connector.crowdsec_allowlist_exists("pangolin-ip-rule-manager") is True
    )


def test_allowlist_exists_name_not_in_json(monkeypatch):
    """Name absent from JSON list returns False."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (0, '[{"name": "other-list"}]', ""),
    )
    assert (
        crowdsec_connector.crowdsec_allowlist_exists("pangolin-ip-rule-manager")
        is False
    )


def test_allowlist_exists_fallback_text_search(monkeypatch):
    """Falls back to plain-text search when JSON command fails; name in output returns True."""
    import crowdsec_connector

    def fake_run(args):
        if "-o" in args and "json" in args:
            return 1, "", "flag not supported"
        return 0, "pangolin-ip-rule-manager  auto-created", ""

    monkeypatch.setattr(crowdsec_connector, "run_cscli", fake_run)
    assert (
        crowdsec_connector.crowdsec_allowlist_exists("pangolin-ip-rule-manager") is True
    )


def test_allowlist_exists_all_attempts_fail(monkeypatch):
    """All lookup attempts fail — returns False without raising."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: (1, "", "error"))
    assert (
        crowdsec_connector.crowdsec_allowlist_exists("pangolin-ip-rule-manager")
        is False
    )


# ---------------------------------------------------------------------------
# crowdsec_create_allowlist
# ---------------------------------------------------------------------------


def test_create_allowlist_success(monkeypatch):
    """Successful cscli create returns True."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: (0, "", ""))
    assert crowdsec_connector.crowdsec_create_allowlist("test-list") is True


def test_create_allowlist_failure(monkeypatch):
    """Failed cscli create returns False without raising."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "run_cscli", lambda args: (1, "", "permission denied")
    )
    assert crowdsec_connector.crowdsec_create_allowlist("test-list") is False


# ---------------------------------------------------------------------------
# crowdsec_ensure_allowlist
# ---------------------------------------------------------------------------


def test_ensure_allowlist_disabled(monkeypatch):
    """CROWDSEC_ENABLED=False — no subprocess calls, _ready stays False."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", False)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert calls == []
    assert not crowdsec_connector._crowdsec_allowlist_ready


def test_ensure_allowlist_idempotent(monkeypatch):
    """_crowdsec_allowlist_ready=True — second call is a complete no-op."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    crowdsec_connector._crowdsec_allowlist_ready = True
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert calls == []


def test_ensure_allowlist_already_exists(monkeypatch):
    """Allowlist exists — no create call, _ready set True."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_check_connectivity", lambda: None
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_allowlist_exists", lambda name: True
    )
    created = []
    monkeypatch.setattr(
        crowdsec_connector,
        "crowdsec_create_allowlist",
        lambda name: created.append(name) or True,
    )
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert created == []
    assert crowdsec_connector._crowdsec_allowlist_ready


def test_ensure_allowlist_creates_when_missing(monkeypatch):
    """Allowlist missing — create called with configured name, _ready set True."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_check_connectivity", lambda: None
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_allowlist_exists", lambda name: False
    )
    created = []
    monkeypatch.setattr(
        crowdsec_connector,
        "crowdsec_create_allowlist",
        lambda name: created.append(name) or True,
    )
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert created == ["test-list"]
    assert crowdsec_connector._crowdsec_allowlist_ready


def test_ensure_allowlist_create_fails_warns_continues(monkeypatch, capsys):
    """Create fails — WARNING printed, _ready remains False, failed timestamp recorded."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_check_connectivity", lambda: None
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_allowlist_exists", lambda name: False
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_create_allowlist", lambda name: False
    )
    crowdsec_connector.crowdsec_ensure_allowlist()
    with crowdsec_connector._cache_lock:
        assert crowdsec_connector._crowdsec_allowlist_ready is False
        assert crowdsec_connector._crowdsec_allowlist_last_failed_ts > 0.0
    out = capsys.readouterr().out
    assert "WARNING" in out or "warning" in out.lower()


def test_ensure_allowlist_retries_after_cooldown_and_latches(monkeypatch):
    """Failed create enters 60s monotonic cooldown, then retries and latches ready."""
    import crowdsec_connector

    clock = {"now": 100.0}
    monkeypatch.setattr(_time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")

    connectivity_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "_crowdsec_check_connectivity",
        lambda: connectivity_calls.append(1),
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_allowlist_exists", lambda name: False
    )
    create_state = {"ok": False, "calls": 0}

    def fake_create(name):
        create_state["calls"] += 1
        return create_state["ok"]

    monkeypatch.setattr(crowdsec_connector, "crowdsec_create_allowlist", fake_create)

    # First attempt fails -> not ready, failed timestamp stamped
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert create_state["calls"] == 1
    assert len(connectivity_calls) == 1
    assert crowdsec_connector._crowdsec_allowlist_ready is False

    # Within 60s cooldown -> skipped completely
    clock["now"] = 159.0
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert create_state["calls"] == 1
    assert len(connectivity_calls) == 1

    # After 60s cooldown -> retries and latches ready on success
    clock["now"] = 160.0
    create_state["ok"] = True
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert create_state["calls"] == 2
    assert len(connectivity_calls) == 2
    with crowdsec_connector._cache_lock:
        assert crowdsec_connector._crowdsec_allowlist_ready is True
        assert crowdsec_connector._crowdsec_allowlist_last_failed_ts == 0.0

    # Once latched -> subsequent calls are no-ops
    clock["now"] = 300.0
    crowdsec_connector.crowdsec_ensure_allowlist()
    assert create_state["calls"] == 2


# ---------------------------------------------------------------------------
# _crowdsec_refresh_allowlist_ip_set
# ---------------------------------------------------------------------------


def test_refresh_disabled_returns_empty(monkeypatch):
    """CROWDSEC_ENABLED=False — returns empty set without calling run_cscli."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", False)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    result = crowdsec_connector._crowdsec_refresh_allowlist_ip_set()
    assert result == set()
    assert calls == []


def test_refresh_parses_and_updates_cache(monkeypatch):
    """Successful refresh stores parsed IPs in the cache and returns them."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (0, '[{"ip": "1.2.3.4"}, {"ip": "5.6.7.8"}]', ""),
    )
    result = crowdsec_connector._crowdsec_refresh_allowlist_ip_set()
    assert result == {"1.2.3.4", "5.6.7.8"}
    with crowdsec_connector._cache_lock:
        assert crowdsec_connector._crowdsec_cache["ip_set"] == {"1.2.3.4", "5.6.7.8"}
        assert crowdsec_connector._crowdsec_cache["ts"] > 0
        assert crowdsec_connector._crowdsec_cache["failed_ts"] == 0.0


def test_refresh_cscli_fails_preserves_cache_and_sets_failed_guard(monkeypatch):
    """Failed cscli inspect preserves existing cache/ts and stamps failed_ts."""
    import crowdsec_connector

    clock = {"now": 200.0}
    monkeypatch.setattr(_time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    with crowdsec_connector._cache_lock:
        crowdsec_connector._crowdsec_cache["ts"] = 50.0
        crowdsec_connector._crowdsec_cache["ip_set"] = {"9.9.9.9"}

    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: (1, "", "error"))
    result = crowdsec_connector._crowdsec_refresh_allowlist_ip_set()
    assert result == {"9.9.9.9"}
    with crowdsec_connector._cache_lock:
        assert crowdsec_connector._crowdsec_cache["ip_set"] == {"9.9.9.9"}
        assert crowdsec_connector._crowdsec_cache["ts"] == 50.0
        assert crowdsec_connector._crowdsec_cache["failed_ts"] == 200.0


def test_get_crowdsec_ip_set_cached_failed_guard_and_recovery(monkeypatch):
    """Failed inspect guards against immediate re-runs for 5s, then recovers."""
    import crowdsec_connector

    clock = {"now": 100.0}
    monkeypatch.setattr(_time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CACHE_TTL_SECONDS", 3600)

    calls = []
    outcome = {"rc": 1, "out": ""}

    def fake_cscli(args):
        calls.append(args)
        return outcome["rc"], outcome["out"], ""

    monkeypatch.setattr(crowdsec_connector, "run_cscli", fake_cscli)

    # First call attempts inspect and fails -> failed_ts stamped at 100.0
    assert crowdsec_connector._get_crowdsec_ip_set_cached() == set()
    assert len(calls) == 1

    # Within 5s guard -> does not re-invoke cscli
    clock["now"] = 104.9
    assert crowdsec_connector._get_crowdsec_ip_set_cached() == set()
    assert len(calls) == 1

    # After 5s guard -> retries and caches successful result
    clock["now"] = 105.0
    outcome["rc"] = 0
    outcome["out"] = '[{"ip": "1.2.3.4/32"}]'
    assert crowdsec_connector._get_crowdsec_ip_set_cached() == {"1.2.3.4/32"}
    assert len(calls) == 2
    with crowdsec_connector._cache_lock:
        assert crowdsec_connector._crowdsec_cache["ts"] == 105.0
        assert crowdsec_connector._crowdsec_cache["failed_ts"] == 0.0


def test_ip_known_or_refresh_skips_duplicate_refresh_within_failed_guard(monkeypatch):
    """_crowdsec_ip_known_or_refresh obeys the 5s monotonic guard after a failed inspect."""
    import crowdsec_connector

    clock = {"now": 500.0}
    monkeypatch.setattr(_time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")

    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (1, "", "transient"),
    )

    assert crowdsec_connector._crowdsec_ip_known_or_refresh("1.2.3.4") is False
    # Failed inside _get_crowdsec_ip_set_cached; forced refresh must NOT re-run immediately
    assert len(calls) == 1

    # After 5s guard elapses, forced refresh runs again
    clock["now"] = 505.0
    assert crowdsec_connector._crowdsec_ip_known_or_refresh("1.2.3.4") is False
    assert len(calls) == 2


def test_crowdsec_cache_uses_monotonic_not_wall_clock(monkeypatch):
    """All CrowdSec cache and cooldown timestamps use time.monotonic(), never time.time()."""
    import crowdsec_connector

    clock = {"now": 1000.0}
    monkeypatch.setattr(_time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(
        _time,
        "time",
        lambda: (_ for _ in ()).throw(AssertionError("wall-clock time.time() called")),
    )
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_check_connectivity", lambda: None
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_allowlist_exists", lambda name: True
    )
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (
            (0, '[{"ip": "1.2.3.4/32"}]', "") if "inspect" in args else (0, "", "")
        ),
    )

    crowdsec_connector.crowdsec_ensure_allowlist()
    assert crowdsec_connector._crowdsec_ip_known_or_refresh("1.2.3.4") is True
    crowdsec_connector.crowdsec_add_ip("5.6.7.8")
    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")


# ---------------------------------------------------------------------------
# _crowdsec_ip_known_or_refresh
# ---------------------------------------------------------------------------


def test_ip_known_in_cache_no_refresh(monkeypatch):
    """IP found in cache — returns True without triggering a refresh."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: {"1.2.3.4"}
    )
    refresh_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "_crowdsec_refresh_allowlist_ip_set",
        lambda: refresh_calls.append(1) or set(),
    )
    assert crowdsec_connector._crowdsec_ip_known_or_refresh("1.2.3.4") is True
    assert refresh_calls == []


def test_ip_not_in_cache_refresh_finds_it(monkeypatch):
    """IP absent from cache — refresh called, IP found in result."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: set()
    )
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_refresh_allowlist_ip_set", lambda: {"1.2.3.4"}
    )
    assert crowdsec_connector._crowdsec_ip_known_or_refresh("1.2.3.4") is True


def test_ip_not_in_cache_refresh_also_empty(monkeypatch):
    """IP absent from cache and absent from refresh — returns False."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: set()
    )
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_refresh_allowlist_ip_set", lambda: set()
    )
    assert crowdsec_connector._crowdsec_ip_known_or_refresh("1.2.3.4") is False


# ---------------------------------------------------------------------------
# crowdsec_add_ip
# ---------------------------------------------------------------------------


def test_add_ip_disabled(monkeypatch):
    """CROWDSEC_ENABLED=False — no subprocess calls."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", False)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_add_ip("1.2.3.4")
    assert calls == []


def test_add_ip_already_present_skips_cscli(monkeypatch):
    """IP already known (cache/refresh) — cscli add is not called."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: True
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_add_ip("1.2.3.4")
    assert not any("add" in " ".join(c) for c in calls)


def test_add_ip_success_stores_in_cache(monkeypatch):
    """Successful add — cscli called with 'add' args, IP stored in cache."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: False
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_add_ip("1.2.3.4")
    assert any("add" in " ".join(c) for c in calls)
    with crowdsec_connector._cache_lock:
        assert "1.2.3.4" in crowdsec_connector._crowdsec_cache["ip_set"]


def test_add_ip_retry_on_transient_failure(monkeypatch):
    """First attempt fails, second succeeds — no exception, 2 attempts made."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: False
    )
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    attempts = {"n": 0}

    def fake_run(args):
        attempts["n"] += 1
        return (1, "", "transient") if attempts["n"] < 2 else (0, "", "")

    monkeypatch.setattr(crowdsec_connector, "run_cscli", fake_run)
    crowdsec_connector.crowdsec_add_ip("1.2.3.4")
    assert attempts["n"] == 2


def test_add_ip_all_retries_exhausted_raises(monkeypatch):
    """All 3 add attempts fail and IP absent from refresh — RuntimeError raised."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: False
    )
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_refresh_allowlist_ip_set", lambda: set()
    )
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: (1, "", "error"))
    with pytest.raises(RuntimeError, match="failed to add"):
        crowdsec_connector.crowdsec_add_ip("1.2.3.4")


def test_add_ip_all_retries_fail_but_ip_appears_in_refresh(monkeypatch):
    """All retries fail but IP found in post-failure refresh — no exception (idempotent add)."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: False
    )
    monkeypatch.setattr(
        crowdsec_connector,
        "_crowdsec_refresh_allowlist_ip_set",
        lambda: {"1.2.3.4"},
    )
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    monkeypatch.setattr(
        crowdsec_connector, "run_cscli", lambda args: (1, "", "already exists")
    )
    crowdsec_connector.crowdsec_add_ip("1.2.3.4")  # must not raise


# ---------------------------------------------------------------------------
# crowdsec_remove_ip
# ---------------------------------------------------------------------------


def test_remove_ip_disabled(monkeypatch):
    """CROWDSEC_ENABLED=False — no subprocess calls."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", False)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert calls == []


def test_remove_ip_not_in_cache_or_refresh_skips(monkeypatch):
    """IP absent from cache and refresh — no removal attempted."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: set()
    )
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_refresh_allowlist_ip_set", lambda: set()
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert calls == []


def test_remove_ip_present_in_cache_removes_and_updates_cache(monkeypatch):
    """IP found in cache — remove called, IP discarded from cache."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: {"1.2.3.4"}
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    # Pre-populate the actual cache so the post-removal discard finds something
    with crowdsec_connector._cache_lock:
        crowdsec_connector._crowdsec_cache["ip_set"] = {"1.2.3.4"}
    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert any("remove" in " ".join(c) for c in calls)
    with crowdsec_connector._cache_lock:
        assert "1.2.3.4" not in crowdsec_connector._crowdsec_cache["ip_set"]


def test_remove_ip_found_only_in_refresh(monkeypatch):
    """IP absent from cache but found in refresh — removal still attempted."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: set()
    )
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_refresh_allowlist_ip_set", lambda: {"1.2.3.4"}
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert any("remove" in " ".join(c) for c in calls)


def _use_fake_allowlist(monkeypatch, entries, *, remove_rc=0, inspect=None):
    """Use a fake cscli whose `remove` and `inspect` can fail. Returns its calls."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    calls = []

    def fake_cscli(args):
        calls.append(args[1])
        if args[1] == "inspect":
            if inspect is not None:
                return inspect
            return 0, json.dumps({"items": [{"value": e} for e in entries]}), ""
        if remove_rc == 0:
            entries.discard(args[3])
        return remove_rc, "", "error" if remove_rc else ""

    monkeypatch.setattr(crowdsec_connector, "run_cscli", fake_cscli)
    return calls


def test_remove_ip_all_retries_fail_raises(monkeypatch):
    """The entry is still there after every attempt, so the caller must retry later."""
    import crowdsec_connector

    calls = _use_fake_allowlist(monkeypatch, {"1.2.3.4"}, remove_rc=1)
    with pytest.raises(RuntimeError, match="could not confirm removal"):
        crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert calls.count("remove") == 3


def test_remove_ip_failure_is_ignored_if_entry_is_already_gone(monkeypatch):
    """The cache is stale: someone else already removed the entry."""
    import crowdsec_connector

    _use_fake_allowlist(monkeypatch, set(), remove_rc=1)
    with crowdsec_connector._cache_lock:
        crowdsec_connector._crowdsec_cache["ts"] = _time.monotonic()
        crowdsec_connector._crowdsec_cache["ip_set"] = {"1.2.3.4"}
    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")


@pytest.mark.parametrize("inspect", [(1, "", "error"), (0, "", ""), (0, "oops", "")])
def test_remove_ip_raises_when_the_allowlist_cannot_be_read(monkeypatch, inspect):
    """An unreadable allowlist does not prove that the IP is gone."""
    import crowdsec_connector

    calls = _use_fake_allowlist(monkeypatch, {"1.2.3.4"}, inspect=inspect)
    for _ in range(2):  # The second call reuses the recent failed refresh.
        with pytest.raises(RuntimeError, match="could not confirm removal"):
            crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert "remove" not in calls


# ---------------------------------------------------------------------------
# _validate_ip
# ---------------------------------------------------------------------------


def test_validate_ip_valid_ipv4():
    """Valid IPv4 address passes without raising."""
    import crowdsec_connector

    crowdsec_connector._validate_ip("1.2.3.4")


def test_validate_ip_valid_ipv6():
    """Valid IPv6 address passes without raising."""
    import crowdsec_connector

    crowdsec_connector._validate_ip("2001:db8::1")


def test_validate_ip_hostname_raises():
    """Non-IP hostname raises ValueError."""
    import crowdsec_connector

    with pytest.raises(ValueError, match="invalid IP address"):
        crowdsec_connector._validate_ip("not-an-ip")


def test_validate_ip_flag_like_raises():
    """Flag-like string raises ValueError — prevents flag injection via cscli arguments."""
    import crowdsec_connector

    with pytest.raises(ValueError, match="invalid IP address"):
        crowdsec_connector._validate_ip("--output")


def test_validate_ip_empty_raises():
    """Empty string raises ValueError."""
    import crowdsec_connector

    with pytest.raises(ValueError):
        crowdsec_connector._validate_ip("")


# ---------------------------------------------------------------------------
# _validate_allowlist_name
# ---------------------------------------------------------------------------


def test_validate_allowlist_name_valid():
    """Standard alphanumeric-hyphen name passes without raising."""
    import crowdsec_connector

    crowdsec_connector._validate_allowlist_name("pangolin-ip-rule-manager")


def test_validate_allowlist_name_underscores():
    """Name with underscores passes without raising."""
    import crowdsec_connector

    crowdsec_connector._validate_allowlist_name("my_allowlist_1")


def test_validate_allowlist_name_empty_raises():
    """Empty name raises ValueError."""
    import crowdsec_connector

    with pytest.raises(ValueError, match="invalid CrowdSec allowlist name"):
        crowdsec_connector._validate_allowlist_name("")


def test_validate_allowlist_name_spaces_raises():
    """Name containing spaces raises ValueError."""
    import crowdsec_connector

    with pytest.raises(ValueError, match="invalid CrowdSec allowlist name"):
        crowdsec_connector._validate_allowlist_name("my list")


def test_validate_allowlist_name_flag_like_raises():
    """Name starting with '--' raises ValueError."""
    import crowdsec_connector

    with pytest.raises(ValueError, match="invalid CrowdSec allowlist name"):
        crowdsec_connector._validate_allowlist_name("--dry-run")


def test_validate_allowlist_name_too_long_raises():
    """Name longer than 63 chars raises ValueError."""
    import crowdsec_connector

    with pytest.raises(ValueError, match="invalid CrowdSec allowlist name"):
        crowdsec_connector._validate_allowlist_name("a" * 64)


# ---------------------------------------------------------------------------
# crowdsec_add_ip — IP validation guard
# ---------------------------------------------------------------------------


def test_add_ip_invalid_raises_before_subprocess(monkeypatch):
    """Non-IP string raises ValueError before any subprocess call."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    with pytest.raises(ValueError, match="invalid IP address"):
        crowdsec_connector.crowdsec_add_ip("not-an-ip")
    assert calls == []


def test_add_ip_flag_like_raises_before_subprocess(monkeypatch):
    """Flag-like string raises ValueError before any subprocess call."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    with pytest.raises(ValueError, match="invalid IP address"):
        crowdsec_connector.crowdsec_add_ip("--output")
    assert calls == []


# ---------------------------------------------------------------------------
# crowdsec_remove_ip — IP validation guard
# ---------------------------------------------------------------------------


def test_remove_ip_invalid_raises_before_subprocess(monkeypatch):
    """Non-IP string raises ValueError before any subprocess call."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    with pytest.raises(ValueError, match="invalid IP address"):
        crowdsec_connector.crowdsec_remove_ip("not-an-ip")
    assert calls == []


# ---------------------------------------------------------------------------
# crowdsec_ensure_allowlist — startup warnings and name validation
# ---------------------------------------------------------------------------


def test_ensure_allowlist_warns_on_empty_prefix(monkeypatch, capsys):
    """Empty CROWDSEC_CMD_PREFIX with CrowdSec enabled prints a WARNING."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "")
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_check_connectivity", lambda: None
    )
    monkeypatch.setattr(
        crowdsec_connector, "crowdsec_allowlist_exists", lambda name: True
    )
    crowdsec_connector.crowdsec_ensure_allowlist()
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "CROWDSEC_CMD_PREFIX" in out


def test_ensure_allowlist_invalid_name_raises(monkeypatch):
    """Invalid CROWDSEC_ALLOWLIST_NAME raises ValueError before allowlist check."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "bad name!")
    exists_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "crowdsec_allowlist_exists",
        lambda name: exists_calls.append(name) or False,
    )
    with pytest.raises(ValueError, match="invalid CrowdSec allowlist name"):
        crowdsec_connector.crowdsec_ensure_allowlist()
    assert exists_calls == []
    assert not crowdsec_connector._crowdsec_allowlist_ready


# ---------------------------------------------------------------------------
# _crowdsec_check_connectivity — staged checks
# ---------------------------------------------------------------------------


def test_check_connectivity_full_success(monkeypatch, capsys):
    """All three stages pass — Docker API, container running, cscli OK."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )

    def fake_docker(args):
        if args[0] == "version":
            return 0, "26.1.3", ""
        if args[0] == "inspect":
            return 0, "true", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(crowdsec_connector, "_run_docker_cmd", fake_docker)
    monkeypatch.setattr(
        crowdsec_connector, "run_cscli", lambda args: (0, "v1.6.3\nextra", "")
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "Docker API OK" in out
    assert "26.1.3" in out
    assert "crowdsec' is running" in out
    assert "cscli OK" in out
    assert "v1.6.3" in out


def test_check_connectivity_docker_api_failure(monkeypatch, capsys):
    """Stage 1 fails — Docker API unreachable; DOCKER_HOST shown; stages 2 and 3 skipped."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )
    monkeypatch.setenv("DOCKER_HOST", "tcp://socket-proxy:2375")
    docker_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "_run_docker_cmd",
        lambda args: docker_calls.append(args) or (1, "", "connection refused"),
    )
    cscli_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: cscli_calls.append(args) or (0, "", ""),
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "Docker API unreachable" in out
    assert "tcp://socket-proxy:2375" in out
    assert len(docker_calls) == 1  # only the version call; inspect skipped
    assert cscli_calls == []  # stage 3 skipped after stage 1 failure


def test_check_connectivity_container_not_found(monkeypatch, capsys):
    """Stage 1 passes, stage 2 fails (container absent); stage 3 skipped."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )

    def fake_docker(args):
        if args[0] == "version":
            return 0, "26.1.3", ""
        return 1, "", "No such container: crowdsec"

    monkeypatch.setattr(crowdsec_connector, "_run_docker_cmd", fake_docker)
    cscli_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: cscli_calls.append(args) or (0, "", ""),
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "not found" in out
    assert "crowdsec" in out
    assert cscli_calls == []


def test_check_connectivity_container_stopped(monkeypatch, capsys):
    """Stage 1 passes, stage 2 finds container stopped; stage 3 skipped."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )

    def fake_docker(args):
        if args[0] == "version":
            return 0, "26.1.3", ""
        return 0, "false", ""  # container exists but not running

    monkeypatch.setattr(crowdsec_connector, "_run_docker_cmd", fake_docker)
    cscli_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: cscli_calls.append(args) or (0, "", ""),
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "not running" in out
    assert cscli_calls == []


def test_check_connectivity_cscli_failure(monkeypatch, capsys):
    """Stages 1 and 2 pass; stage 3 (cscli) fails — warning names both config knobs."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )

    def fake_docker(args):
        if args[0] == "version":
            return 0, "26.1.3", ""
        return 0, "true", ""

    monkeypatch.setattr(crowdsec_connector, "_run_docker_cmd", fake_docker)
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (1, "", "cscli: not found"),
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "cscli check failed" in out
    assert "DOCKER_HOST" in out
    assert "CROWDSEC_CMD_PREFIX" in out


def test_check_connectivity_non_docker_prefix_success(monkeypatch, capsys):
    """Non-docker prefix — stages 1 and 2 are skipped; only cscli is checked."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "")
    docker_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "_run_docker_cmd",
        lambda args: docker_calls.append(args) or (0, "", ""),
    )
    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: (0, "v1.6.3", ""))
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert docker_calls == []
    assert "cscli OK" in out
    assert "v1.6.3" in out


def test_check_connectivity_non_docker_prefix_failure(monkeypatch, capsys):
    """Non-docker prefix — stages 1 and 2 skipped; cscli failure logged as warning."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "")
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (127, "", "cscli not found"),
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "cscli check failed" in out


def test_check_connectivity_stage1_403_proceeds_to_stages_2_and_3(monkeypatch, capsys):
    """Stage 1 returning HTTP 403 Forbidden logs info (no WARNING) and runs Stages 2 & 3."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )
    docker_calls = []

    def fake_docker(args):
        docker_calls.append(args)
        if args[0] == "version":
            return 1, "", "Error response from daemon: 403 Forbidden"
        if args[0] == "inspect":
            return 0, "true", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(crowdsec_connector, "_run_docker_cmd", fake_docker)
    cscli_calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: cscli_calls.append(args) or (0, "v1.6.3", ""),
    )
    crowdsec_connector._crowdsec_check_connectivity()
    out = capsys.readouterr().out
    assert "WARNING" not in out
    assert "403" in out
    assert docker_calls == [
        ["version", "--format", "{{.Server.Version}}"],
        ["inspect", "--format", "{{.State.Running}}", "--", "crowdsec"],
    ]
    assert cscli_calls == [["version"]]
    assert "crowdsec' is running" in out
    assert "cscli OK" in out


def test_check_connectivity_stage2_uses_end_of_options_separator(monkeypatch):
    """Stage 2 docker inspect passes '--' before container name."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec -- -crowdsec"
    )
    docker_calls = []

    def fake_docker(args):
        docker_calls.append(args)
        if args[0] == "version":
            return 0, "26.1.3", ""
        return 0, "true", ""

    monkeypatch.setattr(crowdsec_connector, "_run_docker_cmd", fake_docker)
    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: (0, "v1.6.3", ""))
    crowdsec_connector._crowdsec_check_connectivity()
    assert docker_calls[1] == [
        "inspect",
        "--format",
        "{{.State.Running}}",
        "--",
        "-crowdsec",
    ]


# ---------------------------------------------------------------------------
# Canonicalization and CIDR matching regression tests
# ---------------------------------------------------------------------------


def test_validate_ip_returns_canonical_forms():
    """_validate_ip returns canonical IPv4 and compressed IPv6 strings."""
    import crowdsec_connector

    assert crowdsec_connector._validate_ip("1.2.3.4") == "1.2.3.4"
    assert (
        crowdsec_connector._validate_ip("2001:0db8:0000:0000:0000:0000:0000:0001")
        == "2001:db8::1"
    )


def test_add_ip_canonicalizes_ipv6_for_cli_and_cache(monkeypatch):
    """crowdsec_add_ip passes canonical IPv6 to cscli and stores canonical form in cache."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: False
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )

    crowdsec_connector.crowdsec_add_ip("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert calls[0][:4] == ["allowlist", "add", "test-list", "2001:db8::1"]
    with crowdsec_connector._cache_lock:
        assert "2001:db8::1" in crowdsec_connector._crowdsec_cache["ip_set"]


@pytest.mark.parametrize(
    ("input_ip", "refreshed_entries"),
    [
        ("1.2.3.4", {"1.2.3.4/32"}),
        ("1.2.3.4", {"1.2.3.0/24"}),
        ("2001:0db8::0001", {"2001:db8::1"}),
        ("2001:0db8::0001", {"2001:db8::1/128"}),
        ("2001:0db8::0001", {"2001:db8::/64"}),
    ],
)
def test_add_ip_post_retry_refresh_matches_cidr_and_canonical_ipv6(
    monkeypatch, input_ip, refreshed_entries
):
    """Post-retry refresh fallback matches /32, /128, broader CIDRs, and canonical IPv6."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(crowdsec_connector, "crowdsec_ensure_allowlist", lambda: None)
    monkeypatch.setattr(
        crowdsec_connector, "_crowdsec_ip_known_or_refresh", lambda ip: False
    )
    monkeypatch.setattr(
        crowdsec_connector,
        "_crowdsec_refresh_allowlist_ip_set",
        lambda: refreshed_entries,
    )
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    monkeypatch.setattr(
        crowdsec_connector, "run_cscli", lambda args: (1, "", "already exists")
    )
    crowdsec_connector.crowdsec_add_ip(input_ip)  # must not raise


@pytest.mark.parametrize(
    ("input_ip", "expected_cli_ip", "cached_entries"),
    [
        ("1.2.3.4", "1.2.3.4", {"1.2.3.4/32", "1.2.3.0/24"}),
        ("2001:0db8::0001", "2001:db8::1", {"2001:db8::1/128", "2001:db8::/64"}),
    ],
)
def test_remove_ip_matches_host_cidr_in_cache_and_preserves_broader_cidr(
    monkeypatch, input_ip, expected_cli_ip, cached_entries
):
    """crowdsec_remove_ip removes /32 and /128 host CIDRs while preserving broader CIDRs."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    with crowdsec_connector._cache_lock:
        crowdsec_connector._crowdsec_cache["ts"] = _time.monotonic()
        crowdsec_connector._crowdsec_cache["ip_set"] = set(cached_entries)
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )

    crowdsec_connector.crowdsec_remove_ip(input_ip)
    assert calls == [["allowlist", "remove", "test-list", expected_cli_ip]]
    with crowdsec_connector._cache_lock:
        remaining = crowdsec_connector._crowdsec_cache["ip_set"]
        assert remaining == (
            cached_entries - {f"{expected_cli_ip}/32", f"{expected_cli_ip}/128"}
        )


def test_remove_ip_matches_host_cidr_in_refresh_and_evicts(monkeypatch):
    """crowdsec_remove_ip removes /32 found only via refresh and evicts it from cache."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: (
            (0, '[{"value": "1.2.3.4/32"}]', "") if "inspect" in args else (0, "", "")
        ),
    )

    crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    with crowdsec_connector._cache_lock:
        assert crowdsec_connector._crowdsec_cache["ip_set"] == set()


@pytest.mark.parametrize(
    ("input_ip", "broader_entries"),
    [
        ("1.2.3.4", {"1.2.3.0/24"}),
        ("2001:db8::1", {"2001:db8::/64"}),
    ],
)
def test_remove_ip_skips_broader_admin_cidrs(monkeypatch, input_ip, broader_entries):
    """crowdsec_remove_ip never matches broader admin CIDRs (/24, /64) for removal."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "test-list")
    monkeypatch.setattr(
        crowdsec_connector, "_get_crowdsec_ip_set_cached", lambda: set(broader_entries)
    )
    monkeypatch.setattr(
        crowdsec_connector,
        "_crowdsec_refresh_allowlist_ip_set",
        lambda: set(broader_entries),
    )
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )

    crowdsec_connector.crowdsec_remove_ip(input_ip)
    assert calls == []


def test_remove_ip_invalid_allowlist_name_raises_before_subprocess(monkeypatch):
    """crowdsec_remove_ip validates CROWDSEC_ALLOWLIST_NAME before running cscli."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ENABLED", True)
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_ALLOWLIST_NAME", "bad name!")
    calls = []
    monkeypatch.setattr(
        crowdsec_connector,
        "run_cscli",
        lambda args: calls.append(args) or (0, "", ""),
    )
    with pytest.raises(ValueError, match="invalid CrowdSec allowlist name"):
        crowdsec_connector.crowdsec_remove_ip("1.2.3.4")
    assert calls == []


# ---------------------------------------------------------------------------
# Phase 4 / Batch 10 — Helper Refactors
# ---------------------------------------------------------------------------


def test_parse_cmd_prefix_variants(monkeypatch, capsys):
    """_parse_cmd_prefix splits valid commands, handles empty, and only warns when requested."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "")
    assert crowdsec_connector._parse_cmd_prefix(warn=True) == []

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )
    assert crowdsec_connector._parse_cmd_prefix(warn=False) == [
        "docker",
        "exec",
        "crowdsec",
    ]

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec 'unterminated"
    )
    assert crowdsec_connector._parse_cmd_prefix(warn=False) == [
        "docker exec 'unterminated"
    ]
    assert capsys.readouterr().out == ""

    assert crowdsec_connector._parse_cmd_prefix(warn=True) == [
        "docker exec 'unterminated"
    ]
    assert "WARNING" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (" 1.2.3.4 ", "1.2.3.4"),
        (" 2001:0db8::0001 ", "2001:db8::1"),
        ("192.0.2.5/24", "192.0.2.0/24"),
        ("not-an-ip", None),
    ],
)
def test_parse_ip_or_cidr_variants(raw, expected):
    """_parse_ip_or_cidr canonicalizes IPs/CIDRs and returns None on invalid input."""
    import crowdsec_connector

    assert crowdsec_connector._parse_ip_or_cidr(raw) == expected


def test_run_cscli_with_retry_backoff_and_exhaustion(monkeypatch):
    """_run_cscli_with_retry retries with exponential backoff and stops on rc=0 or exhaustion."""
    import crowdsec_connector

    sleeps: list[float] = []
    monkeypatch.setattr(_time, "sleep", lambda secs: sleeps.append(secs))

    results = iter([(1, "", "transient"), (0, "ok", "")])
    monkeypatch.setattr(crowdsec_connector, "run_cscli", lambda args: next(results))
    rc, out, err = crowdsec_connector._run_cscli_with_retry(
        ["allowlist", "add"], action="add"
    )
    assert (rc, out, err) == (0, "ok", "")
    assert sleeps == [1.0]

    sleeps.clear()
    monkeypatch.setattr(
        crowdsec_connector, "run_cscli", lambda args: (2, "", "still failing")
    )
    rc2, out2, err2 = crowdsec_connector._run_cscli_with_retry(
        ["allowlist", "remove"], action="remove"
    )
    assert (rc2, out2, err2) == (2, "", "still failing")
    assert sleeps == [1.0, 2.0]


def test_allowlist_exists_legacy_plural_json_fallback(monkeypatch):
    """crowdsec_allowlist_exists tries legacy 'allowlists' JSON when 'allowlist' fails."""
    import crowdsec_connector

    seen_cmds: list[list[str]] = []

    def fake_run(args):
        seen_cmds.append(args)
        if args == ["allowlist", "list", "-o", "json"]:
            return 1, "", "unknown command"
        if args == ["allowlists", "list", "-o", "json"]:
            return 0, '[{"name": "my-list"}]', ""
        return 1, "", "unexpected"

    monkeypatch.setattr(crowdsec_connector, "run_cscli", fake_run)
    assert crowdsec_connector.crowdsec_allowlist_exists("my-list") is True
    assert seen_cmds == [
        ["allowlist", "list", "-o", "json"],
        ["allowlists", "list", "-o", "json"],
    ]


# ---------------------------------------------------------------------------
# _build_cscli_cmd and _parse_crowdsec_entries_from_json
# ---------------------------------------------------------------------------


def test_build_cscli_cmd_no_prefix(monkeypatch):
    """Without a CMD_PREFIX, result must be [bin] + args."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "")
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CSCLI_BIN", "cscli")
    result = crowdsec_connector._build_cscli_cmd(["allowlist", "list"])
    assert result == ["cscli", "allowlist", "list"]


def test_build_cscli_cmd_with_single_word_prefix(monkeypatch):
    """Single-word CMD_PREFIX must be prepended as one element."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "sudo")
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CSCLI_BIN", "cscli")
    result = crowdsec_connector._build_cscli_cmd(["allowlist", "list"])
    assert result == ["sudo", "cscli", "allowlist", "list"]


def test_build_cscli_cmd_with_multi_word_prefix(monkeypatch):
    """Multi-word CMD_PREFIX must be shell-split into separate elements."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec crowdsec"
    )
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CSCLI_BIN", "cscli")
    result = crowdsec_connector._build_cscli_cmd(
        ["allowlist", "add", "my-list", "1.2.3.4"]
    )
    assert result == [
        "docker",
        "exec",
        "crowdsec",
        "cscli",
        "allowlist",
        "add",
        "my-list",
        "1.2.3.4",
    ]


def test_build_cscli_cmd_custom_bin(monkeypatch):
    """Custom CROWDSEC_CSCLI_BIN path must appear in the command."""
    import crowdsec_connector

    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CMD_PREFIX", "")
    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CSCLI_BIN", "/usr/local/bin/cscli"
    )
    result = crowdsec_connector._build_cscli_cmd(["allowlist", "list"])
    assert result == ["/usr/local/bin/cscli", "allowlist", "list"]


def test_build_cscli_cmd_malformed_prefix_warns_and_falls_back(monkeypatch, capsys):
    """Malformed prefix (unterminated quote) logs a WARNING and falls back to single token."""
    import crowdsec_connector

    monkeypatch.setattr(
        crowdsec_connector, "CROWDSEC_CMD_PREFIX", "docker exec 'crowdsec"
    )
    monkeypatch.setattr(crowdsec_connector, "CROWDSEC_CSCLI_BIN", "cscli")
    result = crowdsec_connector._build_cscli_cmd(["allowlist", "list"])
    assert result[0] == "docker exec 'crowdsec"
    assert result[-2:] == ["allowlist", "list"]
    out = capsys.readouterr().out
    assert "WARNING" in out


def test_parse_crowdsec_list_of_strings():
    """Plain list of IP strings must be parsed correctly."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '["1.2.3.4", "5.6.7.8"]'
    )
    assert result == {"1.2.3.4", "5.6.7.8"}


def test_parse_crowdsec_list_of_dicts_ip_key():
    """List of dicts with 'ip' key must extract IP values."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '[{"ip": "1.2.3.4"}, {"ip": "5.6.7.8"}]'
    )
    assert result == {"1.2.3.4", "5.6.7.8"}


def test_parse_crowdsec_list_of_dicts_value_key():
    """List of dicts with 'value' key must extract IP values."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '[{"value": "9.9.9.9"}]'
    )
    assert result == {"9.9.9.9"}


def test_parse_crowdsec_dict_with_entries_key():
    """Dict with 'entries' key containing IP list must be parsed."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '{"entries": ["1.1.1.1", "2.2.2.2"]}'
    )
    assert result == {"1.1.1.1", "2.2.2.2"}


def test_parse_crowdsec_dict_with_ips_key():
    """Dict with 'ips' key must be parsed."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '{"ips": ["3.3.3.3"]}'
    )
    assert result == {"3.3.3.3"}


def test_parse_crowdsec_cidr_normalised_to_network_address():
    """CIDR notation must be accepted and normalised to the canonical CIDR block."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json('["10.0.0.5/24"]')
    assert result == {"10.0.0.0/24"}


def test_parse_crowdsec_invalid_json_returns_empty():
    """Malformed JSON must return an empty set without raising."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json("not json at all")
    assert result == set()


def test_parse_crowdsec_invalid_ip_skipped():
    """Invalid IP strings in the list must be silently skipped."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '["1.2.3.4", "not-an-ip", "5.6.7.8"]'
    )
    assert result == {"1.2.3.4", "5.6.7.8"}


def test_parse_crowdsec_empty_list():
    """Empty list must return empty set."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json("[]")
    assert result == set()


def test_parse_crowdsec_unknown_structure_returns_empty():
    """Dict with no recognised key must return empty set."""
    import crowdsec_connector

    result = crowdsec_connector._parse_crowdsec_entries_from_json(
        '{"unknown_key": ["1.2.3.4"]}'
    )
    assert result == set()
