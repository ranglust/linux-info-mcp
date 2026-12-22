import pytest

import linux_info_mcp.tools.zfs as mod
from linux_info_mcp.ssh import SshResult

OK = SshResult(stdout=b"out", stderr=b"", exit_code=0, truncated=False, duration_ms=1)

INJECTION = [
    "-oProxyCommand=evil",
    "tank;rm -rf /",
    "tank\n",
    "tank\x00",
    "tank$(id)",
    "tank`id`",
    "tank pool",
    "../etc",
    "",
]


def _stub(monkeypatch, result=OK):
    captured = {}

    def fake(host, cmd):
        captured["host"] = host
        captured["cmd"] = cmd
        return result

    monkeypatch.setattr(mod, "run_ssh", fake)
    return captured


def test_all_tools_registered():
    names = {t.name for t in mod.TOOLS}
    assert names == {
        "zpool_status",
        "zpool_list",
        "zpool_iostat",
        "zpool_get",
        "zpool_history",
        "zpool_events",
        "zfs_list",
        "zfs_get",
        "zfs_snapshots",
    }


# ---------------------------------------------------------------------------
# validators
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [*INJECTION, "1tank", None, 5])
def test_pool_rejects(bad):
    with pytest.raises(ValueError):
        mod._validate_pool(bad)


@pytest.mark.parametrize("good", ["tank", "rpool", "data-01", "z.pool_1:a"])
def test_pool_accepts(good):
    assert mod._validate_pool(good) == good


@pytest.mark.parametrize(
    "good",
    ["tank", "tank/home", "tank/home/user@daily-2026-12-01", "rpool/ROOT/debian", "tank/a#bm1"],
)
def test_dataset_accepts(good):
    assert mod._validate_dataset(good) == good


@pytest.mark.parametrize(
    "bad",
    [
        *INJECTION,
        "tank//x",
        "tank/",
        "/tank",
        "tank@a@b",
        "tank@",
        "tank/x y",
        "-r",
        "a" * 256,
        None,
    ],
)
def test_dataset_rejects(bad):
    with pytest.raises(ValueError):
        mod._validate_dataset(bad)


@pytest.mark.parametrize(
    "bad", [[], ["Name"], ["-o"], ["used;id"], ["used,refer"], ["a\n"], "used", [5]]
)
def test_props_rejects(bad):
    with pytest.raises(ValueError):
        mod._validate_props(bad)


def test_props_accepts_user_and_at_props():
    props = ["name", "used", "com.sun:auto-snapshot", "written@snap1", "userused@root"]
    assert mod._validate_props(props) == props


def test_props_max_count():
    with pytest.raises(ValueError):
        mod._validate_props(["used"] * 33)


# ---------------------------------------------------------------------------
# zpool_status
# ---------------------------------------------------------------------------


def test_zpool_status_default(monkeypatch):
    cap = _stub(monkeypatch)
    out = mod.handle_zpool_status({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zpool status"
    assert out == {
        "stdout": "out",
        "stderr": "",
        "exit_code": 0,
        "truncated": False,
        "stderr_truncated": False,
    }


def test_zpool_status_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_status(
        {
            "host": "h1",
            "pool": "tank",
            "verbose": True,
            "unhealthy_only": True,
            "full_paths": True,
            "resolve_links": True,
            "parsable": True,
            "trim": True,
            "slow_ios": True,
            "dedup": True,
            "json": True,
        }
    )
    assert cap["cmd"] == "LC_ALL=C zpool status -v -x -P -L -p -t -s -D -j -- tank"


@pytest.mark.parametrize("bad", INJECTION)
def test_zpool_status_rejects_pool(monkeypatch, bad):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zpool_status({"host": "h1", "pool": bad})


def test_zpool_status_rejects_non_bool(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zpool_status({"host": "h1", "verbose": "yes"})


def test_zpool_status_rejects_bad_host(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zpool_status({"host": "-oProxyCommand=evil"})


def test_zpool_status_truncation(monkeypatch):
    _stub(
        monkeypatch,
        SshResult(stdout=b"x", stderr=b"", exit_code=0, truncated=True, duration_ms=1),
    )
    assert mod.handle_zpool_status({"host": "h1"})["truncated"] is True


# ---------------------------------------------------------------------------
# zpool_list
# ---------------------------------------------------------------------------


def test_zpool_list_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_list({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zpool list"


def test_zpool_list_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_list(
        {
            "host": "h1",
            "pool": "tank",
            "verbose": True,
            "scripted": True,
            "parsable": True,
            "json": True,
            "properties": ["name", "size", "health"],
        }
    )
    assert cap["cmd"] == "LC_ALL=C zpool list -v -H -p -j -o name,size,health -- tank"


def test_zpool_list_rejects_prop_injection(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zpool_list({"host": "h1", "properties": ["name;reboot"]})


# ---------------------------------------------------------------------------
# zpool_iostat
# ---------------------------------------------------------------------------


def test_zpool_iostat_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_iostat({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zpool iostat"


def test_zpool_iostat_interval_defaults_count_1(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_iostat({"host": "h1", "interval": 2})
    assert cap["cmd"] == "LC_ALL=C zpool iostat -- 2 1"


def test_zpool_iostat_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_iostat(
        {
            "host": "h1",
            "pool": "tank",
            "verbose": True,
            "latency": True,
            "queue": True,
            "parsable": True,
            "scripted": True,
            "skip_first": True,
            "interval": 1,
            "count": 5,
        }
    )
    assert cap["cmd"] == "LC_ALL=C zpool iostat -v -l -q -p -H -y -- tank 1 5"


@pytest.mark.parametrize(
    "extra",
    [
        {"count": 3},
        {"skip_first": True},
        {"interval": 0},
        {"interval": 11},
        {"interval": 1, "count": 0},
        {"interval": 1, "count": 21},
        {"interval": 5, "count": 5},
        {"interval": True},
        {"interval": "1"},
    ],
)
def test_zpool_iostat_rejects(monkeypatch, extra):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zpool_iostat({"host": "h1", **extra})


def test_zpool_iostat_numeric_pool_rejected():
    with pytest.raises(ValueError):
        mod._validate_pool("10")


# ---------------------------------------------------------------------------
# zpool_get
# ---------------------------------------------------------------------------


def test_zpool_get_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_get({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zpool get -- all"


def test_zpool_get_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_get(
        {
            "host": "h1",
            "properties": ["ashift", "autotrim"],
            "pool": "tank",
            "scripted": True,
            "parsable": True,
        }
    )
    assert cap["cmd"] == "LC_ALL=C zpool get -H -p -- ashift,autotrim tank"


# ---------------------------------------------------------------------------
# zpool_history / zpool_events
# ---------------------------------------------------------------------------


def test_zpool_history_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_history({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zpool history | tail -n 200"


def test_zpool_history_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_history(
        {"host": "h1", "pool": "tank", "internal": True, "long": True, "tail_lines": 50}
    )
    assert cap["cmd"] == "LC_ALL=C zpool history -i -l -- tank | tail -n 50"


@pytest.mark.parametrize("bad", [0, 10001, True, "10"])
def test_zpool_history_rejects_tail(monkeypatch, bad):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zpool_history({"host": "h1", "tail_lines": bad})


def test_zpool_events_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_events({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zpool events | tail -n 200"


def test_zpool_events_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zpool_events(
        {"host": "h1", "pool": "tank", "verbose": True, "scripted": True, "tail_lines": 10}
    )
    assert cap["cmd"] == "LC_ALL=C zpool events -v -H -- tank | tail -n 10"


def test_zpool_events_never_clears_or_follows():
    # -c clears the event log (mutation); -f follows forever. Neither may be reachable.
    assert "clear" not in mod.ZPOOL_EVENTS_SCHEMA["properties"]
    assert "follow" not in mod.ZPOOL_EVENTS_SCHEMA["properties"]
    cmd = mod.build_remote_cmd_zpool_events(pool="tank", verbose=True, scripted=True)
    assert " -c" not in cmd and " -f" not in cmd


def test_zpool_events_schema_closed():
    assert mod.ZPOOL_EVENTS_SCHEMA["additionalProperties"] is False


# ---------------------------------------------------------------------------
# zfs_list
# ---------------------------------------------------------------------------


def test_zfs_list_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_list({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zfs list"


def test_zfs_list_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_list(
        {
            "host": "h1",
            "dataset": "tank/home",
            "recursive": True,
            "depth": 2,
            "types": ["filesystem", "volume"],
            "properties": ["name", "used", "avail", "mountpoint"],
            "sort": "used",
            "scripted": True,
            "parsable": True,
            "json": True,
        }
    )
    assert cap["cmd"] == (
        "LC_ALL=C zfs list -r -H -p -j -d 2 -t filesystem,volume "
        "-o name,used,avail,mountpoint -s used -- tank/home"
    )


def test_zfs_list_sort_desc(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_list({"host": "h1", "sort_desc": "used"})
    assert cap["cmd"] == "LC_ALL=C zfs list -S used"


def test_zfs_list_sort_mutex(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zfs_list({"host": "h1", "sort": "used", "sort_desc": "name"})


@pytest.mark.parametrize(
    "extra",
    [
        {"types": ["pool"]},
        {"types": []},
        {"types": "snapshot"},
        {"depth": -1},
        {"depth": 65},
        {"sort": "-x"},
        {"sort": "used;id"},
        {"dataset": "tank;rm -rf /"},
        {"dataset": "-r"},
    ],
)
def test_zfs_list_rejects(monkeypatch, extra):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zfs_list({"host": "h1", **extra})


# ---------------------------------------------------------------------------
# zfs_get
# ---------------------------------------------------------------------------


def test_zfs_get_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_get({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C zfs get -- all"


def test_zfs_get_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_get(
        {
            "host": "h1",
            "properties": ["compression", "compressratio"],
            "dataset": "tank",
            "recursive": True,
            "depth": 1,
            "types": ["filesystem"],
            "sources": ["local", "received"],
            "scripted": True,
            "parsable": True,
            "json": True,
        }
    )
    assert cap["cmd"] == (
        "LC_ALL=C zfs get -r -H -p -j -d 1 -t filesystem -s local,received "
        "-- compression,compressratio tank"
    )


def test_zfs_get_rejects_bad_source(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zfs_get({"host": "h1", "sources": ["evil"]})


# ---------------------------------------------------------------------------
# zfs_snapshots
# ---------------------------------------------------------------------------


def test_zfs_snapshots_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_snapshots({"host": "h1"})
    assert cap["cmd"] == (
        "LC_ALL=C zfs list -H -t snapshot -o name,used,refer,creation -s creation | tail -n 100"
    )


def test_zfs_snapshots_dataset_non_recursive(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_snapshots({"host": "h1", "dataset": "tank/home"})
    assert cap["cmd"] == (
        "LC_ALL=C zfs list -H -t snapshot -o name,used,refer,creation -s creation "
        "-d 1 -- tank/home | tail -n 100"
    )


def test_zfs_snapshots_all_flags(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_zfs_snapshots(
        {
            "host": "h1",
            "dataset": "tank",
            "recursive": True,
            "properties": ["name", "creation"],
            "parsable": True,
            "tail_lines": 5,
        }
    )
    assert cap["cmd"] == (
        "LC_ALL=C zfs list -H -t snapshot -p -o name,creation -s creation -r -- tank | tail -n 5"
    )


def test_zfs_snapshots_recursive_requires_dataset(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_zfs_snapshots({"host": "h1", "recursive": True})


def test_zfs_snapshots_truncation(monkeypatch):
    _stub(
        monkeypatch,
        SshResult(stdout=b"x", stderr=b"", exit_code=0, truncated=True, duration_ms=1),
    )
    assert mod.handle_zfs_snapshots({"host": "h1"})["truncated"] is True
