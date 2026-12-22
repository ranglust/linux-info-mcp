import pytest

import linux_info_mcp.tools.raid as mod
from linux_info_mcp.ssh import SshResult

OK = SshResult(stdout=b"out", stderr=b"", exit_code=0, truncated=False, duration_ms=1)
TRUNC = SshResult(stdout=b"x", stderr=b"", exit_code=0, truncated=True, duration_ms=1)


def _stub(monkeypatch, result=OK):
    captured = {}

    def fake(host, cmd):
        captured["host"] = host
        captured["cmd"] = cmd
        return result

    monkeypatch.setattr(mod, "run_ssh", fake)
    return captured


def test_all_tools_registered():
    assert {t.name for t in mod.TOOLS} == {"mdstat", "mdadm_detail", "mdadm_examine", "hwraid"}


def test_mdstat_has_parser():
    spec = next(t for t in mod.TOOLS if t.name == "mdstat")
    assert spec.parser is not None


# ---------------------------------------------------------------------------
# device validator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("good", ["/dev/md0", "/dev/md/data", "/dev/sda1", "/dev/nvme0n1p2"])
def test_md_device_accepts(good):
    assert mod._validate_md_device(good) == good


@pytest.mark.parametrize(
    "bad",
    [
        "-oProxyCommand=evil",
        "--zero-superblock",
        "/dev/md0;rm -rf /",
        "/dev/md0\n",
        "/dev/md0\x00",
        "/dev/md0 /dev/sda",
        "/dev/$(id)",
        "/dev/../etc/shadow",
        "/etc/passwd",
        "md0",
        "/dev/",
        "",
        None,
        5,
    ],
)
def test_md_device_rejects(bad):
    with pytest.raises(ValueError):
        mod._validate_md_device(bad)


# ---------------------------------------------------------------------------
# mdstat
# ---------------------------------------------------------------------------


def test_mdstat(monkeypatch):
    cap = _stub(monkeypatch)
    out = mod.handle_mdstat({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C cat /proc/mdstat"
    assert out["stdout"] == "out" and out["exit_code"] == 0


def test_mdstat_truncation(monkeypatch):
    _stub(monkeypatch, TRUNC)
    assert mod.handle_mdstat({"host": "h1"})["truncated"] is True


# ---------------------------------------------------------------------------
# mdadm_detail / mdadm_examine
# ---------------------------------------------------------------------------


def test_mdadm_detail_scan_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_mdadm_detail({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C mdadm --detail --scan"


def test_mdadm_detail_scan_verbose(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_mdadm_detail({"host": "h1", "verbose": True})
    assert cap["cmd"] == "LC_ALL=C mdadm --detail --scan --verbose"


def test_mdadm_detail_device_export(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_mdadm_detail({"host": "h1", "device": "/dev/md0", "export": True})
    assert cap["cmd"] == "LC_ALL=C mdadm --detail --export /dev/md0"


def test_mdadm_detail_export_requires_device(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_mdadm_detail({"host": "h1", "export": True})


def test_mdadm_detail_rejects_injection(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_mdadm_detail({"host": "h1", "device": "--stop"})


def test_mdadm_detail_truncation(monkeypatch):
    _stub(monkeypatch, TRUNC)
    assert mod.handle_mdadm_detail({"host": "h1"})["truncated"] is True


def test_mdadm_examine_scan_default(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_mdadm_examine({"host": "h1"})
    assert cap["cmd"] == "LC_ALL=C mdadm --examine --scan"


def test_mdadm_examine_device(monkeypatch):
    cap = _stub(monkeypatch)
    mod.handle_mdadm_examine({"host": "h1", "device": "/dev/sda1", "verbose": True})
    assert cap["cmd"] == "LC_ALL=C mdadm --examine --verbose /dev/sda1"


def test_mdadm_examine_rejects_non_bool(monkeypatch):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_mdadm_examine({"host": "h1", "verbose": "true"})


# ---------------------------------------------------------------------------
# hwraid
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args,expected",
    [
        ({"cli": "storcli64", "query": "summary"}, "LC_ALL=C storcli64 /call show nolog"),
        (
            {"cli": "storcli64", "query": "controllers", "json": True},
            "LC_ALL=C storcli64 /call show all J nolog",
        ),
        (
            {"cli": "perccli64", "query": "virtual_drives", "controller": 0},
            "LC_ALL=C perccli64 /c0/vall show all nolog",
        ),
        (
            {"cli": "storcli", "query": "physical_drives"},
            "LC_ALL=C storcli /call/eall/sall show all nolog",
        ),
        (
            {"cli": "/opt/MegaRAID/storcli/storcli64", "query": "battery", "controller": 1},
            "LC_ALL=C /opt/MegaRAID/storcli/storcli64 /c1/bbu show all nolog",
        ),
        ({"cli": "perccli", "query": "cachevault"}, "LC_ALL=C perccli /call/cv show all nolog"),
        ({"cli": "ssacli", "query": "summary"}, "LC_ALL=C ssacli ctrl all show config"),
        ({"cli": "ssacli", "query": "status"}, "LC_ALL=C ssacli ctrl all show status"),
        ({"cli": "ssacli", "query": "all"}, "LC_ALL=C ssacli ctrl all show config detail"),
        (
            {"cli": "ssacli", "query": "controllers", "controller": 0},
            "LC_ALL=C ssacli ctrl slot=0 show detail",
        ),
        (
            {"cli": "ssacli", "query": "physical_drives", "controller": 3},
            "LC_ALL=C ssacli ctrl slot=3 pd all show detail",
        ),
        (
            {"cli": "ssacli", "query": "virtual_drives", "controller": 3},
            "LC_ALL=C ssacli ctrl slot=3 ld all show detail",
        ),
        ({"cli": "arcconf", "query": "summary"}, "LC_ALL=C arcconf LIST nologs"),
        ({"cli": "arcconf", "query": "all"}, "LC_ALL=C arcconf GETCONFIG 1 AL nologs"),
        (
            {"cli": "arcconf", "query": "physical_drives", "controller": 2},
            "LC_ALL=C arcconf GETCONFIG 2 PD nologs",
        ),
        (
            {"cli": "arcconf", "query": "virtual_drives"},
            "LC_ALL=C arcconf GETCONFIG 1 LD nologs",
        ),
        ({"cli": "arcconf", "query": "controllers"}, "LC_ALL=C arcconf GETCONFIG 1 AD nologs"),
    ],
)
def test_hwraid_presets(monkeypatch, args, expected):
    cap = _stub(monkeypatch)
    mod.handle_hwraid({"host": "h1", **args})
    assert cap["cmd"] == expected


@pytest.mark.parametrize(
    "args",
    [
        {"cli": "megacli", "query": "summary"},
        {"cli": "storcli64;id", "query": "summary"},
        {"cli": "/usr/bin/storcli64", "query": "summary"},
        {"cli": "sh", "query": "summary"},
        {"cli": None, "query": "summary"},
        {"cli": "storcli64", "query": "status"},
        {"cli": "storcli64", "query": "delete"},
        {"cli": "storcli64", "query": "/c0 set"},
        {"cli": "storcli64", "query": None},
        {"cli": "storcli64", "query": "summary", "controller": -1},
        {"cli": "storcli64", "query": "summary", "controller": 64},
        {"cli": "storcli64", "query": "summary", "controller": "0"},
        {"cli": "storcli64", "query": "summary", "controller": True},
        {"cli": "storcli64", "query": "summary", "json": "yes"},
        {"cli": "ssacli", "query": "battery"},
        {"cli": "ssacli", "query": "summary", "json": True},
        {"cli": "ssacli", "query": "physical_drives"},
        {"cli": "ssacli", "query": "virtual_drives"},
        {"cli": "arcconf", "query": "status"},
        {"cli": "arcconf", "query": "all", "controller": 0},
        {"cli": "arcconf", "query": "all", "json": True},
    ],
)
def test_hwraid_rejects(monkeypatch, args):
    _stub(monkeypatch)
    with pytest.raises(ValueError):
        mod.handle_hwraid({"host": "h1", **args})


def test_hwraid_truncation(monkeypatch):
    _stub(monkeypatch, TRUNC)
    out = mod.handle_hwraid({"host": "h1", "cli": "storcli64", "query": "summary"})
    assert out["truncated"] is True


def test_hwraid_megaraid_always_nolog():
    for q in sorted(mod._HWRAID_QUERIES["megaraid"]):
        assert mod.build_remote_cmd_hwraid(cli="storcli64", query=q).endswith(" nolog")


def test_hwraid_arcconf_always_nologs():
    for q in sorted(mod._HWRAID_QUERIES["arcconf"]):
        assert mod.build_remote_cmd_hwraid(cli="arcconf", query=q).endswith(" nologs")
