import pytest

from linux_info_mcp.tools._parsers import parse_df, parse_free, parse_mdstat, parse_zpool_list

# ---------------------------------------------------------------------------
# parse_df
# ---------------------------------------------------------------------------

_DF_NORMAL = """\
Filesystem     1K-blocks    Used Available Use% Mounted on
/dev/sda1       41252336 8765432  30387654  23% /
tmpfs            8192000       0   8192000   0% /dev/shm
"""

_DF_SPACES = """\
Filesystem     1K-blocks   Used Available Use% Mounted on
/dev/sdb1        1024000 512000    512000  50% /mnt/my backup
"""

_DF_HEADER_ONLY = "Filesystem     1K-blocks    Used Available Use% Mounted on\n"


def test_parse_df_normal_rows():
    rows = parse_df(_DF_NORMAL)
    assert rows == [
        {
            "fs": "/dev/sda1",
            "blocks_1k": 41252336,
            "used_1k": 8765432,
            "avail_1k": 30387654,
            "use_pct": 23,
            "mount": "/",
        },
        {
            "fs": "tmpfs",
            "blocks_1k": 8192000,
            "used_1k": 0,
            "avail_1k": 8192000,
            "use_pct": 0,
            "mount": "/dev/shm",
        },
    ]


def test_parse_df_mount_with_spaces_preserved():
    rows = parse_df(_DF_SPACES)
    assert len(rows) == 1
    assert rows[0]["mount"] == "/mnt/my backup"


def test_parse_df_header_only_returns_empty():
    assert parse_df(_DF_HEADER_ONLY) == []


def test_parse_df_empty_returns_empty():
    assert parse_df("") == []
    assert parse_df("   \n  \n") == []


def test_parse_df_unexpected_header_raises():
    with pytest.raises(ValueError):
        parse_df("Size Used Avail\n/dev/sda1 10 5 5\n")


def test_parse_df_garbage_raises():
    with pytest.raises(ValueError):
        parse_df("complete nonsense\nwith no header\n")


def test_parse_df_skips_wrapped_short_line():
    # df wraps a long fs name onto its own line; the wrapped line has < 6 fields.
    wrapped = (
        "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
        "/dev/mapper/a-really-long-volume-name\n"
        "                41252336 8765432  30387654  23% /data\n"
    )
    rows = parse_df(wrapped)
    # Second physical line (numbers only) has 5 fields -> skipped; wrapped name line skipped.
    assert all("mount" in r for r in rows)


# ---------------------------------------------------------------------------
# parse_free
# ---------------------------------------------------------------------------

_FREE_STANDARD = """\
              total        used        free      shared  buff/cache   available
Mem:       16384000     4096000     8192000      256000     4096000    11800000
Swap:       2048000           0     2048000
"""

_FREE_WIDE = """\
              total        used        free      shared     buffers       cache   available
Mem:       16384000     4096000     8000000      256000      512000     3584000    11800000
Swap:       2048000           0     2048000
"""

_FREE_MULTISAMPLE = """\
              total        used        free      shared  buff/cache   available
Mem:       16384000     4096000     8192000      256000     4096000    11800000
Swap:       2048000           0     2048000

              total        used        free      shared  buff/cache   available
Mem:       16384000     4200000     8088000      256000     4096000    11700000
Swap:       2048000           0     2048000
"""

_FREE_NO_SWAP = """\
              total        used        free      shared  buff/cache   available
Mem:       16384000     4096000     8192000      256000     4096000    11800000
"""


def test_parse_free_standard_layout():
    samples = parse_free(_FREE_STANDARD)
    assert samples == [
        {
            "mem": {
                "total": 16384000,
                "used": 4096000,
                "free": 8192000,
                "shared": 256000,
                "buff_cache": 4096000,
                "available": 11800000,
            },
            "swap": {"total": 2048000, "used": 0, "free": 2048000},
        }
    ]


def test_parse_free_wide_layout_splits_buffers_cache():
    samples = parse_free(_FREE_WIDE)
    assert len(samples) == 1
    mem = samples[0]["mem"]
    assert mem["buffers"] == 512000
    assert mem["cache"] == 3584000
    assert "buff_cache" not in mem


def test_parse_free_multisample_returns_list():
    samples = parse_free(_FREE_MULTISAMPLE)
    assert len(samples) == 2
    assert samples[0]["mem"]["used"] == 4096000
    assert samples[1]["mem"]["used"] == 4200000


def test_parse_free_missing_swap():
    samples = parse_free(_FREE_NO_SWAP)
    assert len(samples) == 1
    assert "swap" not in samples[0]


def test_parse_free_garbage_no_exception():
    assert parse_free("random text with no colon\nlines here") == []
    # "Mem:" with non-numeric values must not raise.
    assert parse_free("Mem: abc def ghi") == []


def test_parse_free_empty():
    assert parse_free("") == []


# ---------------------------------------------------------------------------
# parse_mdstat
# ---------------------------------------------------------------------------

_MDSTAT = """\
Personalities : [raid1] [raid6] [raid5] [raid4] [linear]
md0 : active raid1 sdb1[1] sda1[0]
      1048512 blocks super 1.2 [2/2] [UU]
      bitmap: 0/1 pages [0KB], 65536KB chunk

md1 : active raid5 sdd[3](S) sdc[2] sdb[1](F) sda[0]
      2930133504 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [U_U]
      [==>..................]  recovery = 12.6% (132096/1048512) finish=0.6min speed=22016K/sec

md2 : active (auto-read-only) raid1 sdf[1] sde[0]
      976630464 blocks super 1.2 [2/2] [UU]
        resync=PENDING

md127 : inactive sdg[0](S)
      976630488 blocks super 1.2

md3 : active linear sdh[0] sdi[1]
      1953260544 blocks super 1.2 0k rounding

unused devices: <none>
"""


def test_parse_mdstat_full():
    out = parse_mdstat(_MDSTAT)
    assert out["personalities"] == ["raid1", "raid6", "raid5", "raid4", "linear"]
    assert out["unused_devices"] == "<none>"
    names = [a["name"] for a in out["arrays"]]
    assert names == ["md0", "md1", "md2", "md127", "md3"]
    md0, md1, md2, md127, md3 = out["arrays"]

    assert md0["level"] == "raid1" and md0["state"] == "active"
    assert md0["devices"] == [
        {"name": "sdb1", "role": 1, "flags": []},
        {"name": "sda1", "role": 0, "flags": []},
    ]
    assert md0["blocks"] == 1048512 and md0["metadata"] == "1.2"
    assert (md0["raid_disks"], md0["active_disks"], md0["status"]) == (2, 2, "UU")
    assert md0["degraded"] is False
    assert md0["bitmap"] == "0/1 pages [0KB], 65536KB chunk"
    assert md0["sync"] is None

    assert md1["degraded"] is True
    assert md1["failed"] == ["sdb"] and md1["spares"] == ["sdd"]
    assert md1["status"] == "U_U"
    assert md1["sync"] == {
        "action": "recovery",
        "percent": 12.6,
        "done": 132096,
        "total": 1048512,
        "finish": "0.6min",
        "speed": "22016K/sec",
    }

    assert md2["read_only"] == "auto-read-only"
    assert md2["sync"] == {"action": "resync", "state": "PENDING"}
    assert md2["degraded"] is False

    assert md127["state"] == "inactive" and md127["level"] is None
    assert md127["devices"] == [{"name": "sdg", "role": 0, "flags": ["S"]}]
    assert md127["spares"] == ["sdg"]

    assert md3["level"] == "linear" and md3["raid_disks"] is None
    assert md3["degraded"] is False


def test_parse_mdstat_no_arrays():
    out = parse_mdstat("Personalities : \nunused devices: <none>\n")
    assert out == {"personalities": [], "arrays": [], "unused_devices": "<none>"}


@pytest.mark.parametrize("bad", ["", "garbage\n", "md0 : active raid1 sda[0]\n"])
def test_parse_mdstat_rejects_non_mdstat(bad):
    with pytest.raises(ValueError):
        parse_mdstat(bad)


def test_parse_mdstat_ignores_junk_lines():
    out = parse_mdstat("Personalities : [raid1]\nweird line\nmd0 : active raid1 sda[0]\n zzz\n")
    assert out["arrays"][0]["devices"] == [{"name": "sda", "role": 0, "flags": []}]


# ---------------------------------------------------------------------------
# parse_zpool_list
# ---------------------------------------------------------------------------

_ZPL_DEFAULT = """\
NAME     SIZE  ALLOC   FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT
backup  3.98T  2.38T  1.60T        -         -    10%    59%  1.00x    ONLINE  -
home     298G   132G   166G        -         -    30%    44%  1.00x    ONLINE  -
"""

_ZPL_PARSABLE = """\
NAME           SIZE         ALLOC          FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT
home   319975063552        288358400  319686705152        -         -      0      0   1.00    ONLINE  -
"""

_ZPL_VERBOSE = """\
NAME                       SIZE  ALLOC   FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT
tank                      3.98T  2.38T  1.60T        -         -    10%    59%  1.00x    ONLINE  -
  mirror-0                3.98T  2.38T  1.60T        -         -    10%  59.8%      -    ONLINE
    sda                       -      -      -        -         -      -      -      -    ONLINE
logs                          -      -      -        -         -      -      -      -         -
  nvme0n1                  100G   1.0G    99G        -         -     0%  1.00%      -    ONLINE
"""


def test_zpool_list_default():
    rows = parse_zpool_list(_ZPL_DEFAULT)
    assert [r["name"] for r in rows] == ["backup", "home"]
    assert rows[0]["size"] == "3.98T"
    assert rows[0]["frag"] == "10%"
    assert rows[0]["health"] == "ONLINE"
    assert rows[0]["ckpoint"] is None and rows[0]["altroot"] is None
    assert "vdevs" not in rows[0]


def test_zpool_list_parsable_ints():
    (row,) = parse_zpool_list(_ZPL_PARSABLE)
    assert row["size"] == 319975063552
    assert row["frag"] == 0
    assert row["dedup"] == "1.00"


def test_zpool_list_verbose_nests_vdevs():
    (pool,) = parse_zpool_list(_ZPL_VERBOSE)
    assert pool["name"] == "tank"
    assert [v["name"] for v in pool["vdevs"]] == ["mirror-0", "sda", "logs", "nvme0n1"]
    assert pool["vdevs"][1]["health"] == "ONLINE"


def test_zpool_list_json():
    assert parse_zpool_list('{"output_version": {}, "pools": {"home": {}}}') == {
        "output_version": {},
        "pools": {"home": {}},
    }


def test_zpool_list_empty():
    assert parse_zpool_list("") == []


@pytest.mark.parametrize("bad", ["home\t298G\t132G\n", "garbage here\n"])
def test_zpool_list_rejects_headerless(bad):
    with pytest.raises(ValueError):
        parse_zpool_list(bad)
