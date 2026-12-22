"""Reference output parsers for tools that lack native JSON output."""

from __future__ import annotations

import json
import re

_DF_HEADER = ["Filesystem", "1K-blocks", "Used", "Available", "Use%"]


def parse_df(stdout: str) -> list[dict]:
    """Parse default df output (1K-blocks). Raises ValueError on unexpected header."""
    lines = [line for line in stdout.splitlines() if line.strip()]
    if not lines:
        return []
    if lines[0].split()[:5] != _DF_HEADER:
        raise ValueError(f"unexpected df header: {lines[0]!r}")
    out: list[dict] = []
    for line in lines[1:]:
        parts = line.split(maxsplit=5)  # mount may contain spaces
        if len(parts) < 6:
            continue
        try:
            row = {
                "fs": parts[0],
                "blocks_1k": int(parts[1]),
                "used_1k": int(parts[2]),
                "avail_1k": int(parts[3]),
                "use_pct": int(parts[4].rstrip("%")),
                "mount": parts[5].strip(),
            }
        except ValueError:
            continue
        out.append(row)
    return out


def _parse_mem(vals: list[str]) -> dict | None:
    try:
        if len(vals) >= 7:
            t, u, f, sh, bu, ca, av = (int(x) for x in vals[:7])
            return {
                "total": t,
                "used": u,
                "free": f,
                "shared": sh,
                "buffers": bu,
                "cache": ca,
                "available": av,
            }
        if len(vals) >= 6:
            t, u, f, sh, bc, av = (int(x) for x in vals[:6])
            return {
                "total": t,
                "used": u,
                "free": f,
                "shared": sh,
                "buff_cache": bc,
                "available": av,
            }
        if len(vals) >= 3:
            t, u, f = (int(x) for x in vals[:3])
            return {"total": t, "used": u, "free": f}
    except ValueError:
        return None
    return None


def _parse_swap(vals: list[str]) -> dict | None:
    try:
        if len(vals) >= 3:
            t, u, f = (int(x) for x in vals[:3])
            return {"total": t, "used": u, "free": f}
    except ValueError:
        return None
    return None


def parse_free(stdout: str) -> list[dict]:
    """Parse free (default/-b/-k/-m/-g/-w, single or -s/-c multi-sample).

    Returns one entry per sample: {"mem": {...}, "swap": {...}}. Human (-h) units
    are non-numeric and yield no parsed rows. Garbage never raises.
    """
    samples: list[dict] = []
    cur: dict | None = None
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        label, sep, rest = line.partition(":")
        if not sep:
            continue  # header row or junk (no colon)
        label = label.strip().lower()
        vals = rest.split()
        if label == "mem":
            mem = _parse_mem(vals)
            if mem is None:
                cur = None
                continue
            cur = {"mem": mem}
            samples.append(cur)
        elif label == "swap":
            swap = _parse_swap(vals)
            if swap is None:
                continue
            if cur is None:
                cur = {}
                samples.append(cur)
            cur["swap"] = swap
    return samples


_MD_ARRAY_RE = re.compile(r"^(md\S*)\s*:\s*(active|inactive)\s*(?:\(([^)]*)\))?\s*(.*)$")
_MD_DEV_RE = re.compile(r"^(\S+?)\[(\d+)\]((?:\([A-Z]\))*)$")
_MD_BLOCKS_RE = re.compile(r"^(\d+)\s+blocks(?:\s+super\s+(\S+))?")
_MD_STATUS_RE = re.compile(r"\[(\d+)/(\d+)\]\s+\[([U_]+)\]")
_MD_SYNC_RE = re.compile(
    r"(resync|recovery|reshape|check|repair)\s*=\s*([\d.]+)%\s*\((\d+)/(\d+)\)"
    r"(?:\s+finish=(\S+))?(?:\s+speed=(\S+))?"
)
_MD_SYNC_STATE_RE = re.compile(r"(resync|recovery|reshape|check|repair)\s*=\s*([A-Z]+)")


def _md_device(token: str) -> dict | None:
    m = _MD_DEV_RE.match(token)
    if not m:
        return None
    return {"name": m.group(1), "role": int(m.group(2)), "flags": re.findall(r"[A-Z]", m.group(3))}


def _md_finish(arr: dict) -> None:
    devs = arr["devices"]
    arr["failed"] = [d["name"] for d in devs if "F" in d["flags"]]
    arr["spares"] = [d["name"] for d in devs if "S" in d["flags"]]
    rd, ad, st = arr.get("raid_disks"), arr.get("active_disks"), arr.get("status")
    arr["degraded"] = bool(
        arr["failed"] or (rd is not None and ad is not None and ad < rd) or (st and "_" in st)
    )


def parse_mdstat(stdout: str) -> dict:
    """Parse /proc/mdstat into {personalities, arrays, unused_devices}. Raises on non-mdstat input."""
    lines = stdout.splitlines()
    if not lines or not lines[0].startswith("Personalities"):
        raise ValueError("not /proc/mdstat output (missing Personalities header)")
    personalities = re.findall(r"\[([^\]]+)\]", lines[0])
    arrays: list[dict] = []
    unused: str | None = None
    cur: dict | None = None
    for raw in lines[1:]:
        line = raw.strip()
        if not line:
            continue
        m = _MD_ARRAY_RE.match(line)
        if m:
            if cur is not None:
                _md_finish(cur)
            tokens = m.group(4).split()
            level = tokens[0] if tokens and _md_device(tokens[0]) is None else None
            devs = [d for t in (tokens[1:] if level else tokens) if (d := _md_device(t))]
            cur = {
                "name": m.group(1),
                "state": m.group(2),
                "read_only": m.group(3),
                "level": level,
                "devices": devs,
                "blocks": None,
                "metadata": None,
                "raid_disks": None,
                "active_disks": None,
                "status": None,
                "sync": None,
                "bitmap": None,
            }
            arrays.append(cur)
            continue
        if line.startswith("unused devices:"):
            unused = line.partition(":")[2].strip()
            continue
        if cur is None:
            continue
        if bm := _MD_BLOCKS_RE.match(line):
            cur["blocks"] = int(bm.group(1))
            cur["metadata"] = bm.group(2)
            if sm := _MD_STATUS_RE.search(line):
                cur["raid_disks"] = int(sm.group(1))
                cur["active_disks"] = int(sm.group(2))
                cur["status"] = sm.group(3)
        elif sy := _MD_SYNC_RE.search(line):
            cur["sync"] = {
                "action": sy.group(1),
                "percent": float(sy.group(2)),
                "done": int(sy.group(3)),
                "total": int(sy.group(4)),
                "finish": sy.group(5),
                "speed": sy.group(6),
            }
        elif ss := _MD_SYNC_STATE_RE.search(line):
            cur["sync"] = {"action": ss.group(1), "state": ss.group(2)}
        elif line.startswith("bitmap:"):
            cur["bitmap"] = line.partition(":")[2].strip()
    if cur is not None:
        _md_finish(cur)
    return {"personalities": personalities, "arrays": arrays, "unused_devices": unused}


_ZPOOL_VDEV_CLASSES = {"logs", "cache", "spare", "spares", "special", "dedup"}


def _zpool_value(v: str):
    if v == "-":
        return None
    return int(v) if v.isdigit() else v


def parse_zpool_list(stdout: str):
    """Parse zpool list (header or -j) into [{name, size, ..., vdevs?}]. Raises without a header."""
    text = stdout.strip()
    if not text:
        return []
    if text.startswith("{"):
        return json.loads(text)
    lines = [line for line in stdout.splitlines() if line.strip()]
    cols = [c.lower() for c in lines[0].split()]
    if not cols or cols[0] != "name":
        raise ValueError(f"unexpected zpool list header: {lines[0]!r}")
    pools: list[dict] = []
    for line in lines[1:]:
        row = dict(zip(cols, (_zpool_value(v) for v in line.split()), strict=False))
        nested = line[0].isspace() or row.get("name") in _ZPOOL_VDEV_CLASSES
        if nested and pools:
            pools[-1].setdefault("vdevs", []).append(row)
        else:
            pools.append(row)
    return pools
