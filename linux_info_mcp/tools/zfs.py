"""ZFS tools: zpool_status, zpool_list, zpool_iostat, zpool_get, zpool_history, zpool_events, zfs_list, zfs_get, zfs_snapshots."""

from __future__ import annotations

import re
import shlex

from ..ssh import run_ssh, sudo_tokens
from ..validate import reject_unsafe_chars, validate_host, validate_int_in_range
from . import ToolSpec
from ._common import decode_text as _decode_text
from ._common import validate_bool as _bool
from ._parsers import parse_zpool_list

# Pool names must begin with a letter (zpool(8)); this also keeps a pool positional from being
# mistaken for the numeric interval/count trailing args of `zpool iostat`.
_POOL_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,254}")
_DATASET_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*(?:[@#][A-Za-z0-9_.:-]+)?")
_PROP_RE = re.compile(r"[a-z][a-z0-9_.:@-]{0,127}")
_TYPE_WHITELIST = {"filesystem", "volume", "snapshot", "bookmark", "all"}
_SOURCE_WHITELIST = {"local", "default", "inherited", "temporary", "received", "none"}
_MAX_PROPS = 32
_EVENT_CLASS_RE = re.compile(r"[a-z][a-z0-9_.]{0,127}")
_MAX_EVENT_CLASSES = 16
_ZFS_GET_DEFAULT_TYPES = ["filesystem", "volume"]
_SAMPLE_MAX_SECONDS = 20


def _validate_pool(value, label: str = "pool") -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    reject_unsafe_chars(value, label)
    if not _POOL_RE.fullmatch(value):
        raise ValueError(f"{label} must match ^[A-Za-z][A-Za-z0-9_.:-]{{0,254}}$")
    return value


def _validate_dataset(value, label: str = "dataset") -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    reject_unsafe_chars(value, label)
    if len(value) > 255:
        raise ValueError(f"{label} must be at most 255 characters")
    if not _DATASET_RE.fullmatch(value):
        raise ValueError(f"{label} is not a valid ZFS dataset/snapshot/bookmark name: {value!r}")
    return value


def _validate_name_list(value, *, label: str, check, max_items: int) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{label} must be a non-empty list of strings")
    if len(value) > max_items:
        raise ValueError(f"{label} must have at most {max_items} entries")
    return [check(v) for v in value]


def _validate_props(value, label: str = "properties") -> list[str]:
    def check(p):
        if not isinstance(p, str) or not p:
            raise ValueError(f"{label} entries must be non-empty strings")
        reject_unsafe_chars(p, label)
        if not _PROP_RE.fullmatch(p):
            raise ValueError(f"{label} entry must match ^[a-z][a-z0-9_.:@-]{{0,127}}$: {p!r}")
        return p

    return _validate_name_list(value, label=label, check=check, max_items=_MAX_PROPS)


def _validate_whitelist_list(value, *, label: str, allowed: set[str]) -> list[str]:
    def check(v):
        if not isinstance(v, str) or v not in allowed:
            raise ValueError(f"{label} entries must be one of {sorted(allowed)}")
        return v

    return _validate_name_list(value, label=label, check=check, max_items=len(allowed))


def _validate_sort_prop(value, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    reject_unsafe_chars(value, label)
    if not _PROP_RE.fullmatch(value):
        raise ValueError(f"{label} must match ^[a-z][a-z0-9_.:@-]{{0,127}}$")
    return value


def _opt(args: dict, key: str, fn):
    v = args.get(key)
    return None if v is None else fn(v)


def _result(res) -> dict:
    return {
        "stdout": _decode_text(res.stdout),
        "stderr": _decode_text(res.stderr),
        "exit_code": res.exit_code,
        "truncated": res.truncated,
        "stderr_truncated": res.stderr_truncated,
    }


def _flags(parts: list[str], pairs: list[tuple[bool, str]]) -> None:
    parts.extend(flag for on, flag in pairs if on)


def _tail_lines(args: dict, default: int) -> int:
    v = args.get("tail_lines")
    if v is None:
        return default
    return validate_int_in_range(v, lo=1, hi=10000, label="tail_lines")


# ---------------------------------------------------------------------------
# zpool_status
# ---------------------------------------------------------------------------


def build_remote_cmd_zpool_status(
    *,
    pool: str | None = None,
    verbose: bool = False,
    unhealthy_only: bool = False,
    full_paths: bool = False,
    resolve_links: bool = False,
    parsable: bool = False,
    trim: bool = False,
    slow_ios: bool = False,
    dedup: bool = False,
    json_out: bool = False,
) -> str:
    """Build LC_ALL=C zpool status command string."""
    parts = ["LC_ALL=C", "zpool", "status"]
    _flags(
        parts,
        [
            (verbose, "-v"),
            (unhealthy_only, "-x"),
            (full_paths, "-P"),
            (resolve_links, "-L"),
            (parsable, "-p"),
            (trim, "-t"),
            (slow_ios, "-s"),
            (dedup, "-D"),
            (json_out, "-j"),
        ],
    )
    if pool is not None:
        parts += ["--", shlex.quote(pool)]
    return " ".join(parts)


def handle_zpool_status(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zpool_status(
        pool=_opt(args, "pool", _validate_pool),
        verbose=_bool(args.get("verbose"), "verbose"),
        unhealthy_only=_bool(args.get("unhealthy_only"), "unhealthy_only"),
        full_paths=_bool(args.get("full_paths"), "full_paths"),
        resolve_links=_bool(args.get("resolve_links"), "resolve_links"),
        parsable=_bool(args.get("parsable"), "parsable"),
        trim=_bool(args.get("trim"), "trim"),
        slow_ios=_bool(args.get("slow_ios"), "slow_ios"),
        dedup=_bool(args.get("dedup"), "dedup"),
        json_out=_bool(args.get("json"), "json"),
    )
    return _result(run_ssh(host, cmd))


ZPOOL_STATUS_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "pool": {"type": ["string", "null"]},
        "verbose": {"type": ["boolean", "null"]},
        "unhealthy_only": {"type": ["boolean", "null"]},
        "full_paths": {"type": ["boolean", "null"]},
        "resolve_links": {"type": ["boolean", "null"]},
        "parsable": {"type": ["boolean", "null"]},
        "trim": {"type": ["boolean", "null"]},
        "slow_ios": {"type": ["boolean", "null"]},
        "dedup": {"type": ["boolean", "null"]},
        "json": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zpool_list
# ---------------------------------------------------------------------------


def build_remote_cmd_zpool_list(
    *,
    pool: str | None = None,
    verbose: bool = False,
    scripted: bool = False,
    parsable: bool = False,
    properties: list[str] | None = None,
    json_out: bool = False,
) -> str:
    """Build LC_ALL=C zpool list command string."""
    parts = ["LC_ALL=C", "zpool", "list"]
    _flags(parts, [(verbose, "-v"), (scripted, "-H"), (parsable, "-p"), (json_out, "-j")])
    if properties is not None:
        parts += ["-o", shlex.quote(",".join(properties))]
    if pool is not None:
        parts += ["--", shlex.quote(pool)]
    return " ".join(parts)


def handle_zpool_list(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zpool_list(
        pool=_opt(args, "pool", _validate_pool),
        verbose=_bool(args.get("verbose"), "verbose"),
        scripted=_bool(args.get("scripted"), "scripted"),
        parsable=_bool(args.get("parsable"), "parsable"),
        properties=_opt(args, "properties", _validate_props),
        json_out=_bool(args.get("json"), "json"),
    )
    return _result(run_ssh(host, cmd))


ZPOOL_LIST_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "pool": {"type": ["string", "null"]},
        "verbose": {"type": ["boolean", "null"]},
        "scripted": {"type": ["boolean", "null"]},
        "parsable": {"type": ["boolean", "null"]},
        "properties": {"type": ["array", "null"], "items": {"type": "string"}},
        "json": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zpool_iostat
# ---------------------------------------------------------------------------


def build_remote_cmd_zpool_iostat(
    *,
    pool: str | None = None,
    verbose: bool = False,
    latency: bool = False,
    queue: bool = False,
    parsable: bool = False,
    scripted: bool = False,
    skip_first: bool = False,
    interval: int | None = None,
    count: int | None = None,
) -> str:
    """Build LC_ALL=C zpool iostat command string. Always bounded: interval implies a count."""
    if count is not None and interval is None:
        raise ValueError("count requires interval")
    if skip_first and interval is None:
        raise ValueError("skip_first requires interval")
    if interval is not None:
        count = 1 if count is None else count
        if interval * count > _SAMPLE_MAX_SECONDS:
            raise ValueError(f"interval * count must be <= {_SAMPLE_MAX_SECONDS} seconds")
    parts = ["LC_ALL=C", "zpool", "iostat"]
    _flags(
        parts,
        [
            (verbose, "-v"),
            (latency, "-l"),
            (queue, "-q"),
            (parsable, "-p"),
            (scripted, "-H"),
            (skip_first, "-y"),
        ],
    )
    if pool is not None or interval is not None:
        parts.append("--")
    if pool is not None:
        parts.append(shlex.quote(pool))
    if interval is not None:
        parts += [str(interval), str(count)]
    return " ".join(parts)


def handle_zpool_iostat(args: dict) -> dict:
    host = validate_host(args["host"])
    interval = _opt(
        args, "interval", lambda v: validate_int_in_range(v, lo=1, hi=10, label="interval")
    )
    count = _opt(args, "count", lambda v: validate_int_in_range(v, lo=1, hi=20, label="count"))
    cmd = build_remote_cmd_zpool_iostat(
        pool=_opt(args, "pool", _validate_pool),
        verbose=_bool(args.get("verbose"), "verbose"),
        latency=_bool(args.get("latency"), "latency"),
        queue=_bool(args.get("queue"), "queue"),
        parsable=_bool(args.get("parsable"), "parsable"),
        scripted=_bool(args.get("scripted"), "scripted"),
        skip_first=_bool(args.get("skip_first"), "skip_first"),
        interval=interval,
        count=count,
    )
    return _result(run_ssh(host, cmd))


ZPOOL_IOSTAT_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "pool": {"type": ["string", "null"]},
        "verbose": {"type": ["boolean", "null"]},
        "latency": {"type": ["boolean", "null"]},
        "queue": {"type": ["boolean", "null"]},
        "parsable": {"type": ["boolean", "null"]},
        "scripted": {"type": ["boolean", "null"]},
        "skip_first": {"type": ["boolean", "null"]},
        "interval": {"type": ["integer", "null"]},
        "count": {"type": ["integer", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zpool_get
# ---------------------------------------------------------------------------


def build_remote_cmd_zpool_get(
    *,
    properties: list[str] | None = None,
    pool: str | None = None,
    scripted: bool = False,
    parsable: bool = False,
) -> str:
    """Build LC_ALL=C zpool get command string."""
    parts = ["LC_ALL=C", "zpool", "get"]
    _flags(parts, [(scripted, "-H"), (parsable, "-p")])
    parts += ["--", shlex.quote(",".join(properties or ["all"]))]
    if pool is not None:
        parts.append(shlex.quote(pool))
    return " ".join(parts)


def handle_zpool_get(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zpool_get(
        properties=_opt(args, "properties", _validate_props),
        pool=_opt(args, "pool", _validate_pool),
        scripted=_bool(args.get("scripted"), "scripted"),
        parsable=_bool(args.get("parsable"), "parsable"),
    )
    return _result(run_ssh(host, cmd))


ZPOOL_GET_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "properties": {"type": ["array", "null"], "items": {"type": "string"}},
        "pool": {"type": ["string", "null"]},
        "scripted": {"type": ["boolean", "null"]},
        "parsable": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zpool_history (privilege-prone)
# ---------------------------------------------------------------------------


# Keeps the last n entries of each "History for 'pool':" section (ring buffer), so one busy
# pool cannot push the others out of a global tail.
_HISTORY_TAIL_AWK = (
    'function flush(  i, s) { if (hdr != "") print hdr; s = (c > n) ? c - n : 0; '
    'for (i = s; i < c; i++) print buf[i % n]; if (hdr != "" || c) print ""; '
    'hdr = ""; c = 0 } '
    "/^History for /{ flush(); hdr = $0; next } "
    "NF { buf[c % n] = $0; c++ } "
    "END { flush() }"
)


def build_remote_cmd_zpool_history(
    *,
    pool: str | None = None,
    internal: bool = False,
    long: bool = False,
    tail_lines: int = 200,
) -> str:
    """Build LC_ALL=C zpool history command string, tail-bounded per pool."""
    parts = ["LC_ALL=C", *sudo_tokens(), "zpool", "history"]
    _flags(parts, [(internal, "-i"), (long, "-l")])
    if pool is not None:
        parts += ["--", shlex.quote(pool)]
    parts += ["|", "awk", "-v", f"n={tail_lines}", shlex.quote(_HISTORY_TAIL_AWK)]
    return " ".join(parts)


def handle_zpool_history(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zpool_history(
        pool=_opt(args, "pool", _validate_pool),
        internal=_bool(args.get("internal"), "internal"),
        long=_bool(args.get("long"), "long"),
        tail_lines=_tail_lines(args, 200),
    )
    return _result(run_ssh(host, cmd))


ZPOOL_HISTORY_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "pool": {"type": ["string", "null"]},
        "internal": {"type": ["boolean", "null"]},
        "long": {"type": ["boolean", "null"]},
        "tail_lines": {"type": ["integer", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zpool_events (privilege-prone). Never emits -c (clears events) or -f (follows forever).
# ---------------------------------------------------------------------------


def _validate_event_classes(value, label: str) -> list[str]:
    def check(v):
        if not isinstance(v, str) or not v:
            raise ValueError(f"{label} entries must be non-empty strings")
        reject_unsafe_chars(v, label)
        if not _EVENT_CLASS_RE.fullmatch(v):
            raise ValueError(f"{label} entry must match ^[a-z][a-z0-9_.]{{0,127}}$: {v!r}")
        return v

    return _validate_name_list(value, label=label, check=check, max_items=_MAX_EVENT_CLASSES)


# An event starts on a non-indented line whose last field is its class; -v detail lines are
# indented and inherit their event's keep/drop decision. Class match is by prefix.
_EVENTS_FILTER_AWK = (
    'function hit(cls, list,  k, a, m) { m = split(list, a, ","); '
    "for (k = 1; k <= m; k++) if (index(cls, a[k]) == 1) return 1; return 0 } "
    'NR == 1 && $1 == "TIME" { print; next } '
    '/^[^ \\t]/ { keep = (inc == "" || hit($NF, inc)) && !(exc != "" && hit($NF, exc)) } '
    "keep { print }"
)


def build_remote_cmd_zpool_events(
    *,
    pool: str | None = None,
    verbose: bool = False,
    scripted: bool = False,
    classes: list[str] | None = None,
    exclude_classes: list[str] | None = None,
    tail_lines: int = 200,
) -> str:
    """Build LC_ALL=C zpool events command string, class-filtered and tail-bounded."""
    parts = ["LC_ALL=C", *sudo_tokens(), "zpool", "events"]
    _flags(parts, [(verbose, "-v"), (scripted, "-H")])
    if pool is not None:
        parts += ["--", shlex.quote(pool)]
    if classes or exclude_classes:
        parts += [
            "|",
            "awk",
            "-v",
            shlex.quote("inc=" + ",".join(classes or [])),
            "-v",
            shlex.quote("exc=" + ",".join(exclude_classes or [])),
            shlex.quote(_EVENTS_FILTER_AWK),
        ]
    parts += ["|", "tail", "-n", str(tail_lines)]
    return " ".join(parts)


def handle_zpool_events(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zpool_events(
        pool=_opt(args, "pool", _validate_pool),
        verbose=_bool(args.get("verbose"), "verbose"),
        scripted=_bool(args.get("scripted"), "scripted"),
        classes=_opt(args, "classes", lambda v: _validate_event_classes(v, "classes")),
        exclude_classes=_opt(
            args, "exclude_classes", lambda v: _validate_event_classes(v, "exclude_classes")
        ),
        tail_lines=_tail_lines(args, 200),
    )
    return _result(run_ssh(host, cmd))


ZPOOL_EVENTS_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "pool": {"type": ["string", "null"]},
        "verbose": {"type": ["boolean", "null"]},
        "scripted": {"type": ["boolean", "null"]},
        "classes": {"type": ["array", "null"], "items": {"type": "string"}},
        "exclude_classes": {"type": ["array", "null"], "items": {"type": "string"}},
        "tail_lines": {"type": ["integer", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zfs_list
# ---------------------------------------------------------------------------


def build_remote_cmd_zfs_list(
    *,
    dataset: str | None = None,
    recursive: bool = False,
    depth: int | None = None,
    types: list[str] | None = None,
    properties: list[str] | None = None,
    sort: str | None = None,
    sort_desc: str | None = None,
    scripted: bool = False,
    parsable: bool = False,
    json_out: bool = False,
) -> str:
    """Build LC_ALL=C zfs list command string."""
    if sort is not None and sort_desc is not None:
        raise ValueError("sort and sort_desc are mutually exclusive")
    parts = ["LC_ALL=C", "zfs", "list"]
    _flags(parts, [(recursive, "-r"), (scripted, "-H"), (parsable, "-p"), (json_out, "-j")])
    if depth is not None:
        parts += ["-d", str(depth)]
    if types is not None:
        parts += ["-t", shlex.quote(",".join(types))]
    if properties is not None:
        parts += ["-o", shlex.quote(",".join(properties))]
    if sort is not None:
        parts += ["-s", shlex.quote(sort)]
    if sort_desc is not None:
        parts += ["-S", shlex.quote(sort_desc)]
    if dataset is not None:
        parts += ["--", shlex.quote(dataset)]
    return " ".join(parts)


def handle_zfs_list(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zfs_list(
        dataset=_opt(args, "dataset", _validate_dataset),
        recursive=_bool(args.get("recursive"), "recursive"),
        depth=_opt(args, "depth", lambda v: validate_int_in_range(v, lo=0, hi=64, label="depth")),
        types=_opt(
            args,
            "types",
            lambda v: _validate_whitelist_list(v, label="types", allowed=_TYPE_WHITELIST),
        ),
        properties=_opt(args, "properties", _validate_props),
        sort=_opt(args, "sort", lambda v: _validate_sort_prop(v, "sort")),
        sort_desc=_opt(args, "sort_desc", lambda v: _validate_sort_prop(v, "sort_desc")),
        scripted=_bool(args.get("scripted"), "scripted"),
        parsable=_bool(args.get("parsable"), "parsable"),
        json_out=_bool(args.get("json"), "json"),
    )
    return _result(run_ssh(host, cmd))


ZFS_LIST_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "dataset": {"type": ["string", "null"]},
        "recursive": {"type": ["boolean", "null"]},
        "depth": {"type": ["integer", "null"]},
        "types": {"type": ["array", "null"], "items": {"type": "string"}},
        "properties": {"type": ["array", "null"], "items": {"type": "string"}},
        "sort": {"type": ["string", "null"]},
        "sort_desc": {"type": ["string", "null"]},
        "scripted": {"type": ["boolean", "null"]},
        "parsable": {"type": ["boolean", "null"]},
        "json": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zfs_get
# ---------------------------------------------------------------------------


def build_remote_cmd_zfs_get(
    *,
    properties: list[str] | None = None,
    dataset: str | None = None,
    recursive: bool = False,
    depth: int | None = None,
    types: list[str] | None = None,
    sources: list[str] | None = None,
    scripted: bool = False,
    parsable: bool = False,
    json_out: bool = False,
) -> str:
    """Build LC_ALL=C zfs get command string. Snapshots/bookmarks only when asked for."""
    if types is None and (dataset is None or not re.search(r"[@#]", dataset)):
        types = _ZFS_GET_DEFAULT_TYPES
    parts = ["LC_ALL=C", "zfs", "get"]
    _flags(parts, [(recursive, "-r"), (scripted, "-H"), (parsable, "-p"), (json_out, "-j")])
    if depth is not None:
        parts += ["-d", str(depth)]
    if types is not None:
        parts += ["-t", shlex.quote(",".join(types))]
    if sources is not None:
        parts += ["-s", shlex.quote(",".join(sources))]
    parts += ["--", shlex.quote(",".join(properties or ["all"]))]
    if dataset is not None:
        parts.append(shlex.quote(dataset))
    return " ".join(parts)


def handle_zfs_get(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zfs_get(
        properties=_opt(args, "properties", _validate_props),
        dataset=_opt(args, "dataset", _validate_dataset),
        recursive=_bool(args.get("recursive"), "recursive"),
        depth=_opt(args, "depth", lambda v: validate_int_in_range(v, lo=0, hi=64, label="depth")),
        types=_opt(
            args,
            "types",
            lambda v: _validate_whitelist_list(v, label="types", allowed=_TYPE_WHITELIST),
        ),
        sources=_opt(
            args,
            "sources",
            lambda v: _validate_whitelist_list(v, label="sources", allowed=_SOURCE_WHITELIST),
        ),
        scripted=_bool(args.get("scripted"), "scripted"),
        parsable=_bool(args.get("parsable"), "parsable"),
        json_out=_bool(args.get("json"), "json"),
    )
    return _result(run_ssh(host, cmd))


ZFS_GET_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "properties": {"type": ["array", "null"], "items": {"type": "string"}},
        "dataset": {"type": ["string", "null"]},
        "recursive": {"type": ["boolean", "null"]},
        "depth": {"type": ["integer", "null"]},
        "types": {"type": ["array", "null"], "items": {"type": "string"}},
        "sources": {"type": ["array", "null"], "items": {"type": "string"}},
        "scripted": {"type": ["boolean", "null"]},
        "parsable": {"type": ["boolean", "null"]},
        "json": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# zfs_snapshots
# ---------------------------------------------------------------------------

_SNAPSHOT_DEFAULT_PROPS = ["name", "used", "refer", "creation"]


def build_remote_cmd_zfs_snapshots(
    *,
    dataset: str | None = None,
    recursive: bool = False,
    properties: list[str] | None = None,
    parsable: bool = False,
    tail_lines: int = 100,
) -> str:
    """Build zfs list -t snapshot sorted by creation (oldest first), tail-bounded to the newest N."""
    if recursive and dataset is None:
        raise ValueError("recursive requires dataset")
    parts = ["LC_ALL=C", "zfs", "list", "-H", "-t", "snapshot"]
    if parsable:
        parts.append("-p")
    parts += ["-o", shlex.quote(",".join(properties or _SNAPSHOT_DEFAULT_PROPS))]
    parts += ["-s", "creation"]
    if dataset is not None:
        parts += ["-r"] if recursive else ["-d", "1"]
        parts += ["--", shlex.quote(dataset)]
    parts += ["|", "tail", "-n", str(tail_lines)]
    return " ".join(parts)


def handle_zfs_snapshots(args: dict) -> dict:
    host = validate_host(args["host"])
    cmd = build_remote_cmd_zfs_snapshots(
        dataset=_opt(args, "dataset", _validate_dataset),
        recursive=_bool(args.get("recursive"), "recursive"),
        properties=_opt(args, "properties", _validate_props),
        parsable=_bool(args.get("parsable"), "parsable"),
        tail_lines=_tail_lines(args, 100),
    )
    return _result(run_ssh(host, cmd))


ZFS_SNAPSHOTS_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "dataset": {"type": ["string", "null"]},
        "recursive": {"type": ["boolean", "null"]},
        "properties": {"type": ["array", "null"], "items": {"type": "string"}},
        "parsable": {"type": ["boolean", "null"]},
        "tail_lines": {"type": ["integer", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

_RET = "Returns stdout, stderr, exit_code, truncated."

TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="zpool_status",
        description=(
            "Run 'zpool status' (pool health, vdev tree, errors, scrub/resilver progress) on a "
            f"remote host via SSH. json requires OpenZFS >= 2.3. {_RET}"
        ),
        input_schema=ZPOOL_STATUS_SCHEMA,
        handler=handle_zpool_status,
    ),
    ToolSpec(
        name="zpool_list",
        description=(
            "Run 'zpool list' (pool size, alloc, free, frag, cap, health) on a remote host via "
            f"SSH. output_mode=parsed needs the header row (not scripted) or json. {_RET}"
        ),
        input_schema=ZPOOL_LIST_SCHEMA,
        handler=handle_zpool_list,
        parser=parse_zpool_list,
    ),
    ToolSpec(
        name="zpool_iostat",
        description=(
            "Run 'zpool iostat' on a remote host via SSH. Without interval: totals since import. "
            f"With interval: bounded live sampling (interval*count <= 20s). {_RET}"
        ),
        input_schema=ZPOOL_IOSTAT_SCHEMA,
        handler=handle_zpool_iostat,
    ),
    ToolSpec(
        name="zpool_get",
        description=f"Run 'zpool get' for pool properties (default all) via SSH. {_RET}",
        input_schema=ZPOOL_GET_SCHEMA,
        handler=handle_zpool_get,
    ),
    ToolSpec(
        name="zpool_history",
        description=(
            "Run 'zpool history' (commands applied to pools) via SSH, last tail_lines entries "
            f"per pool (default 200). Privilege-prone. {_RET}"
        ),
        input_schema=ZPOOL_HISTORY_SCHEMA,
        handler=handle_zpool_history,
    ),
    ToolSpec(
        name="zpool_events",
        description=(
            "Run 'zpool events' (ZFS event log: I/O errors, checksum errors, state changes) via "
            "SSH, last tail_lines lines (default 200). classes / exclude_classes filter by class "
            "prefix (e.g. exclude_classes=[sysevent.fs.zfs.history_event], classes=[ereport]). "
            f"Never clears events. Privilege-prone. {_RET}"
        ),
        input_schema=ZPOOL_EVENTS_SCHEMA,
        handler=handle_zpool_events,
    ),
    ToolSpec(
        name="zfs_list",
        description=(
            "Run 'zfs list' (datasets, volumes, snapshots, bookmarks with chosen properties) via "
            f"SSH. {_RET}"
        ),
        input_schema=ZFS_LIST_SCHEMA,
        handler=handle_zfs_list,
    ),
    ToolSpec(
        name="zfs_get",
        description=(
            "Run 'zfs get' for dataset properties (default all) via SSH. Filesystems and volumes "
            "only, unless types includes snapshot/bookmark/all or dataset names a snapshot. "
            f"{_RET}"
        ),
        input_schema=ZFS_GET_SCHEMA,
        handler=handle_zfs_get,
    ),
    ToolSpec(
        name="zfs_snapshots",
        description=(
            "List ZFS snapshots via SSH, sorted oldest->newest by creation, last tail_lines rows "
            "(default 100). Tab-separated, no header; columns follow properties "
            f"(default name,used,refer,creation). {_RET}"
        ),
        input_schema=ZFS_SNAPSHOTS_SCHEMA,
        handler=handle_zfs_snapshots,
    ),
]
