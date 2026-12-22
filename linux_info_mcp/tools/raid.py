"""RAID tools: mdstat, mdadm_detail, mdadm_examine, hwraid."""

from __future__ import annotations

import re
import shlex

from ..ssh import run_ssh, sudo_tokens
from ..validate import reject_unsafe_chars, validate_host, validate_int_in_range
from . import ToolSpec
from ._common import decode_text as _decode_text
from ._common import validate_bool as _bool
from ._parsers import parse_mdstat

_MD_DEVICE_RE = re.compile(r"/dev/[A-Za-z0-9._/-]{1,128}")


def _validate_md_device(value, label: str = "device") -> str:
    """Only /dev/ paths; leading '/' also rules out flag injection."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    reject_unsafe_chars(value, label)
    if not _MD_DEVICE_RE.fullmatch(value):
        raise ValueError(f"{label} must match ^/dev/[A-Za-z0-9._/-]{{1,128}}$")
    if ".." in value.split("/"):
        raise ValueError(f"{label} must not contain '..' components")
    return value


def _result(res) -> dict:
    return {
        "stdout": _decode_text(res.stdout),
        "stderr": _decode_text(res.stderr),
        "exit_code": res.exit_code,
        "truncated": res.truncated,
        "stderr_truncated": res.stderr_truncated,
    }


# ---------------------------------------------------------------------------
# mdstat
# ---------------------------------------------------------------------------


def build_remote_cmd_mdstat() -> str:
    """Build LC_ALL=C cat /proc/mdstat."""
    return "LC_ALL=C cat /proc/mdstat"


def handle_mdstat(args: dict) -> dict:
    host = validate_host(args["host"])
    return _result(run_ssh(host, build_remote_cmd_mdstat()))


MDSTAT_SCHEMA = {
    "type": "object",
    "properties": {"host": {"type": "string"}},
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# mdadm_detail / mdadm_examine (privilege-prone)
# ---------------------------------------------------------------------------


def build_remote_cmd_mdadm_detail(
    *, device: str | None = None, export: bool = False, verbose: bool = False
) -> str:
    """Build mdadm --detail <dev>, or --detail --scan when no device."""
    if export and device is None:
        raise ValueError("export requires device")
    parts = ["LC_ALL=C", *sudo_tokens(), "mdadm", "--detail"]
    if device is None:
        parts.append("--scan")
    if export:
        parts.append("--export")
    if verbose:
        parts.append("--verbose")
    if device is not None:
        parts.append(shlex.quote(device))
    return " ".join(parts)


def handle_mdadm_detail(args: dict) -> dict:
    host = validate_host(args["host"])
    device = args.get("device")
    if device is not None:
        device = _validate_md_device(device)
    cmd = build_remote_cmd_mdadm_detail(
        device=device,
        export=_bool(args.get("export"), "export"),
        verbose=_bool(args.get("verbose"), "verbose"),
    )
    return _result(run_ssh(host, cmd))


MDADM_DETAIL_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "device": {"type": ["string", "null"]},
        "export": {"type": ["boolean", "null"]},
        "verbose": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


def build_remote_cmd_mdadm_examine(*, device: str | None = None, verbose: bool = False) -> str:
    """Build mdadm --examine <member>, or --examine --scan when no device."""
    parts = ["LC_ALL=C", *sudo_tokens(), "mdadm", "--examine"]
    if device is None:
        parts.append("--scan")
    if verbose:
        parts.append("--verbose")
    if device is not None:
        parts.append(shlex.quote(device))
    return " ".join(parts)


def handle_mdadm_examine(args: dict) -> dict:
    host = validate_host(args["host"])
    device = args.get("device")
    if device is not None:
        device = _validate_md_device(device)
    cmd = build_remote_cmd_mdadm_examine(
        device=device, verbose=_bool(args.get("verbose"), "verbose")
    )
    return _result(run_ssh(host, cmd))


MDADM_EXAMINE_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "device": {"type": ["string", "null"]},
        "verbose": {"type": ["boolean", "null"]},
    },
    "required": ["host"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# hwraid (privilege-prone). Vendor CLI whitelist + fixed read-only "show"/GETCONFIG presets.
# ---------------------------------------------------------------------------

_HWRAID_CLIS = {
    "storcli64": "megaraid",
    "storcli": "megaraid",
    "perccli64": "megaraid",
    "perccli": "megaraid",
    "/opt/MegaRAID/storcli/storcli64": "megaraid",
    "/opt/MegaRAID/perccli/perccli64": "megaraid",
    "ssacli": "ssa",
    "arcconf": "arcconf",
}

_HWRAID_QUERIES = {
    "megaraid": {
        "summary",
        "controllers",
        "virtual_drives",
        "physical_drives",
        "battery",
        "cachevault",
    },
    "ssa": {"summary", "controllers", "status", "all", "virtual_drives", "physical_drives"},
    "arcconf": {"summary", "controllers", "virtual_drives", "physical_drives", "all"},
}


def _hwraid_args(family: str, query: str, controller: int | None, json_out: bool) -> list[str]:
    if json_out and family != "megaraid":
        raise ValueError("json is only supported for storcli/perccli")
    if family == "megaraid":
        c = "/call" if controller is None else f"/c{controller}"
        argv = {
            "summary": [c, "show"],
            "controllers": [c, "show", "all"],
            "virtual_drives": [f"{c}/vall", "show", "all"],
            "physical_drives": [f"{c}/eall/sall", "show", "all"],
            "battery": [f"{c}/bbu", "show", "all"],
            "cachevault": [f"{c}/cv", "show", "all"],
        }[query]
        # nolog stops storcli/perccli from writing storcli.log into the remote cwd.
        return argv + (["J"] if json_out else []) + ["nolog"]
    if family == "ssa":
        if query in ("virtual_drives", "physical_drives") and controller is None:
            raise ValueError(f"query {query!r} with ssacli requires controller (slot)")
        c = ["ctrl", "all"] if controller is None else ["ctrl", f"slot={controller}"]
        return {
            "summary": [*c, "show", "config"],
            "controllers": [*c, "show", "detail"],
            "status": [*c, "show", "status"],
            "all": [*c, "show", "config", "detail"],
            "virtual_drives": [*c, "ld", "all", "show", "detail"],
            "physical_drives": [*c, "pd", "all", "show", "detail"],
        }[query]
    n = "1" if controller is None else str(controller)
    if controller is not None and controller < 1:
        raise ValueError("arcconf controller numbers start at 1")
    argv = {
        "summary": ["LIST"],
        "controllers": ["GETCONFIG", n, "AD"],
        "virtual_drives": ["GETCONFIG", n, "LD"],
        "physical_drives": ["GETCONFIG", n, "PD"],
        "all": ["GETCONFIG", n, "AL"],
    }[query]
    # nologs stops arcconf from writing UcliEvt.log into the remote cwd.
    return [*argv, "nologs"]


def build_remote_cmd_hwraid(
    *, cli: str, query: str, controller: int | None = None, json_out: bool = False
) -> str:
    """Build a read-only hardware RAID CLI query. cli/query are whitelist members."""
    family = _HWRAID_CLIS[cli]
    if query not in _HWRAID_QUERIES[family]:
        raise ValueError(f"query for {cli} must be one of {sorted(_HWRAID_QUERIES[family])}")
    argv = _hwraid_args(family, query, controller, json_out)
    return " ".join(["LC_ALL=C", *sudo_tokens(), shlex.quote(cli), *map(shlex.quote, argv)])


def handle_hwraid(args: dict) -> dict:
    host = validate_host(args["host"])
    cli = args.get("cli")
    if not isinstance(cli, str) or cli not in _HWRAID_CLIS:
        raise ValueError(f"cli must be one of {sorted(_HWRAID_CLIS)}")
    query = args.get("query")
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    controller = args.get("controller")
    if controller is not None:
        controller = validate_int_in_range(controller, lo=0, hi=63, label="controller")
    cmd = build_remote_cmd_hwraid(
        cli=cli, query=query, controller=controller, json_out=_bool(args.get("json"), "json")
    )
    return _result(run_ssh(host, cmd))


HWRAID_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string"},
        "cli": {"type": "string", "enum": sorted(_HWRAID_CLIS)},
        "query": {"type": "string"},
        "controller": {"type": ["integer", "null"]},
        "json": {"type": ["boolean", "null"]},
    },
    "required": ["host", "cli", "query"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

_RET = "Returns stdout, stderr, exit_code, truncated."

TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="mdstat",
        description=(
            "Read /proc/mdstat (Linux software RAID arrays, member state, resync/recovery "
            f"progress) on a remote host via SSH. Supports output_mode=parsed. {_RET}"
        ),
        input_schema=MDSTAT_SCHEMA,
        handler=handle_mdstat,
        parser=parse_mdstat,
    ),
    ToolSpec(
        name="mdadm_detail",
        description=(
            "Run 'mdadm --detail <array>' (or '--detail --scan' with no device) on a remote host "
            f"via SSH. Privilege-prone. {_RET}"
        ),
        input_schema=MDADM_DETAIL_SCHEMA,
        handler=handle_mdadm_detail,
    ),
    ToolSpec(
        name="mdadm_examine",
        description=(
            "Run 'mdadm --examine <member>' (member superblock; or '--examine --scan' with no "
            f"device) on a remote host via SSH. Privilege-prone. {_RET}"
        ),
        input_schema=MDADM_EXAMINE_SCHEMA,
        handler=handle_mdadm_examine,
    ),
    ToolSpec(
        name="hwraid",
        description=(
            "Query a hardware RAID controller via its vendor CLI with a fixed read-only preset. "
            "cli: storcli64/storcli/perccli64/perccli (queries: summary, controllers, "
            "virtual_drives, physical_drives, battery, cachevault; json supported), ssacli "
            "(summary, controllers, status, all, virtual_drives, physical_drives; the last two "
            "need controller=slot), arcconf (summary, controllers, virtual_drives, "
            "physical_drives, all; controller defaults to 1). controller omitted = all "
            f"controllers where the CLI supports it. Privilege-prone. {_RET}"
        ),
        input_schema=HWRAID_SCHEMA,
        handler=handle_hwraid,
    ),
]
