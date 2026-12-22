"""Universal safe args per tool for live snapshot capture (e2e layer 3).

Values chosen to succeed on stock Linux without per-host config. Tools needing
host-specific targets (docker_inspect/_logs, smartctl, dmidecode-without-root)
get best-effort placeholders; absent targets yield an error baseline, which the
compare step still matches as "both error consistently".

Each entry maps tool name -> list of arg-sets (host injected at capture time).
Tools not listed are captured with default args ({}).
"""

from __future__ import annotations

TOOL_ARGS: dict[str, list[dict]] = {
    # files
    "read_file": [
        {"path": "/etc/hostname"},
        # man pages are gzip on most distros; error baseline where absent.
        {"path": "/usr/share/man/man1/ls.1.gz", "decompress": True, "grep_pattern": "NAME"},
    ],
    "read_binary": [{"path": "/etc/hostname", "offset": 0, "length": 16}],
    "find_files": [{"path": "/etc", "name": "*.conf", "maxdepth": 1}],
    # archive: no universal archive on stock Linux -> error baseline placeholders.
    "archive_list": [{"path": "/nonexistent.tar.gz"}],
    "archive_read": [{"path": "/nonexistent.tar.gz", "member": "etc/hosts"}],
    # systemd
    "systemctl_status": [{"unit": "systemd-journald.service"}],
    "systemctl_list": [{}],
    "journalctl": [{"lines": 50}],
    # perf
    "df": [{}, {"output_mode": "parsed"}],
    "free": [{}, {"output_mode": "parsed"}],
    "ps": [{}],
    # sampling: atop/sar/pmrep often absent on stock Linux (error baseline, which
    # the compare step matches). Live one-shot args; no file/archive replay.
    "sar": [{"metrics": ["cpu"], "interval": 1, "count": 1}],
    "atop": [{"mode": "memory", "interval": 1, "count": 1}],
    "pmrep": [{"config": "vmstat", "interval": 1, "samples": 1}],
    # triage meta-tool (host-only, safe on stock Linux)
    "triage": [{}],
    # net
    "dig": [{"name": "localhost", "short": True}],
    # proc
    "pgrep": [{"pattern": "systemd"}],
    "pidof": [{"program": "systemd"}],
    # disk
    "du": [{"path": "/etc", "summary": True}],
    "smartctl": [{"device": "/dev/sda", "mode": "info"}],
    # kernel
    "dmesg": [{"tail_lines": 50}],
    "uname": [{"mode": "all"}],
    "sysctl": [{"key": "kernel.hostname"}],
    # sys
    "last": [{"lines": 20}],
    "dmidecode": [{"type": "system"}],
    "lspci": [{"numeric": True}],
    "lsusb": [{}],
    # sys: sensors needs lm-sensors; absent/empty on VMs yields error baseline, fine.
    "sensors": [{}, {"json": True}],
    # pkg: reboot_required reads Debian/Ubuntu flag files; host-only, safe on stock Linux.
    "reboot_required": [{}],
    # time
    "chronyc": [{"subcommand": "tracking"}],
    "timedatectl": [{"mode": "status"}],
    # fs
    "stat_fs": [{"path": "/"}],
    "stat": [
        {"paths": ["/etc/passwd", "/"]},
        {"paths": ["/etc/passwd"], "format": "%n %U:%G %a %A %s"},
        {"paths": ["/"], "file_system": True, "terse": True},
    ],
    # proc
    "proc_limits": [{"pid": 1}],
    # strace: needs strace + ptrace rights on pid 1 (root/sudo); error baseline otherwise.
    "strace": [{"pid": 1, "duration": 2}],
    # net
    "ss": [{}, {"tcp": True, "numeric": True, "info": True, "state": "established"}],
    # net: ethtool requires iface; eth0 is best-effort (error baseline on hosts
    # without eth0, which is fine — both sides will error consistently).
    "ethtool": [{"iface": "eth0"}],
    # lldp: needs lldpd running (and often privileges for the socket). On hosts
    # without lldpd these error baseline, which the compare step matches. Default
    # keyvalue format; host-only args avoid per-host iface assumptions.
    "lldp_neighbors": [{}],
    "lldp_interfaces": [{}],
    "lldp_statistics": [{}],
    "lldp_chassis": [{}],
    # kernel: cgroup_path is relative to /sys/fs/cgroup; system.slice is always
    # present on systemd hosts.
    "cgroup_stats": [{"cgroup_path": "system.slice"}],
    # docker: capture_samples resolves these to the first real container
    # (alphabetical) via docker_ps -q; these placeholders are the fallback when
    # the host has no docker / no containers (error baseline).
    "docker_inspect": [{"targets": ["e2e-nonexistent"]}],
    "docker_logs": [{"container": "e2e-nonexistent", "tail": 50}],
    # zfs: needs zfsutils; hosts without ZFS (or without pools) yield an error/empty
    # baseline, which the compare step matches. Pool-free args avoid per-host names.
    "zpool_status": [{}, {"unhealthy_only": True}],
    "zpool_list": [{}, {"scripted": True, "parsable": True}, {"output_mode": "parsed"}],
    "zpool_iostat": [{}, {"interval": 1, "count": 2, "skip_first": True}],
    "zpool_get": [{"properties": ["health", "size"], "scripted": True}],
    "zpool_history": [{"tail_lines": 20}],
    "zpool_events": [
        {"tail_lines": 20},
        {"tail_lines": 20, "exclude_classes": ["sysevent.fs.zfs.history_event"]},
    ],
    "zfs_list": [{}, {"types": ["filesystem", "volume"], "properties": ["name", "used"]}],
    "zfs_get": [
        {"properties": ["compression", "compressratio"], "scripted": True},
        {"properties": ["compression"], "recursive": True},
    ],
    "zfs_snapshots": [{"tail_lines": 20}],
    # raid: /proc/mdstat exists whenever the md module is loaded; absent otherwise
    # (error baseline). mdadm/hwraid need root + the tool; error baseline elsewhere.
    "mdstat": [{}, {"output_mode": "parsed"}],
    "mdadm_detail": [{}],
    "mdadm_examine": [{}],
    "hwraid": [{"cli": "storcli64", "query": "summary"}],
}
