pragma Singleton
import QtQuick

// Bundled mock document — a full CONTRACT §JSON v1 shape, realistic
// strings, exercising EVERY UI path so Agent D's pixel forensics has
// distinctive targets:
//   • 24 health rows: "bad" (failed_services), "warn" rows, "dim"
//     (mullvad), "ok" rows
//   • gpu non-null  → the GPU section MUST be visible in mock mode
//     (real-mode poller omits the key on GPU-less boxes → hidden)
//   • listening: one ⚠ bad row (rogue exe), one ★ warn row (new)
//   • connections: ⚠ (bad), ∞ (warn), ⏱ (warn), ★ (warn) rows,
//     1 collapsed row, truncated > 0 (exercises the "…N more" note)
//   • disk: exactly ONE mount → exactly one 210×4 bar (B=1)
// Line budget (worst-case 16 px header / 15 px body, 10 px padding,
// 4 px bar, height 1040):
//   SYSTEM 7 + HEALTH 26 + CLIPBOARD 3 + GPU 6 + DISK 4(+bar)
//   + NETWORK 4 + LISTENING 6 + CONNECTIONS 11 = 67 lines ✓
// Mock mode bypasses DataProvider's loader entirely — zero IO here.
QtObject {
    id: mockData

    property var data: {
        "version": 1,
        "ts": 1758600000.0,

        "system": {
            "host": "vm-box",
            "os": "Debian 13 trixie",
            "kernel": "6.12.107+deb13-amd64",
            "uptime": "2 days, 3 hours",
            "load": [0.42, 0.31, 0.18],
            "cpu_temp_c": 47.5
        },

        "health": [
            { "key": "hardening",        "label": "hardening",       "sev": "warn", "text": "install mode (run: harden)", "detail": null },
            { "key": "disk_crypto",      "label": "disk crypto",     "sev": "ok",   "text": "LUKS active on /",           "detail": null },
            { "key": "failed_services",  "label": "services",        "sev": "bad",  "text": "failed: systemd-timesyncd",    "detail": null },
            { "key": "fs",               "label": "disk space",      "sev": "ok",   "text": "all <85%",                     "detail": null },
            { "key": "psi_memory",       "label": "mem pressure",    "sev": "ok",   "text": "avg10=0.2%",                   "detail": null },
            { "key": "oom",              "label": "OOM kills",       "sev": "ok",   "text": "none this boot",               "detail": null },
            { "key": "high_cpu",         "label": "CPU hog",         "sev": "ok",   "text": "top plasmashell 12%",          "detail": null },
            { "key": "kernel_taint",     "label": "kernel taint",    "sev": "warn", "text": "=4096 (driver-only)",          "detail": null },
            { "key": "seclog",           "label": "seclog",          "sev": "ok",   "text": "intact (42 events)",           "detail": null },
            { "key": "fs_integrity",     "label": "file integrity",  "sev": "ok",   "text": "3 files OK",                   "detail": null },
            { "key": "failed_sudo",      "label": "failed sudo 24h", "sev": "ok",   "text": "0",                            "detail": null },
            { "key": "recent_sudo",      "label": "sudo ok 24h",     "sev": "warn", "text": "2, last 14m ago: /usr/bin/apt","detail": null },
            { "key": "port_drift",       "label": "port drift",      "sev": "ok",   "text": "matches baseline (12)",        "detail": null },
            { "key": "module_drift",     "label": "module drift",    "sev": "ok",   "text": "matches baseline (38)",        "detail": null },
            { "key": "critfile_drift",   "label": "critfile drift",  "sev": "ok",   "text": "matches baseline (41)",        "detail": null },
            { "key": "suid_drift",       "label": "suid drift",      "sev": "ok",   "text": "baseline (6h old)",            "detail": null },
            { "key": "suspicious_paths", "label": "suspicious exe",  "sev": "ok",   "text": "none",                         "detail": null },
            { "key": "parent_anomaly",   "label": "parent anomaly",  "sev": "ok",   "text": "none",                         "detail": null },
            { "key": "hidden_pids",      "label": "hidden PIDs",     "sev": "ok",   "text": "none",                         "detail": null },
            { "key": "mullvad",          "label": "mullvad VPN",     "sev": "dim",  "text": "not monitored",                "detail": null },
            { "key": "fwupd",            "label": "firmware (LVFS)", "sev": "warn", "text": "2 pending",                    "detail": null },
            { "key": "ntp",              "label": "NTP sync",        "sev": "ok",   "text": "synced",                       "detail": null },
            { "key": "dot",              "label": "DoT",             "sev": "ok",   "text": "active on enp4s0",             "detail": null },
            { "key": "reboot_required",  "label": "kernel reboot",   "sev": "ok",   "text": "running latest (6.12.107)",    "detail": null }
        ],

        "clipboard": { "sev": "ok", "text": "  ● auto-clear active  wipes 30s after copy" },

        "gpu": {
            "name": "NVIDIA GeForce RTX 3060",
            "driver": "560.35.03",
            "util_pct": 37.0,
            "util_mem_pct": 12.5,
            "mem_used_mb": 2048,
            "mem_total_mb": 12288,
            "temp_c": 58.0,
            "power_w": 71.4
        },

        "disk": {
            "mounts": [
                { "mount": "/",     "used": "42G",  "size": "100G", "pct": 42 }
            ],
            "io": { "read_bps": 512000.0, "write_bps": 204800.0 }
        },

        "network": [
            { "iface": "enp4s0", "addr": "192.168.1.42",
              "tx_rate": 12345.0, "rx_rate": 67890.0,
              "tx_human": "12.1 KB/s", "rx_human": "66.3 KB/s" }
        ],

        "listening": {
            "count": 3,
            "rows": [
                { "proto": "tcp", "port": 22,   "proc": "sshd",          "exe": "/usr/sbin/sshd",            "sev": "ok",   "new": false, "marker": " " },
                { "proto": "tcp", "port": 9999, "proc": "node",          "exe": "/tmp/c2agent.sh (deleted)",   "sev": "bad",  "new": false, "marker": "⚠" },
                { "proto": "tcp", "port": 8888, "proc": "jupyter-noteboo", "exe": "/usr/local/bin/jupyter-notebook", "sev": "warn", "new": true, "marker": "★" }
            ]
        },

        "connections": {
            "summary": { "total": 13, "public": 1, "long": 2, "new": 1, "beacon": 1 },
            "rows": [
                { "marker": "⚠", "proto": "tcp", "dir": "<", "lport": 443,  "raddr": "203.0.113.44",
                  "up_human": "0.0 B/s", "down_human": "1.2 KB/s",
                  "age_s": 7543.0, "age_str": "2h6", "proc": "firefox", "sev": "bad" },
                { "marker": "∞", "proto": "tcp", "dir": "<", "lport": 5901, "raddr": "192.168.1.10",
                  "up_human": "0.0 B/s", "down_human": "0.0 B/s",
                  "age_s": 303600.0, "age_str": "3d12", "proc": "x11vnc", "sev": "warn" },
                { "marker": "⏱", "proto": "tcp", "dir": ">", "lport": 54312, "raddr": "198.51.100.7",
                  "up_human": "4.5 KB/s", "down_human": "12.3 KB/s",
                  "age_s": 487.0, "age_str": "8m", "proc": "plasmashell", "sev": "warn" },
                { "marker": "★", "proto": "udp", "dir": "<", "lport": 5353, "raddr": "224.0.0.251",
                  "up_human": "0.1 KB/s", "down_human": "0.0 B/s",
                  "age_s": 122.0, "age_str": "2m", "proc": "avahi-daemon", "sev": "warn" }
            ],
            "collapsed": [
                { "proc": "systemd-resolved", "count": 6, "public": 0, "new": 0,
                  "up_human": "0.0 B/s", "down_human": "2.1 KB/s" }
            ],
            "truncated": 3
        }
    }
}
