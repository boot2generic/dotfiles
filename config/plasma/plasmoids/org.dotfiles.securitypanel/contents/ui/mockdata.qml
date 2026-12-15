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
            "load_spark": "▁▂▃▂▄▃▂▁",
            "cpu_temp_c": 47.5,
            "displays": { "count": 3, "sev": "ok", "text": "DP-1 1440p@240 · DP-2 1440p@240 · DP-3 4K@144" }
        },

        "recent_events": [
            { "ts": 1758599992.0, "time": "23:14:02", "sev": "bad", "text": "INBOUND [LAN!] SCAN: 192.168.1.77 (18×)" },
            { "ts": 1758599985.0, "time": "23:13:55", "sev": "bad", "text": "CAPTURE SCREEN live: obs[4120]" }
        ],

        "health": [
            { "key": "hardening",        "label": "hardening",       "sev": "warn", "text": "install mode (run: harden)", "detail": null, "cmd": "./local_setup.sh baseline" },
            { "key": "disk_crypto",      "label": "disk crypto",     "sev": "ok",   "text": "LUKS active on /",           "detail": null, "cmd": null },
            { "key": "failed_services",  "label": "services",        "sev": "bad",  "text": "failed: systemd-timesyncd",  "detail": "systemd-timesyncd.service", "cmd": "systemctl --failed" },
            { "key": "fs",               "label": "disk space",      "sev": "ok",   "text": "all <85%",                   "detail": null, "cmd": null },
            { "key": "psi_memory",       "label": "mem pressure",    "sev": "ok",   "text": "avg10=0.2%",                 "detail": null, "cmd": null },
            { "key": "oom",              "label": "OOM kills",       "sev": "ok",   "text": "none this boot",             "detail": null, "cmd": null },
            { "key": "high_cpu",         "label": "CPU hog",         "sev": "ok",   "text": "top plasmashell 12%",        "detail": null, "cmd": null },
            { "key": "kernel_taint",     "label": "kernel taint",    "sev": "warn", "text": "=4096 (driver-only)",        "detail": null, "cmd": null },
            { "key": "seclog",           "label": "seclog",          "sev": "ok",   "text": "intact (42 events)",         "detail": null, "cmd": null },
            { "key": "fs_integrity",     "label": "file integrity",  "sev": "ok",   "text": "3 files OK",                 "detail": null, "cmd": null },
            { "key": "failed_sudo",      "label": "failed sudo 24h", "sev": "ok",   "text": "0",                          "detail": null, "cmd": null },
            { "key": "recent_sudo",      "label": "sudo ok 24h",     "sev": "warn", "text": "2, last 14m ago: /usr/bin/apt","detail": "/usr/bin/apt update", "cmd": "journalctl _COMM=sudo --since '24 hours ago' --no-pager" },
            { "key": "port_drift",       "label": "port drift",      "sev": "ok",   "text": "matches baseline (12)",      "detail": null, "cmd": null },
            { "key": "module_drift",     "label": "module drift",    "sev": "ok",   "text": "matches baseline (38)",      "detail": null, "cmd": null },
            { "key": "critfile_drift",   "label": "critfile drift",  "sev": "ok",   "text": "matches baseline (41)",      "detail": null, "cmd": null },
            { "key": "suid_drift",       "label": "suid drift",      "sev": "ok",   "text": "baseline (6h old)",          "detail": null, "cmd": null },
            { "key": "user_persist",     "label": "user persist",    "sev": "ok",   "text": "matches baseline (14)",      "detail": null, "cmd": null },
            { "key": "boot_integrity",   "label": "boot integrity",  "sev": "ok",   "text": "matches (6) [SB:on]",        "detail": null, "cmd": null },
            { "key": "usb_guard",        "label": "USB guard",       "sev": "ok",   "text": "matches baseline (4 dev)",   "detail": null, "cmd": null },
            { "key": "dma_iommu",        "label": "DMA / IOMMU",     "sev": "ok",   "text": "IOMMU active (32 grp)",      "detail": null, "cmd": null },
            { "key": "storage_health",   "label": "disk SMART",      "sev": "ok",   "text": "nvme0n1 OK 41°C (2%)",       "detail": null, "cmd": null },
            { "key": "suspicious_paths", "label": "suspicious exe",  "sev": "ok",   "text": "none",                       "detail": null, "cmd": null },
            { "key": "parent_anomaly",   "label": "parent anomaly",  "sev": "ok",   "text": "none",                       "detail": null, "cmd": null },
            { "key": "runtime_integrity","label": "runtime guard",   "sev": "ok",   "text": "clean (preload/ptrace/sniff)","detail": null, "cmd": null },
            { "key": "hidden_pids",      "label": "hidden PIDs",     "sev": "ok",   "text": "none",                       "detail": null, "cmd": null },
            { "key": "mullvad",          "label": "mullvad VPN",     "sev": "dim",  "text": "not monitored",              "detail": null, "cmd": null },
            { "key": "fwupd",            "label": "firmware (LVFS)", "sev": "warn", "text": "2 pending",                  "detail": null, "cmd": "fwupdmgr get-updates" },
            { "key": "ntp",              "label": "NTP sync",        "sev": "ok",   "text": "synced",                     "detail": null, "cmd": null },
            { "key": "dot",              "label": "DoT",             "sev": "ok",   "text": "active on enp4s0",           "detail": null, "cmd": null },
            { "key": "reboot_required",  "label": "kernel reboot",   "sev": "ok",   "text": "running latest (6.12.107)",  "detail": null, "cmd": null }
        ],

        "clipboard": { "sev": "ok", "text": "  ● auto-clear active  wipes 30s after copy" },

        "capture": {
            "sev": "bad",
            "text": "  ⚠ RECORDING  SCREEN:obs[4120]  MIC:discord[3812]",
            "active": [
                { "kind": "screen", "app": "obs", "pid": 4120,
                  "detail": "capture: SCREEN by obs (pid=4120)\ntree: systemd → plasmashell → obs\ncmd:  /usr/bin/obs",
                  "cmd": "ps -fp 4120" },
                { "kind": "mic", "app": "discord", "pid": 3812,
                  "detail": "capture: MIC by discord (pid=3812)\ntree: systemd → discord",
                  "cmd": "ps -fp 3812" }
            ]
        },

        "allowlists": {
            "sev": "bad",
            "summary_text": "  ⚠ 2 UNAUTH allowlist change(s)  ·  LAN:1  USB:2",
            "ledger_status": "transient_alert",
            "ledger_seq": 4,
            "unacked_alerts": 2,
            "lan": [
                { "target": "192.168.1.20/32", "role": "trusted", "source": "trusted-lan.conf+nft", "sev": "ok",
                  "detail": "Allowed outbound LAN SSH/SMB/RDP target: 192.168.1.20/32\nSource: trusted-lan.conf + nft",
                  "cmd": "sudo nft list table inet dotfiles_egress" },
                { "target": "192.168.1.1", "role": "gateway (DNS/NTP)", "source": "default route", "sev": "dim",
                  "detail": "Default gateway 192.168.1.1: DNS/DoT/NTP only; SSH/SMB blocked",
                  "cmd": "ip -4 route show default" }
            ],
            "usb": [
                { "id": "046d:c31c", "name": "Logitech Keyboard K120", "cls": "HID", "source": "usbguard rules.conf", "sev": "ok",
                  "detail": "Allowed USB peripheral 046d:c31c (Logitech Keyboard K120)\nSource: /etc/usbguard/rules.conf",
                  "cmd": "./scripts/usbguard-ctl.sh status" },
                { "id": "1050:0407", "name": "Yubico YubiKey 5", "cls": "HID", "source": "usbguard rules.conf+allowlist", "sev": "ok",
                  "detail": "Allowed USB peripheral 1050:0407 (Yubico YubiKey 5)",
                  "cmd": "./scripts/yubikey-pam.sh status" }
            ],
            "history": [
                { "seq": 4, "ago": "2m", "iso": "2026-12-09T21:18:00Z", "authorized": false,
                  "kind": "transient", "action": "TRANSIENT ADD+DEL",
                  "summary": "HIT-AND-RUN allowlist tamper: LAN:192.168.1.99/32",
                  "sev": "bad",
                  "detail": "An unauthorized entry was temporarily ADDED and then REMOVED!\nItems: LAN:192.168.1.99/32\nAcknowledge after investigation: ./local_setup.sh allowlist-ack",
                  "cmd": "./local_setup.sh allowlist-ack" }
            ]
        },

        "inbound": {
            "sev": "bad",
            "summary_text": "  ⚠ 1 source(s) (15m)  ·  1 scan  ·  18 ufw-blk  ·  1 LAN!",
            "blocked_15m": 18,
            "ssh_fails_15m": 2,
            "arp_status": "clean",
            "ufw_active": true,
            "sources": [
                {
                    "ip": "192.168.1.77", "is_lan": true, "kind": "SCAN",
                    "hits": 18, "ports": [22, 445, 3389, 5900, 8080],
                    "ports_str": "22,445,3389,5900,8080", "last_ago": "4s",
                    "sev": "bad",
                    "detail": "LAN host 192.168.1.77 — SCAN\nUFW blocked: 18 pkt(s) on ports [22,445,3389,5900,8080]",
                    "cmd": "sudo ufw insert 1 deny from 192.168.1.77"
                }
            ]
        },

        "gpu": {
            "name": "NVIDIA GeForce RTX 3080 Ti",
            "driver": "560.35.03",
            "util_pct": 37.0,
            "util_mem_pct": 12.5,
            "mem_used_mb": 2048,
            "mem_total_mb": 12288,
            "temp_c": 58.0,
            "power_w": 71.4,
            "power_limit_w": 350.0,
            "power_spark": "▂▃▄▅▄▃▂▃",
            "throttle": "none",
            "throttle_sev": "ok",
            "top_procs": [
                { "pid": 1842, "comm": "kwin_wayland", "vram_mb": 412 },
                { "pid": 2910, "comm": "firefox", "vram_mb": 280 }
            ]
        },

        "disk": {
            "mounts": [
                { "mount": "/",     "used": "42G",  "size": "100G", "pct": 42 }
            ],
            "io": { "read_bps": 512000.0, "write_bps": 204800.0, "spark": "▁▁▃▆▄▂▁▁" }
        },

        "network": [
            { "iface": "enp4s0", "addr": "192.168.1.42",
              "tx_rate": 12345.0, "rx_rate": 67890.0,
              "tx_human": "12.1 KB/s", "rx_human": "66.3 KB/s",
              "tx_spark": "▁▂▁▃▂▁▁▂", "rx_spark": "▂▄▆▅▃▂▃▄" }
        ],

        "listening": {
            "count": 3,
            "rows": [
                { "proto": "tcp", "port": 22,   "proc": "sshd",          "exe": "/usr/sbin/sshd",            "sev": "ok",   "new": false, "marker": " ",
                  "detail": "bind: 0.0.0.0:22 (TCP)\ntree: systemd → sshd", "cmd": "sudo ss -tulpn 'sport = :22'" },
                { "proto": "tcp", "port": 9999, "proc": "node",          "exe": "/tmp/c2agent.sh (deleted)",   "sev": "bad",  "new": false, "marker": "⚠",
                  "detail": "bind: 0.0.0.0:9999 (TCP)\nexe: /tmp/c2agent.sh (deleted)", "cmd": "sudo ss -tulpn 'sport = :9999'" },
                { "proto": "tcp", "port": 8888, "proc": "jupyter-noteboo", "exe": "/usr/local/bin/jupyter-notebook", "sev": "warn", "new": true, "marker": "★",
                  "detail": "bind: 127.0.0.1:8888 (TCP)", "cmd": "sudo ss -tulpn 'sport = :8888'" }
            ]
        },

        "connections": {
            "summary": { "total": 13, "public": 1, "long": 2, "new": 1, "beacon": 1, "bypass": 1, "new_subnet": 1, "pivot": 1 },
            "rows": [
                { "marker": "⚠", "proto": "tcp", "dir": ">", "lport": 49112,  "raddr": "192.168.1.50:445",
                  "up_human": "2.1 KB/s", "down_human": "0.5 KB/s",
                  "age_s": 14.0, "age_str": "14s", "proc": "[PIVOT!]python3", "sev": "bad",
                  "detail": "sock: 192.168.1.42:49112 → 192.168.1.50:445\ntree: systemd → zsh → python3",
                  "cmd": "ss -tanip dst 192.168.1.50" },
                { "marker": "⚠", "proto": "tcp", "dir": "<", "lport": 443,  "raddr": "203.0.113.44",
                  "up_human": "0.0 B/s", "down_human": "1.2 KB/s",
                  "age_s": 7543.0, "age_str": "2h6", "proc": "firefox", "sev": "bad",
                  "detail": "sock: :443 ← 203.0.113.44", "cmd": "ss -tanip dst 203.0.113.44" },
                { "marker": "∞", "proto": "tcp", "dir": "<", "lport": 5901, "raddr": "192.168.1.10",
                  "up_human": "0.0 B/s", "down_human": "0.0 B/s",
                  "age_s": 303600.0, "age_str": "3d12", "proc": "x11vnc", "sev": "warn",
                  "detail": null, "cmd": null },
                { "marker": "⏱", "proto": "tcp", "dir": ">", "lport": 54312, "raddr": "198.51.100.7",
                  "up_human": "4.5 KB/s", "down_human": "12.3 KB/s",
                  "age_s": 487.0, "age_str": "8m", "proc": "plasmashell", "sev": "warn",
                  "detail": null, "cmd": null }
            ],
            "collapsed": [
                { "proc": "systemd-resolved", "count": 6, "public": 0, "new": 0,
                  "up_human": "0.0 B/s", "down_human": "2.1 KB/s" }
            ],
            "recent_closed": [
                { "marker": "×", "proto": "tcp", "dir": ">", "lport": 51022, "raddr": "198.51.100.9:443",
                  "up_human": "14.2K", "down_human": "3.1K", "age_str": "-5s", "proc": "curl", "sev": "dim" }
            ],
            "truncated": 3
        }
    }
}
