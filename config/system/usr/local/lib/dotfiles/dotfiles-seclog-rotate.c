/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * dotfiles-seclog-rotate.c — zero-argument compiled ELF helper for rotating
 * /var/log/dotfiles/security.log -> security.log.1..8 when >= 2 MiB.
 *
 * Security-by-Design rationale:
 *   Linux auditd's `type=PROCTITLE` is read from user-mutable process memory
 *   (`mm->arg_start..arg_end`), so trusting `PROCTITLE` under `/usr/bin/python3`
 *   to exempt `FS_IOC_SETFLAGS` (`seclog_tamper`) is spoofable by a rogue root
 *   Python process.  By isolating the rare 2 MiB log rotation into this dedicated
 *   zero-argument ELF binary (`/usr/local/lib/dotfiles/dotfiles-seclog-rotate`,
 *   0700 root:root +i), `net-defense-probe` authenticates rotation strictly via
 *   kernel-verified `exe=` (mm->exe_file) and never parses `PROCTITLE`.
 *
 * Invariants:
 *   - Rejects ANY command-line argument (`argc != 1`) and requires `euid == 0`.
 *   - Hard-codes `/var/log/dotfiles` and `security.log` (`.1`..`.8`); ignores env.
 *   - Refuses to toggle flags or rotate unless `security.log` is a regular file
 *     whose size is >= SECLOG_MAX_BYTES (2 MiB), preventing premature roll-off.
 *   - Uses `openat(..., O_NOFOLLOW | O_CLOEXEC)` and `renameat()` on a pinned
 *     directory fd and immediately restores `FS_APPEND_FL` (`+a`) before exit.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOG_DIR "/var/log/dotfiles"
#define SECLOG_MAX_BYTES (2L * 1024L * 1024L)
#define MAX_ROTATIONS 8

static void set_append_flag(int dfd, const char *name, int enable) {
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    int flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0) {
        int next = enable ? (flags | FS_APPEND_FL) : (flags & ~FS_APPEND_FL);
        if (next != flags) {
            (void)ioctl(fd, FS_IOC_SETFLAGS, &next);
        }
    }
    close(fd);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || geteuid() != 0) {
        return 1;
    }

    int dfd = open(LOG_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return 2;
    }

    struct stat dir_st;
    if (fstat(dfd, &dir_st) != 0 || dir_st.st_uid != 0) {
        close(dfd);
        return 2;
    }
    gid_t log_gid = dir_st.st_gid;

    struct stat log_st;
    if (fstatat(dfd, "security.log", &log_st, AT_SYMLINK_NOFOLLOW) != 0) {
        close(dfd);
        return 0;
    }
    if (!S_ISREG(log_st.st_mode) || log_st.st_size < SECLOG_MAX_BYTES) {
        close(dfd);
        return 0;
    }

    for (int idx = MAX_ROTATIONS; idx >= 1; --idx) {
        char src[32];
        char dst[32];
        if (idx == 1) {
            snprintf(src, sizeof(src), "security.log");
        } else {
            snprintf(src, sizeof(src), "security.log.%d", idx - 1);
        }
        snprintf(dst, sizeof(dst), "security.log.%d", idx);

        struct stat src_st;
        if (fstatat(dfd, src, &src_st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(src_st.st_mode)) {
            continue;
        }
        set_append_flag(dfd, src, 0);
        set_append_flag(dfd, dst, 0);

        if (renameat(dfd, src, dfd, dst) == 0) {
            int rfd = openat(dfd, dst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (rfd >= 0) {
                if (fchown(rfd, 0, log_gid) != 0) {
                    /* best-effort; retain root ownership */
                }
                if (fchmod(rfd, 0640) != 0) {
                    /* best-effort */
                }
                close(rfd);
            }
            set_append_flag(dfd, dst, 1);
        } else {
            set_append_flag(dfd, src, 1);
            set_append_flag(dfd, dst, 1);
        }
    }

    int nfd = openat(dfd, "security.log", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (nfd >= 0) {
        if (fchown(nfd, 0, log_gid) != 0) {
            /* best-effort */
        }
        if (fchmod(nfd, 0640) != 0) {
            /* best-effort */
        }
        close(nfd);
        set_append_flag(dfd, "security.log", 1);
    }

    close(dfd);
    return 0;
}
