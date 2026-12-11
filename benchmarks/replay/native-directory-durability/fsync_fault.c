/* Linux-only test interposer. The replay preloads it into scratch MCP servers. */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static atomic_flag injected = ATOMIC_FLAG_INIT;

static void log_sync(const char *log, const char *path, char kind, int error, int fault) {
    char line[PATH_MAX + 32];
    int length = snprintf(line, sizeof(line), "%c\t%d\t%d\t%s\n", kind, error, fault, path);
    if (length < 0 || (size_t)length >= sizeof(line)) {
        return;
    }
    int fd = open(log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) {
        ssize_t written = write(fd, line, (size_t)length);
        (void)close(fd);
        if (written != length) {
            _exit(125);
        }
    }
}

int fsync(int fd) {
    const int incoming_errno = errno;
    const char *root = getenv("CUTS_REPLAY_SYNC_ROOT");
    const char *log = getenv("CUTS_REPLAY_SYNC_LOG");
    const char *target = getenv("CUTS_REPLAY_SYNC_FAIL");
    char path[PATH_MAX];
    const char *relative = NULL;
    char kind = '-';
    if (root && root[0] == '/' && log) {
        char link[64];
        (void)snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        ssize_t length = readlink(link, path, sizeof(path) - 1);
        if (length >= 0 && (size_t)length < sizeof(path) - 1) {
            path[length] = '\0';
            size_t prefix = strlen(root);
            if (strcmp(path, root) == 0) {
                relative = ".";
            } else if (strncmp(path, root, prefix) == 0 && path[prefix] == '/') {
                relative = path + prefix + 1;
            }
            struct stat metadata;
            if (relative && fstat(fd, &metadata) == 0) {
                kind = S_ISDIR(metadata.st_mode) ? 'd' : 'f';
            }
        }
    }

    int fault = relative && kind == 'd' && target && strcmp(relative, target) == 0
        && !atomic_flag_test_and_set_explicit(&injected, memory_order_relaxed);
    if (fault) {
        log_sync(log, relative, kind, EIO, fault);
        errno = EIO;
        return -1;
    }

    errno = incoming_errno;
    int result = (int)syscall(SYS_fsync, fd);
    const int sync_errno = errno;
    if (relative) {
        log_sync(log, relative, kind, result < 0 ? sync_errno : 0, fault);
    }
    errno = sync_errno;
    return result;
}
