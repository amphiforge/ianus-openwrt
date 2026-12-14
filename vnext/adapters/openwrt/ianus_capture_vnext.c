#define _GNU_SOURCE

#include "ianus_capture_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

/* The selected musl exposes an older struct statx without a mount ID. */
#ifndef STATX_MNT_ID
#define statx ianus_linux_statx
#define statx_timestamp ianus_linux_statx_timestamp
#include <linux/stat.h>
#undef statx_timestamp
#undef statx
typedef struct ianus_linux_statx capture_statx;
#else
typedef struct statx capture_statx;
#endif

#define DIRECTORY_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
#define PIN_FLAGS (O_PATH | O_CLOEXEC | O_NOFOLLOW)
#define CAPTURE_NAME "candidate"
#define INTERRUPTION_LIMIT 32u

struct capture_files {
    int proc_fds;
    int source_pin;
    int source;
    int writer;
    int capture_pin;
    int reader;
    struct stat capture_identity;
    bool created;
};

static bool ascii_alnum(char byte)
{
    return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
           (byte >= '0' && byte <= '9');
}

bool ianus_capture_selector_valid(const char selector[65])
{
    if (selector == NULL || !ascii_alnum(selector[0])) {
        return false;
    }
    for (size_t index = 1u; index < 65u; ++index) {
        const char byte = selector[index];
        if (byte == '\0') {
            return true;
        }
        if (!ascii_alnum(byte) && byte != '.' && byte != '_' && byte != '-') {
            return false;
        }
    }
    return false;
}

static enum ianus_capture_result check_deadline(uint64_t deadline_ms)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L) {
        return IANUS_CAPTURE_UNAVAILABLE;
    }
    const uint64_t millis = (uint64_t)now.tv_nsec / 1000000u;
    if ((uint64_t)now.tv_sec > (UINT64_MAX - millis) / 1000u) {
        return IANUS_CAPTURE_UNAVAILABLE;
    }
    const uint64_t current_ms = (uint64_t)now.tv_sec * 1000u + millis;
    return current_ms < deadline_ms ? IANUS_CAPTURE_OK : IANUS_CAPTURE_TIMEOUT;
}

static void close_once(int *fd, enum ianus_capture_result *result)
{
    if (*fd >= 0) {
        const int owned = *fd;
        *fd = -1;
        /* Linux releases the descriptor even if close reports an error. */
        if (close(owned) != 0) {
            *result = IANUS_CAPTURE_UNKNOWN;
        }
    }
}

static bool same_inode(const struct stat *first, const struct stat *second)
{
    return first->st_dev == second->st_dev && first->st_ino == second->st_ino;
}

static bool same_source(const struct stat *first, const struct stat *second)
{
    return same_inode(first, second) && first->st_mode == second->st_mode &&
           first->st_uid == second->st_uid && first->st_gid == second->st_gid &&
           first->st_size == second->st_size && first->st_nlink == second->st_nlink &&
           first->st_mtim.tv_sec == second->st_mtim.tv_sec &&
           first->st_mtim.tv_nsec == second->st_mtim.tv_nsec &&
           first->st_ctim.tv_sec == second->st_ctim.tv_sec &&
           first->st_ctim.tv_nsec == second->st_ctim.tv_nsec;
}

static bool protected_mode(const struct stat *info, uid_t owner, mode_t mode)
{
    return info->st_uid == owner && (info->st_mode & (mode_t)07777) == mode;
}

static bool cloexec(int fd)
{
    const int flags = fcntl(fd, F_GETFD);
    return flags >= 0 && (flags & FD_CLOEXEC) != 0;
}

static bool readonly_fd(int fd)
{
    const int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & (O_ACCMODE | O_PATH)) == O_RDONLY && cloexec(fd);
}

static bool protected_directory(int fd, uid_t owner, struct stat *info)
{
    return readonly_fd(fd) && fstat(fd, info) == 0 && S_ISDIR(info->st_mode) &&
           protected_mode(info, owner, 0700);
}

static bool proc_mount_id(int fd, uint64_t *mount_id)
{
    struct statfs filesystem;
    capture_statx identity;
    if (fstatfs(fd, &filesystem) != 0 || filesystem.f_type != PROC_SUPER_MAGIC ||
        syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &identity) != 0 ||
        (identity.stx_mask & STATX_MNT_ID) == 0u) {
        return false;
    }
    *mount_id = (uint64_t)identity.stx_mnt_id;
    return true;
}

static enum ianus_capture_result open_proc_fds(int *out)
{
    char pid[32];
    char self[sizeof(pid)];
    uint64_t root_mount, process_mount, fds_mount;
    int process_dir = -1;
    int fd_dir = -1;
    enum ianus_capture_result result = IANUS_CAPTURE_UNAVAILABLE;
    const int length = snprintf(pid, sizeof(pid), "%jd", (intmax_t)getpid());
    int proc_root = open("/proc", DIRECTORY_FLAGS);
    if (length <= 0 || (size_t)length >= sizeof(pid) || proc_root < 0 ||
        !proc_mount_id(proc_root, &root_mount) ||
        readlinkat(proc_root, "self", self, sizeof(self)) != (ssize_t)length ||
        memcmp(pid, self, (size_t)length) != 0) {
        goto done;
    }
    process_dir = openat(proc_root, pid, DIRECTORY_FLAGS);
    if (process_dir < 0 || !proc_mount_id(process_dir, &process_mount) ||
        process_mount != root_mount) {
        goto done;
    }
    fd_dir = openat(process_dir, "fd", DIRECTORY_FLAGS);
    if (fd_dir >= 0 && proc_mount_id(fd_dir, &fds_mount) && fds_mount == root_mount) {
        result = IANUS_CAPTURE_OK;
    }

done:
    close_once(&process_dir, &result);
    close_once(&proc_root, &result);
    if (result == IANUS_CAPTURE_OK) {
        *out = fd_dir;
    } else {
        close_once(&fd_dir, &result);
    }
    return result;
}

static int reopen_readonly(int proc_fds, int pin)
{
    char number[32];
    const int length = snprintf(number, sizeof(number), "%d", pin);
    if (length <= 0 || (size_t)length >= sizeof(number)) {
        return -1;
    }
    return openat(proc_fds, number, O_RDONLY | O_CLOEXEC);
}

static enum ianus_capture_result open_source(struct capture_files *files, int inbox_fd,
                                             uid_t owner, const struct ianus_capture_request *input,
                                             struct stat *source_info)
{
    files->source_pin = openat(inbox_fd, input->selector, PIN_FLAGS);
    if (files->source_pin < 0) {
        return errno == ENOENT || errno == EACCES ? IANUS_CAPTURE_DENIED :
                                                  IANUS_CAPTURE_UNAVAILABLE;
    }
    if (fstat(files->source_pin, source_info) != 0) {
        return IANUS_CAPTURE_UNAVAILABLE;
    }
    if (!S_ISREG(source_info->st_mode) || source_info->st_nlink != 1 ||
        !protected_mode(source_info, owner, 0600)) {
        return IANUS_CAPTURE_DENIED;
    }
    if (source_info->st_size != (off_t)input->size) {
        return IANUS_CAPTURE_MISMATCH;
    }
    files->source = reopen_readonly(files->proc_fds, files->source_pin);
    struct stat reopened;
    if (files->source < 0 || !readonly_fd(files->source) || fstat(files->source, &reopened) != 0) {
        return IANUS_CAPTURE_UNAVAILABLE;
    }
    return same_source(source_info, &reopened) ? IANUS_CAPTURE_OK : IANUS_CAPTURE_MISMATCH;
}

static bool capture_name_absent(int private_fd)
{
    struct stat entry;
    return fstatat(private_fd, CAPTURE_NAME, &entry, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

static enum ianus_capture_result create_capture(struct capture_files *files, int private_fd,
                                                uid_t owner)
{
    files->writer = openat(private_fd, CAPTURE_NAME,
                           O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (files->writer < 0) {
        if (errno == EEXIST || errno == ELOOP) {
            return IANUS_CAPTURE_UNKNOWN;
        }
        return capture_name_absent(private_fd) ? IANUS_CAPTURE_UNAVAILABLE : IANUS_CAPTURE_UNKNOWN;
    }
    files->created = true;
    struct stat *created = &files->capture_identity;
    if (!cloexec(files->writer) || fstat(files->writer, created) != 0 ||
        !S_ISREG(created->st_mode) || created->st_nlink != 1 || created->st_size != 0 ||
        !protected_mode(created, owner, 0600)) {
        return IANUS_CAPTURE_UNKNOWN;
    }
    files->capture_pin = openat(private_fd, CAPTURE_NAME, PIN_FLAGS);
    struct stat named;
    if (files->capture_pin < 0 || fstat(files->capture_pin, &named) != 0 ||
        !same_source(created, &named)) {
        return IANUS_CAPTURE_UNKNOWN;
    }
    return IANUS_CAPTURE_OK;
}

static enum ianus_capture_result write_block(int fd, const uint8_t *block, size_t size,
                                             uint64_t deadline_ms)
{
    size_t offset = 0u;
    size_t interrupted = 0u;
    while (offset < size) {
        const enum ianus_capture_result check = check_deadline(deadline_ms);
        if (check != IANUS_CAPTURE_OK) {
            return check;
        }
        const ssize_t count = write(fd, block + offset, size - offset);
        if (count < 0 && errno == EINTR && interrupted++ < INTERRUPTION_LIMIT) {
            continue;
        }
        if (count <= 0 || (size_t)count > size - offset) {
            return IANUS_CAPTURE_UNAVAILABLE;
        }
        offset += (size_t)count;
    }
    return IANUS_CAPTURE_OK;
}

static enum ianus_capture_result check_bytes(int reader, int writer,
                                             const struct ianus_capture_request *input,
                                             uint64_t deadline_ms)
{
    mbedtls_sha256_context hash;
    uint8_t block[4096];
    uint8_t digest[sizeof(input->sha256)];
    size_t offset = 0u;
    size_t interrupted = 0u;
    mbedtls_sha256_init(&hash);
    enum ianus_capture_result result = mbedtls_sha256_starts(&hash, 0) == 0 ?
                                       IANUS_CAPTURE_OK : IANUS_CAPTURE_UNAVAILABLE;
    while (result == IANUS_CAPTURE_OK) {
        result = check_deadline(deadline_ms);
        if (result != IANUS_CAPTURE_OK) {
            break;
        }
        const size_t remaining = (size_t)input->size - offset;
        const size_t count = remaining == 0u ? 1u :
                             (remaining < sizeof(block) ? remaining : sizeof(block));
        const ssize_t got = pread(reader, block, count, (off_t)offset);
        if (got < 0 && errno == EINTR && interrupted++ < INTERRUPTION_LIMIT) {
            continue;
        }
        if (got < 0 || (size_t)got > count) {
            result = IANUS_CAPTURE_UNAVAILABLE;
            break;
        }
        if (got == 0 && remaining == 0u) {
            if (mbedtls_sha256_finish(&hash, digest) != 0) {
                result = IANUS_CAPTURE_UNAVAILABLE;
            } else if (memcmp(digest, input->sha256, sizeof(digest)) != 0) {
                result = IANUS_CAPTURE_MISMATCH;
            }
            break;
        }
        if (got == 0 || remaining == 0u) {
            result = IANUS_CAPTURE_MISMATCH;
            break;
        }
        const size_t length = (size_t)got;
        if (mbedtls_sha256_update(&hash, block, length) != 0) {
            result = IANUS_CAPTURE_UNAVAILABLE;
        } else if (writer >= 0) {
            result = write_block(writer, block, length, deadline_ms);
        }
        offset += length;
    }
    mbedtls_sha256_free(&hash);
    mbedtls_platform_zeroize(block, sizeof(block));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return result;
}

static bool still_selected(int inbox_fd, const char *selector, int source,
                           const struct stat *initial)
{
    struct stat held, named;
    return fstat(source, &held) == 0 && same_source(initial, &held) &&
           fstatat(inbox_fd, selector, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           same_source(initial, &named);
}

static bool unlink_owned(int private_fd, const struct capture_files *files)
{
    struct stat held, named;
    return fstat(files->capture_pin, &held) == 0 && held.st_nlink == 1 &&
           same_inode(&files->capture_identity, &held) &&
           held.st_uid == files->capture_identity.st_uid &&
           held.st_mode == files->capture_identity.st_mode &&
           fstatat(private_fd, CAPTURE_NAME, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           same_source(&held, &named) && unlinkat(private_fd, CAPTURE_NAME, 0) == 0;
}

static enum ianus_capture_result verify_capture(struct capture_files *files, uid_t owner,
                                                const struct ianus_capture_request *input,
                                                uint64_t deadline_ms)
{
    files->reader = reopen_readonly(files->proc_fds, files->capture_pin);
    struct stat sealed;
    if (files->reader < 0 || !readonly_fd(files->reader) || fstat(files->reader, &sealed) != 0 ||
        !same_inode(&files->capture_identity, &sealed) || !S_ISREG(sealed.st_mode) ||
        sealed.st_nlink != 1 || sealed.st_size != (off_t)input->size ||
        !protected_mode(&sealed, owner, 0600)) {
        return IANUS_CAPTURE_UNKNOWN;
    }
    const enum ianus_capture_result result = check_bytes(files->reader, -1, input, deadline_ms);
    return result == IANUS_CAPTURE_MISMATCH ? IANUS_CAPTURE_UNKNOWN : result;
}

static enum ianus_capture_result finish_capture(struct capture_files *files, int private_fd,
                                                uint64_t deadline_ms, int *sealed_fd,
                                                enum ianus_capture_result result)
{
    close_once(&files->writer, &result);
    close_once(&files->source, &result);
    close_once(&files->source_pin, &result);
    close_once(&files->proc_fds, &result);
    if (files->created && result != IANUS_CAPTURE_UNKNOWN && !unlink_owned(private_fd, files)) {
        result = IANUS_CAPTURE_UNKNOWN;
    }
    close_once(&files->capture_pin, &result);

    if (result == IANUS_CAPTURE_OK) {
        struct stat sealed;
        if (fstat(files->reader, &sealed) != 0 || sealed.st_nlink != 0 ||
            !same_inode(&files->capture_identity, &sealed)) {
            result = IANUS_CAPTURE_UNKNOWN;
        } else {
            result = check_deadline(deadline_ms);
        }
    }
    if (result == IANUS_CAPTURE_OK) {
        *sealed_fd = files->reader;
    } else {
        close_once(&files->reader, &result);
    }
    return result;
}

enum ianus_capture_result ianus_capture_seal(int inbox_fd, int private_fd, uid_t owner,
                                             const struct ianus_capture_request *request,
                                             uint64_t deadline_ms, int *sealed_fd)
{
    if (request == NULL || sealed_fd == NULL || !ianus_capture_selector_valid(request->selector) ||
        request->size == 0u || request->size > IANUS_CAPTURE_LIMIT) {
        return IANUS_CAPTURE_INVALID;
    }
    enum ianus_capture_result result = check_deadline(deadline_ms);
    if (result != IANUS_CAPTURE_OK) {
        return result;
    }
    struct stat inbox, private, source;
    if (owner != geteuid() || !protected_directory(inbox_fd, owner, &inbox) ||
        !protected_directory(private_fd, owner, &private) || same_inode(&inbox, &private)) {
        return IANUS_CAPTURE_DENIED;
    }
    if (!capture_name_absent(private_fd)) {
        return IANUS_CAPTURE_UNKNOWN;
    }
    struct capture_files files = {
        .proc_fds = -1, .source_pin = -1, .source = -1, .writer = -1,
        .capture_pin = -1, .reader = -1,
    };
    result = open_proc_fds(&files.proc_fds);
    if (result == IANUS_CAPTURE_OK) {
        result = open_source(&files, inbox_fd, owner, request, &source);
    }
    if (result == IANUS_CAPTURE_OK) {
        result = check_deadline(deadline_ms);
    }
    if (result == IANUS_CAPTURE_OK) {
        result = create_capture(&files, private_fd, owner);
    }
    if (result == IANUS_CAPTURE_OK) {
        result = check_bytes(files.source, files.writer, request, deadline_ms);
    }
    if (result == IANUS_CAPTURE_OK &&
        !still_selected(inbox_fd, request->selector, files.source, &source)) {
        result = IANUS_CAPTURE_MISMATCH;
    }
    close_once(&files.writer, &result);
    if (result == IANUS_CAPTURE_OK) {
        result = verify_capture(&files, owner, request, deadline_ms);
    }
    return finish_capture(&files, private_fd, deadline_ms, sealed_fd, result);
}

enum ianus_capture_result ianus_capture_seal_upload(const uint8_t *bytes, size_t size, uid_t owner,
                                                     uint64_t deadline_ms, uint8_t sha256[32], int *sealed_fd)
{
    if (bytes == NULL || size == 0u || size > IANUS_CAPTURE_LIMIT || sha256 == NULL || sealed_fd == NULL)
        return IANUS_CAPTURE_INVALID;
    if (owner != geteuid())
        return IANUS_CAPTURE_DENIED;
    enum ianus_capture_result result = check_deadline(deadline_ms);
    if (result != IANUS_CAPTURE_OK)
        return result;

    const int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int writer = memfd_create("ianus-upload", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    int proc_fds = -1;
    int reader = -1;
    if (writer < 0 || fchmod(writer, 0600) != 0) {
        result = IANUS_CAPTURE_UNAVAILABLE;
    } else {
        result = write_block(writer, bytes, size, deadline_ms);
    }
    if (result == IANUS_CAPTURE_OK && fcntl(writer, F_ADD_SEALS, seals) < 0)
        result = IANUS_CAPTURE_UNAVAILABLE;
    if (result == IANUS_CAPTURE_OK)
        result = open_proc_fds(&proc_fds);
    if (result == IANUS_CAPTURE_OK) {
        struct stat staged, reopened;
        reader = reopen_readonly(proc_fds, writer);
        const int actual_seals = reader >= 0 ? fcntl(reader, F_GET_SEALS) : -1;
        if (reader < 0 || !readonly_fd(reader) || fstat(writer, &staged) != 0 ||
            fstat(reader, &reopened) != 0 || !same_inode(&staged, &reopened) ||
            !S_ISREG(reopened.st_mode) || !protected_mode(&reopened, owner, 0600) ||
            reopened.st_nlink != 0 || reopened.st_size != (off_t)size ||
            actual_seals < 0 || (actual_seals & seals) != seals)
            result = IANUS_CAPTURE_UNAVAILABLE;
    }
    close_once(&proc_fds, &result);
    close_once(&writer, &result);
    if (result == IANUS_CAPTURE_OK) {
        mbedtls_sha256_context hash;
        mbedtls_sha256_init(&hash);
        if (mbedtls_sha256_starts(&hash, 0) != 0 ||
            mbedtls_sha256_update(&hash, bytes, size) != 0 ||
            mbedtls_sha256_finish(&hash, sha256) != 0)
            result = IANUS_CAPTURE_UNAVAILABLE;
        mbedtls_sha256_free(&hash);
    }
    if (result == IANUS_CAPTURE_OK)
        result = check_deadline(deadline_ms);
    if (result == IANUS_CAPTURE_OK)
        *sealed_fd = reader;
    else
        close_once(&reader, &result);
    return result;
}
