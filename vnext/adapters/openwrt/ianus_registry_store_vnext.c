#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "ianus_registry_store_vnext.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/openat2.h>
#include <sys/syscall.h>
#endif

#define DIRECTORY_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define FILE_FLAGS (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
#define OBJECT_NAME_BYTES 38u
#define INTERRUPT_RETRIES 32u

/* All paths are fixed basenames or "." relative to a held directory FD. */
static int open_child(int directory, const char *name, int flags, mode_t mode)
{
#ifdef __linux__
    const struct open_how how = {
        .flags = (__u64)(unsigned int)flags,
        .mode = (__u64)mode,
        .resolve = RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS,
    };
    return (int)syscall(SYS_openat2, directory, name, &how, sizeof(how));
#else
    return openat(directory, name, flags, mode);
#endif
}

static enum ianus_store_read_result stat_child(int directory, const char *name,
                                               struct stat *value)
{
#ifdef __linux__
    const int fd = open_child(directory, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd >= 0) {
        const bool valid = fstat(fd, value) == 0;
        return close(fd) == 0 && valid ? IANUS_STORE_READ_OK : IANUS_STORE_READ_ERROR;
    }
#else
    if (fstatat(directory, name, value, AT_SYMLINK_NOFOLLOW) == 0) {
        return IANUS_STORE_READ_OK;
    }
#endif
    return errno == ENOENT ? IANUS_STORE_READ_ABSENT : IANUS_STORE_READ_ERROR;
}

static struct ianus_writer_identity identity(const struct stat *value)
{
    return (struct ianus_writer_identity){ (uint64_t)value->st_dev, (uint64_t)value->st_ino };
}

static bool same_file(struct ianus_writer_identity first, struct ianus_writer_identity second)
{
    return first.device == second.device && first.inode == second.inode;
}

static bool same_id(struct ianus_metadata_id first, struct ianus_metadata_id second)
{
    return first.high == second.high && first.low == second.low;
}

static bool exact_permissions(const struct stat *value, uid_t uid, mode_t mode)
{
    return value->st_uid == uid && (value->st_mode & (mode_t)07777) == mode;
}

static bool verified_directory(int fd, uid_t uid, struct stat *value)
{
    return fd >= 0 && fstat(fd, value) == 0 && S_ISDIR(value->st_mode) &&
           exact_permissions(value, uid, 0700);
}

static bool verify_directories(const struct ianus_registry_store *store)
{
    if (store == NULL || store->workspace == NULL) {
        return false;
    }
    struct stat settings, objects, named;
    return verified_directory(store->settings_fd, store->uid, &settings) &&
           verified_directory(store->objects_fd, store->uid, &objects) &&
           same_file(identity(&settings), store->settings_identity) &&
           same_file(identity(&objects), store->objects_identity) &&
           stat_child(store->settings_fd, "objects", &named) == IANUS_STORE_READ_OK &&
           S_ISDIR(named.st_mode) && exact_permissions(&named, store->uid, 0700) &&
           same_file(identity(&named), store->objects_identity);
}

static bool open_store(struct ianus_registry_store *store, int directory_fd,
                       uid_t owner, struct ianus_store_workspace *workspace, bool writer)
{
    if (store == NULL || directory_fd < 0 || workspace == NULL) {
        return false;
    }
    struct ianus_registry_store candidate = {
        .settings_fd = open_child(directory_fd, ".", DIRECTORY_FLAGS, 0),
        .objects_fd = -1, .uid = owner, .workspace = workspace,
    };
    struct stat settings, objects;
    if (!verified_directory(candidate.settings_fd, owner, &settings) ||
        (writer && flock(candidate.settings_fd, LOCK_EX | LOCK_NB) != 0)) {
        (void)ianus_registry_store_close(&candidate);
        return false;
    }

    candidate.objects_fd = open_child(candidate.settings_fd, "objects", DIRECTORY_FLAGS, 0);
    bool objects_verified = verified_directory(candidate.objects_fd, owner, &objects);
#ifndef __linux__
    objects_verified = objects_verified && settings.st_dev == objects.st_dev;
#endif
    if (!objects_verified) {
        (void)ianus_registry_store_close(&candidate);
        return false;
    }
    candidate.settings_identity = identity(&settings);
    candidate.objects_identity = identity(&objects);
    if (!verify_directories(&candidate)) {
        (void)ianus_registry_store_close(&candidate);
        return false;
    }
    *store = candidate;
    return true;
}

bool ianus_registry_store_open(struct ianus_registry_store *store, int directory_fd,
                              uid_t owner, struct ianus_store_workspace *workspace)
{
    return open_store(store, directory_fd, owner, workspace, true);
}

bool ianus_registry_store_close(struct ianus_registry_store *store)
{
    if (store == NULL) {
        return false;
    }
    const int objects = store->objects_fd;
    const int settings = store->settings_fd;
    store->objects_fd = -1;
    store->settings_fd = -1;
    store->workspace = NULL;
    const bool objects_closed = objects < 0 || close(objects) == 0;
    const bool settings_closed = settings < 0 || close(settings) == 0;
    return objects_closed && settings_closed;
}

struct location { int directory; char name[OBJECT_NAME_BYTES]; };

static bool locate(const struct ianus_registry_store *store, struct ianus_writer_file file,
                   struct location *location)
{
    const char *temp;
    switch (file.kind) {
    case IANUS_WRITER_OBJECT: {
        const char hex[] = "0123456789abcdef";
        const uint64_t halves[] = { file.object.high, file.object.low };
        for (size_t word = 0; word < 2u; ++word) {
            for (size_t digit = 0; digit < 16u; ++digit) {
                location->name[word * 16u + digit] = hex[(halves[word] >> ((15u - digit) * 4u)) & 15u];
            }
        }
        memcpy(location->name + 32u, ".conf", sizeof(".conf"));
        location->directory = store->objects_fd;
        return true;
    }
    case IANUS_WRITER_REGISTRY_TEMP:
        temp = "registry.json.tmp";
        break;
    default:
        return false;
    }
    memcpy(location->name, temp, strlen(temp) + 1u);
    location->directory = store->settings_fd;
    return true;
}

static bool published_location(const struct ianus_registry_store *store,
                               enum ianus_writer_channel channel, struct location *location)
{
    if (channel != IANUS_WRITER_REGISTRY) {
        return false;
    }
    static const char name[] = "registry.json";
    memcpy(location->name, name, sizeof(name));
    location->directory = store->settings_fd;
    return true;
}

static bool protected_regular(const struct ianus_registry_store *store, const struct stat *value)
{
    bool protected = S_ISREG(value->st_mode) && exact_permissions(value, store->uid, 0600) &&
                     value->st_nlink == 1;
#ifndef __linux__
    protected = protected && (uint64_t)value->st_dev == store->settings_identity.device;
#endif
    return protected;
}

static enum ianus_store_read_result snapshot(const struct ianus_registry_store *store,
                                             const struct location *location, struct stat *value)
{
    const enum ianus_store_read_result result = stat_child(location->directory, location->name, value);
    if (result != IANUS_STORE_READ_OK) {
        return result;
    }
    return protected_regular(store, value) ? IANUS_STORE_READ_OK : IANUS_STORE_READ_ERROR;
}

static bool same_snapshot(const struct stat *left, const struct stat *right)
{
#ifdef __APPLE__
    const struct timespec lm = left->st_mtimespec, rm = right->st_mtimespec;
    const struct timespec lc = left->st_ctimespec, rc = right->st_ctimespec;
#else
    const struct timespec lm = left->st_mtim, rm = right->st_mtim;
    const struct timespec lc = left->st_ctim, rc = right->st_ctim;
#endif
    return same_file(identity(left), identity(right)) && left->st_size == right->st_size &&
           lm.tv_sec == rm.tv_sec && lm.tv_nsec == rm.tv_nsec &&
           lc.tv_sec == rc.tv_sec && lc.tv_nsec == rc.tv_nsec;
}

static bool matching_file(const struct ianus_registry_store *store, const struct location *location,
                         int fd, const struct ianus_writer_identity *expected, struct stat *value)
{
    struct stat named;
    return fstat(fd, value) == 0 && protected_regular(store, value) &&
           (expected == NULL || same_file(identity(value), *expected)) &&
           snapshot(store, location, &named) == IANUS_STORE_READ_OK &&
           same_snapshot(value, &named);
}

static bool stream_contents(int fd, size_t size, uint8_t *out, const uint8_t *expected,
                            uint8_t digest[IANUS_METADATA_DIGEST_BYTES])
{
    mbedtls_sha256_context hash;
    uint8_t block[8192];
    size_t offset = 0u;
    size_t interrupted = 0u;
    mbedtls_sha256_init(&hash);
    bool valid = mbedtls_sha256_starts(&hash, 0) == 0;
    while (valid && offset < size) {
        const size_t remaining = size - offset;
        const size_t count = remaining < sizeof(block) ? remaining : sizeof(block);
        uint8_t *bytes = out != NULL ? out + offset : block;
        const ssize_t got = read(fd, bytes, count);
        if (got < 0 && errno == EINTR && interrupted++ < INTERRUPT_RETRIES) {
            continue;
        }
        if (got <= 0 || (size_t)got > count) {
            valid = false;
            break;
        }
        const size_t length = (size_t)got;
        valid = (expected == NULL || memcmp(expected + offset, bytes, length) == 0) &&
                mbedtls_sha256_update(&hash, bytes, length) == 0;
        offset += length;
    }
    ssize_t tail = -1;
    if (valid) {
        do {
            tail = read(fd, block, 1u);
        } while (tail < 0 && errno == EINTR && interrupted++ < INTERRUPT_RETRIES);
    }
    valid = valid && tail == 0 && mbedtls_sha256_finish(&hash, digest) == 0;
    mbedtls_sha256_free(&hash);
    return valid;
}

static enum ianus_store_read_result read_named(
    const struct ianus_registry_store *store, const struct location *location,
    const struct ianus_writer_identity *expected_id, uint8_t *data, size_t capacity,
    const struct ianus_writer_bytes *expected, size_t *size,
    uint8_t digest[IANUS_METADATA_DIGEST_BYTES])
{
    const int fd = open_child(location->directory, location->name, O_RDONLY | FILE_FLAGS, 0);
    if (fd < 0) {
        return errno == ENOENT ? IANUS_STORE_READ_ABSENT : IANUS_STORE_READ_ERROR;
    }
    struct stat before, after;
    bool valid = matching_file(store, location, fd, expected_id, &before) &&
                 before.st_size >= 0 && (uintmax_t)before.st_size <= capacity;
    size_t count = 0u;
    if (valid) {
        count = (size_t)before.st_size;
        valid = (expected == NULL || expected->size == count) &&
                stream_contents(fd, count, data, expected != NULL ? expected->data : NULL, digest) &&
                matching_file(store, location, fd, expected_id, &after) &&
                same_snapshot(&before, &after);
    }
    if (close(fd) != 0 || !valid) {
        return IANUS_STORE_READ_ERROR;
    }
    *size = count;
    return IANUS_STORE_READ_OK;
}

static bool verify_object(struct ianus_registry_store *store,
                          const struct ianus_metadata_content *content)
{
    struct location location;
    const struct ianus_writer_bytes expected = { NULL, content->original_size };
    size_t size;
    uint8_t digest[IANUS_METADATA_DIGEST_BYTES];
    return locate(store, (struct ianus_writer_file){ IANUS_WRITER_OBJECT, content->object }, &location) &&
           read_named(store, &location, NULL, NULL, IANUS_METADATA_ORIGINAL_LIMIT,
                      &expected, &size, digest) == IANUS_STORE_READ_OK &&
           memcmp(digest, content->sha256, sizeof(digest)) == 0;
}

bool ianus_registry_store_read_original(struct ianus_registry_store *store,
    const struct ianus_metadata_content *content, uint8_t *bytes, size_t capacity)
{
    if (store == NULL || content == NULL || bytes == NULL ||
        content->original_size > capacity || content->original_size > IANUS_METADATA_ORIGINAL_LIMIT ||
        !verify_directories(store)) return false;
    struct location location;
    const struct ianus_writer_bytes expected = { NULL, content->original_size };
    size_t size;
    uint8_t digest[IANUS_METADATA_DIGEST_BYTES];
    return locate(store, (struct ianus_writer_file){ IANUS_WRITER_OBJECT, content->object }, &location) &&
           read_named(store, &location, NULL, bytes, capacity, &expected, &size, digest) == IANUS_STORE_READ_OK &&
           memcmp(digest, content->sha256, sizeof(digest)) == 0;
}

bool ianus_registry_store_read_original_at(int directory_fd, uid_t owner,
    struct ianus_store_workspace *workspace, const struct ianus_metadata_content *content,
    uint8_t *bytes, size_t capacity)
{
    struct ianus_registry_store reader;
    if (!open_store(&reader, directory_fd, owner, workspace, false)) return false;
    const bool verified = ianus_registry_store_read_original(&reader, content, bytes, capacity);
    return ianus_registry_store_close(&reader) && verified;
}

static enum ianus_store_read_result read_registry_envelope(struct ianus_registry_store *store,
                                                          struct ianus_writer_fingerprint *fingerprint)
{
    struct location location;
    if (!verify_directories(store) || !published_location(store, IANUS_WRITER_REGISTRY, &location)) {
        return IANUS_STORE_READ_ERROR;
    }
    struct ianus_store_workspace *workspace = store->workspace;
    size_t size;
    enum ianus_store_read_result result = read_named(store, &location, NULL, workspace->bytes,
        sizeof(workspace->bytes), NULL, &size, fingerprint->sha256);
    if (result != IANUS_STORE_READ_OK) {
        fingerprint->present = false;
        return result;
    }
    if (ianus_registry_decode(workspace->bytes, size, &workspace->observed, &workspace->scratch)
        != IANUS_REGISTRY_CODEC_OK) {
        return IANUS_STORE_READ_ERROR;
    }
    fingerprint->present = true;
    return IANUS_STORE_READ_OK;
}

static enum ianus_store_read_result read_registry(struct ianus_registry_store *store,
                                                 struct ianus_writer_fingerprint *fingerprint)
{
    const enum ianus_store_read_result result = read_registry_envelope(store, fingerprint);
    if (result != IANUS_STORE_READ_OK) {
        return result;
    }
    const struct ianus_metadata_model *model = &store->workspace->observed.metadata;
    for (size_t i = 0; i < model->count; ++i) {
        if (!verify_object(store, &model->profiles[i].content)) {
            return IANUS_STORE_READ_ERROR;
        }
    }
    return IANUS_STORE_READ_OK;
}

static enum ianus_store_read_result load_published(struct ianus_registry_store *store,
                                                  struct ianus_store_readback *readback)
{
    struct ianus_store_readback next = { 0 };
    const enum ianus_store_read_result result = read_registry(store, &next.registry);
    if (result != IANUS_STORE_READ_OK) {
        return result;
    }
    *readback = next;
    return IANUS_STORE_READ_OK;
}

enum ianus_store_read_result ianus_registry_store_load(
    struct ianus_registry_store *store, struct ianus_registry_state *state,
    struct ianus_store_readback *readback)
{
    if (store == NULL || state == NULL || readback == NULL) return IANUS_STORE_READ_ERROR;
    const enum ianus_store_read_result result = load_published(store, readback);
    if (result == IANUS_STORE_READ_OK) *state = store->workspace->observed;
    return result;
}

enum ianus_store_read_result ianus_registry_store_read_published_at(
    int directory_fd, uid_t owner, struct ianus_store_workspace *workspace,
    struct ianus_registry_state *state, struct ianus_store_readback *readback)
{
    struct ianus_registry_store reader;
    if (state == NULL || readback == NULL || !open_store(&reader, directory_fd, owner, workspace, false))
        return IANUS_STORE_READ_ERROR;
    struct ianus_store_readback next;
    const enum ianus_store_read_result result = load_published(&reader, &next);
    if (!ianus_registry_store_close(&reader)) return IANUS_STORE_READ_ERROR;
    if (result == IANUS_STORE_READ_OK) {
        *state = workspace->observed;
        *readback = next;
    }
    return result;
}

static bool write_all(int fd, struct ianus_writer_bytes bytes)
{
    size_t offset = 0u;
    size_t interrupted = 0u;
    while (offset < bytes.size) {
        const size_t remaining = bytes.size - offset;
        const ssize_t sent = write(fd, bytes.data + offset, remaining);
        if (sent < 0 && errno == EINTR && interrupted++ < INTERRUPT_RETRIES) {
            continue;
        }
        if (sent <= 0 || (size_t)sent > remaining) {
            return false;
        }
        offset += (size_t)sent;
    }
    return true;
}

static enum ianus_writer_io create_write(void *context, struct ianus_writer_file file,
    struct ianus_writer_bytes bytes, struct ianus_writer_owned *owned)
{
    struct ianus_registry_store *store = context;
    struct location location;
    const size_t limit = file.kind == IANUS_WRITER_REGISTRY_TEMP ? IANUS_REGISTRY_JSON_LIMIT :
                         IANUS_METADATA_ORIGINAL_LIMIT;
    if (!verify_directories(store) || !locate(store, file, &location) || bytes.size > limit ||
        (bytes.size != 0u && bytes.data == NULL)) {
        return IANUS_WRITER_IO_FAILED;
    }
    const int fd = open_child(location.directory, location.name,
                             O_WRONLY | O_CREAT | O_EXCL | FILE_FLAGS, 0600);
    if (fd < 0) {
        return errno == EIO || errno == EINTR ? IANUS_WRITER_IO_UNCERTAIN : IANUS_WRITER_IO_FAILED;
    }

    *owned = (struct ianus_writer_owned){ .file = file, .occupied = true };
    struct stat value;
    enum ianus_writer_io result = IANUS_WRITER_IO_UNCERTAIN;
    if (fchmod(fd, 0600) == 0 && matching_file(store, &location, fd, NULL, &value)) {
        owned->identity = identity(&value);
        owned->identified = true;
        result = write_all(fd, bytes) ? IANUS_WRITER_IO_OK : IANUS_WRITER_IO_FAILED;
        if (!matching_file(store, &location, fd, &owned->identity, &value)) {
            result = IANUS_WRITER_IO_UNCERTAIN;
        }
    }
    return close(fd) == 0 ? result : IANUS_WRITER_IO_UNCERTAIN;
}

static enum ianus_writer_io verify(void *context, const struct ianus_writer_owned *owned,
    struct ianus_writer_bytes bytes, const uint8_t expected_sha[IANUS_METADATA_DIGEST_BYTES])
{
    struct ianus_registry_store *store = context;
    struct location location;
    size_t size;
    uint8_t digest[IANUS_METADATA_DIGEST_BYTES];
    return verify_directories(store) && owned->identified && locate(store, owned->file, &location) &&
           read_named(store, &location, &owned->identity, NULL, bytes.size, &bytes,
                      &size, digest) == IANUS_STORE_READ_OK &&
           memcmp(digest, expected_sha, sizeof(digest)) == 0 ?
           IANUS_WRITER_IO_OK : IANUS_WRITER_IO_FAILED;
}

static enum ianus_writer_io sync_file(void *context, const struct ianus_writer_owned *owned)
{
    struct ianus_registry_store *store = context;
    struct location location;
    if (!verify_directories(store) || !owned->identified || !locate(store, owned->file, &location)) {
        return IANUS_WRITER_IO_FAILED;
    }
    const int fd = open_child(location.directory, location.name, O_RDWR | FILE_FLAGS, 0);
    if (fd < 0) {
        return IANUS_WRITER_IO_FAILED;
    }
    struct stat value;
    const bool synced = matching_file(store, &location, fd, &owned->identity, &value) &&
                        fsync(fd) == 0 && matching_file(store, &location, fd, &owned->identity, &value);
    return close(fd) == 0 && synced ? IANUS_WRITER_IO_OK : IANUS_WRITER_IO_UNCERTAIN;
}

static enum ianus_writer_io sync_dir(void *context, enum ianus_writer_directory which)
{
    struct ianus_registry_store *store = context;
    if (!verify_directories(store)) {
        return IANUS_WRITER_IO_FAILED;
    }
    int fd;
    if (which == IANUS_WRITER_SETTINGS_DIRECTORY) {
        fd = store->settings_fd;
    } else if (which == IANUS_WRITER_OBJECTS_DIRECTORY) {
        fd = store->objects_fd;
    } else {
        return IANUS_WRITER_IO_FAILED;
    }
    return fsync(fd) == 0 ? IANUS_WRITER_IO_OK : IANUS_WRITER_IO_UNCERTAIN;
}

static enum ianus_writer_io identify(void *context, struct ianus_writer_file file,
                                    struct ianus_writer_identity *out)
{
    struct ianus_registry_store *store = context;
    struct location location;
    struct stat value;
    if (!verify_directories(store) || !locate(store, file, &location) ||
        snapshot(store, &location, &value) != IANUS_STORE_READ_OK) {
        return IANUS_WRITER_IO_FAILED;
    }
    *out = identity(&value);
    return IANUS_WRITER_IO_OK;
}

static enum ianus_writer_io replace(void *context, const struct ianus_writer_owned *owned,
                                    enum ianus_writer_channel channel)
{
    struct ianus_registry_store *store = context;
    struct stat value;
    struct location from, to;
    if (!verify_directories(store) || !owned->identified || owned->file.kind != IANUS_WRITER_REGISTRY_TEMP ||
        !locate(store, owned->file, &from) || !published_location(store, channel, &to) ||
        snapshot(store, &from, &value) != IANUS_STORE_READ_OK ||
        !same_file(identity(&value), owned->identity) ||
        snapshot(store, &to, &value) == IANUS_STORE_READ_ERROR) {
        return IANUS_WRITER_IO_FAILED;
    }
    if (renameat(from.directory, from.name, to.directory, to.name) != 0 ||
        snapshot(store, &to, &value) != IANUS_STORE_READ_OK ||
        !same_file(identity(&value), owned->identity) ||
        snapshot(store, &from, &value) != IANUS_STORE_READ_ABSENT) {
        return IANUS_WRITER_IO_UNCERTAIN;
    }
    return IANUS_WRITER_IO_OK;
}

static enum ianus_writer_io observe(void *context, enum ianus_writer_channel channel,
                                    struct ianus_writer_fingerprint *fingerprint)
{
    struct ianus_writer_fingerprint observed = { 0 };
    if (channel != IANUS_WRITER_REGISTRY ||
        read_registry(context, &observed) == IANUS_STORE_READ_ERROR) {
        return IANUS_WRITER_IO_FAILED;
    }
    *fingerprint = observed;
    return IANUS_WRITER_IO_OK;
}

static enum ianus_writer_io unlink_owned(void *context, const struct ianus_writer_owned *owned)
{
    struct ianus_registry_store *store = context;
    struct location location;
    struct stat value;
    if (!verify_directories(store) || !owned->identified || !locate(store, owned->file, &location)) {
        return IANUS_WRITER_IO_FAILED;
    }
    const enum ianus_store_read_result result = snapshot(store, &location, &value);
    if (result == IANUS_STORE_READ_ABSENT) {
        return IANUS_WRITER_IO_OK;
    }
    if (result != IANUS_STORE_READ_OK || !same_file(identity(&value), owned->identity)) {
        return IANUS_WRITER_IO_FAILED;
    }
    return unlinkat(location.directory, location.name, 0) == 0 ?
           IANUS_WRITER_IO_OK : IANUS_WRITER_IO_UNCERTAIN;
}

const struct ianus_writer_io_ops *ianus_registry_store_io(void)
{
    static const struct ianus_writer_io_ops ops = {
        create_write, verify, sync_file, sync_dir, identify, replace, observe, unlink_owned,
    };
    return &ops;
}

static bool object_name(const char *name, struct ianus_metadata_id *out)
{
    if (strlen(name) != 37u || strcmp(name + 32u, ".conf") != 0) {
        return false;
    }
    uint64_t halves[2] = { 0u, 0u };
    for (size_t i = 0; i < 32u; ++i) {
        const char digit = name[i];
        unsigned int nibble;
        if (digit >= '0' && digit <= '9') {
            nibble = (unsigned int)(digit - '0');
        } else if (digit >= 'a' && digit <= 'f') {
            nibble = (unsigned int)(digit - 'a') + 10u;
        } else {
            return false;
        }
        halves[i / 16u] = (halves[i / 16u] << 4) | nibble;
    }
    *out = (struct ianus_metadata_id){ halves[0], halves[1] };
    return true;
}

static bool in_registry(const struct ianus_registry_state *published, struct ianus_metadata_id id)
{
    for (size_t i = 0; i < published->metadata.count; ++i) {
        if (same_id(published->metadata.profiles[i].content.object, id)) {
            return true;
        }
    }
    return false;
}

static bool observe_remnant(struct ianus_registry_store *store, struct ianus_writer_file file,
                            struct ianus_writer_owned *out)
{
    struct location location;
    struct stat value;
    if (!locate(store, file, &location)) {
        return false;
    }
    const enum ianus_store_read_result result = snapshot(store, &location, &value);
    if (result == IANUS_STORE_READ_ERROR) {
        return false;
    }
    if (result == IANUS_STORE_READ_OK) {
        *out = (struct ianus_writer_owned){
            .file = file, .identity = identity(&value), .occupied = true, .identified = true,
        };
    }
    return true;
}

static bool scan_objects(struct ianus_registry_store *store,
    const struct ianus_registry_state *published, struct ianus_writer_owned *extra)
{
    const int fd = open_child(store->objects_fd, ".", DIRECTORY_FLAGS, 0);
    if (fd < 0) {
        return false;
    }
    DIR *directory = fdopendir(fd);
    if (directory == NULL) {
        (void)close(fd);
        return false;
    }
    size_t count = 0u;
    bool valid = true;
    while (valid) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (entry == NULL) {
            valid = errno == 0;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        struct ianus_metadata_id id;
        if (++count > published->metadata.count + 1u || !object_name(entry->d_name, &id)) {
            valid = false;
        } else if (!in_registry(published, id)) {
            const struct ianus_writer_file file = { IANUS_WRITER_OBJECT, id };
            valid = !extra->occupied && observe_remnant(store, file, extra) && extra->identified;
        }
    }
    return closedir(directory) == 0 && valid;
}

static bool same_fingerprint(const struct ianus_writer_fingerprint *first,
                             const struct ianus_writer_fingerprint *second)
{
    return first->present == second->present && (!first->present ||
           memcmp(first->sha256, second->sha256, sizeof(first->sha256)) == 0);
}

bool ianus_registry_store_attach(struct ianus_registry_store *store,
                                 struct ianus_registry_writer *writer,
                                 struct ianus_registry_state *state,
                                 struct ianus_store_readback *readback)
{
    if (writer == NULL || state == NULL || readback == NULL) {
        return false;
    }
    struct ianus_store_readback next = { 0 };
    struct ianus_writer_fingerprint first = { 0 };
    if (read_registry(store, &first) != IANUS_STORE_READ_OK ||
        sync_dir(store, IANUS_WRITER_SETTINGS_DIRECTORY) != IANUS_WRITER_IO_OK ||
        read_registry(store, &next.registry) != IANUS_STORE_READ_OK ||
        !same_fingerprint(&first, &next.registry)) {
        return false;
    }
    struct ianus_writer_owned extra = { 0 }, registry_temp = { 0 };
    const struct ianus_writer_file registry = { .kind = IANUS_WRITER_REGISTRY_TEMP };
    if (!scan_objects(store, &store->workspace->observed, &extra) ||
        !observe_remnant(store, registry, &registry_temp)) {
        return false;
    }
    const uint64_t generation = store->workspace->observed.metadata.generation;
    struct ianus_registry_writer attached;
    if (!verify_directories(store) ||
        !ianus_registry_writer_init(&attached, ianus_registry_store_io(), store,
                                    generation, next.registry, extra.occupied ? &extra : NULL,
                                    registry_temp.occupied ? &registry_temp : NULL)) {
        return false;
    }
    *writer = attached;
    *state = store->workspace->observed;
    *readback = next;
    return true;
}

static enum ianus_writer_outcome encoding_failure(enum ianus_registry_codec_result result)
{
    return result == IANUS_REGISTRY_CODEC_INVALID || result == IANUS_REGISTRY_CODEC_BUFFER ?
           IANUS_WRITER_INVALID : IANUS_WRITER_NOT_SAVED;
}

static bool overlap(const void *first, size_t first_size, const void *second, size_t second_size)
{
    const uintptr_t a = (uintptr_t)first, b = (uintptr_t)second;
    return first_size != 0u && second_size != 0u &&
           (a <= b ? b - a < first_size : a - b < second_size);
}

static bool workspace_overlap(const struct ianus_registry_store *store, const void *value, size_t bytes)
{
    return overlap(store->workspace, sizeof(*store->workspace), value, bytes);
}

static bool canonical_fingerprint(const struct ianus_registry_state *state,
    struct ianus_store_workspace *workspace, uint8_t digest[IANUS_METADATA_DIGEST_BYTES])
{
    size_t size;
    return ianus_registry_encode(state, workspace->bytes, sizeof(workspace->bytes), &size)
           == IANUS_REGISTRY_CODEC_OK && mbedtls_sha256(workspace->bytes, size, digest, 0) == 0;
}

static enum ianus_writer_outcome check_current(struct ianus_registry_store *store,
    const struct ianus_registry_writer *writer, const struct ianus_registry_state *current,
    bool require_objects)
{
    struct ianus_writer_fingerprint disk = { 0 };
    const enum ianus_store_read_result result = require_objects ?
        read_registry(store, &disk) : read_registry_envelope(store, &disk);
    if (result == IANUS_STORE_READ_ERROR) {
        return IANUS_WRITER_NOT_SAVED;
    }
    if (!same_fingerprint(&disk, &writer->registry.previous)) {
        return IANUS_WRITER_STALE;
    }
    if (result == IANUS_STORE_READ_ABSENT) {
        return !require_objects && current->metadata.generation == 0u && current->metadata.count == 0u ?
               IANUS_WRITER_SAVED : IANUS_WRITER_STALE;
    }

    uint8_t actual[IANUS_METADATA_DIGEST_BYTES], supplied[IANUS_METADATA_DIGEST_BYTES];
    struct ianus_store_workspace *workspace = store->workspace;
    if (!canonical_fingerprint(&workspace->observed, workspace, actual) ||
        !canonical_fingerprint(current, workspace, supplied)) {
        return IANUS_WRITER_NOT_SAVED;
    }
    return memcmp(actual, supplied, sizeof(actual)) == 0 ? IANUS_WRITER_SAVED : IANUS_WRITER_STALE;
}

enum ianus_registry_codec_result ianus_registry_store_prepare_candidate(
    const struct ianus_registry_state *next, uint8_t *encoded, size_t capacity,
    size_t *size, struct ianus_writer_fingerprint *fingerprint)
{
    if (!next || !encoded || !size || !fingerprint) return IANUS_REGISTRY_CODEC_INVALID;
    size_t length;
    const enum ianus_registry_codec_result result = ianus_registry_encode(next, encoded, capacity, &length);
    if (result != IANUS_REGISTRY_CODEC_OK) return result;
    struct ianus_writer_fingerprint candidate = { .present = true };
    if (mbedtls_sha256(encoded, length, candidate.sha256, 0) != 0) return IANUS_REGISTRY_CODEC_PROVIDER;
    *fingerprint = candidate;
    *size = length;
    return IANUS_REGISTRY_CODEC_OK;
}

enum ianus_writer_outcome ianus_registry_store_publish(
    struct ianus_registry_store *store, struct ianus_registry_writer *writer,
    const struct ianus_registry_state *current,
    const struct ianus_registry_state *next, struct ianus_writer_bytes original,
    uint8_t *encoded, size_t capacity)
{
    if (!verify_directories(store) || writer == NULL || writer->context != store ||
        next == NULL || workspace_overlap(store, current, sizeof(*current)) ||
        workspace_overlap(store, next, sizeof(*next)) || workspace_overlap(store, encoded, capacity) ||
        workspace_overlap(store, original.data, original.size) ||
        overlap(encoded, capacity, original.data, original.size) || !ianus_registry_validate(current)) {
        return IANUS_WRITER_INVALID;
    }
    if (writer->generation != current->metadata.generation) {
        return IANUS_WRITER_STALE;
    }
    if (writer->running || writer->registry.uncertain) {
        return IANUS_WRITER_BUSY;
    }
    const enum ianus_writer_outcome verified = check_current(store, writer, current, false);
    if (verified != IANUS_WRITER_SAVED) {
        return verified;
    }
    size_t size;
    struct ianus_writer_fingerprint fingerprint;
    const enum ianus_registry_codec_result prepared = ianus_registry_store_prepare_candidate(
        next, encoded, capacity, &size, &fingerprint);
    if (prepared != IANUS_REGISTRY_CODEC_OK) return encoding_failure(prepared);
    struct ianus_writer_registry_change change = {
        .current = &current->metadata, .next = &next->metadata, .registry = { encoded, size },
        .registry_fingerprint = fingerprint, .original = original,
    };
    return ianus_registry_writer_publish(writer, &change);
}
