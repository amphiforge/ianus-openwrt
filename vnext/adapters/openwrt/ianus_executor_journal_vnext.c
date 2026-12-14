#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "ianus_executor_journal_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <mbedtls/sha256.h>

static const char journal[] = "executor-custody.v1";
static const char temporary[] = ".executor-custody.v1.tmp";

/* Canonical fixed-width big-endian envelope, followed by payload and digest.
 * The digest covers every header byte and the complete payload. */
static const uint8_t magic[] = { 'I', 'A', 'N', 'U', 'S', 'J', 'N', 'L' };
enum {
    VERSION = 8, PHASE = 12, SEQUENCE = 16, BOOT = 24, NETNS_DEV = 40,
    NETNS_INO = 48, PAYLOAD_SIZE = 56, HEADER_SIZE = 64, DIGEST_SIZE = 32,
};

static void put_be(uint8_t *bytes, size_t size, uint64_t value)
{
    while (size > 0u) {
        bytes[--size] = (uint8_t)value;
        value >>= 8u;
    }
}

static uint64_t get_be(const uint8_t *bytes, size_t size)
{
    uint64_t value = 0u;
    for (size_t i = 0u; i < size; ++i) value = (value << 8u) | bytes[i];
    return value;
}

static bool admissible(int directory, const struct ianus_executor_journal_context_vnext *context)
{
    static const uint8_t zero_boot[16] = {0};
    struct stat state;
    return context && memcmp(context->boot_id, zero_boot, sizeof(zero_boot)) != 0 &&
        context->netns_ino != 0u && fstat(directory, &state) == 0 && S_ISDIR(state.st_mode) &&
        state.st_uid == 0 && (state.st_mode & 07777) == 0700;
}

static bool phase_valid(uint64_t phase)
{
    return phase == IANUS_EXECUTOR_JOURNAL_PREPARED || phase == IANUS_EXECUTOR_JOURNAL_SETTLED;
}

static bool temp_absent(int directory)
{
    struct stat state;
    return fstatat(directory, temporary, &state, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static bool file_valid(const struct stat *state)
{
    return S_ISREG(state->st_mode) && state->st_uid == 0 && state->st_nlink == 1 &&
        (state->st_mode & 07777) == 0600;
}

static bool matching_name(int directory, const char *name, const struct stat *state, off_t size)
{
    struct stat found;
    return fstatat(directory, name, &found, AT_SYMLINK_NOFOLLOW) == 0 && file_valid(&found) &&
        found.st_dev == state->st_dev && found.st_ino == state->st_ino && found.st_size == size;
}

static bool read_all(int fd, void *buffer, size_t size)
{
    uint8_t *bytes = buffer;
    while (size != 0u) {
        const ssize_t count = read(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        bytes += (size_t)count;
        size -= (size_t)count;
    }
    return true;
}

static bool write_all(int fd, const void *buffer, size_t size)
{
    const uint8_t *bytes = buffer;
    while (size != 0u) {
        const ssize_t count = write(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        bytes += (size_t)count;
        size -= (size_t)count;
    }
    return true;
}

static bool verify_digest(int fd, const uint8_t header[HEADER_SIZE], void *payload, size_t size)
{
    mbedtls_sha256_context hash;
    mbedtls_sha256_init(&hash);
    bool ok = mbedtls_sha256_starts(&hash, 0) == 0 &&
        mbedtls_sha256_update(&hash, header, HEADER_SIZE) == 0;
    uint8_t scratch[4096];
    size_t offset = 0u;
    while (ok && offset < size) {
        size_t chunk = size - offset;
        if (chunk > sizeof(scratch)) chunk = sizeof(scratch);
        uint8_t *target = payload ? (uint8_t *)payload + offset : scratch;
        ok = read_all(fd, target, chunk) && mbedtls_sha256_update(&hash, target, chunk) == 0;
        offset += chunk;
    }
    uint8_t actual[DIGEST_SIZE];
    uint8_t expected[DIGEST_SIZE];
    uint8_t tail;
    ok = ok && mbedtls_sha256_finish(&hash, actual) == 0 && read_all(fd, expected, sizeof(expected)) &&
        memcmp(actual, expected, sizeof(actual)) == 0 && read(fd, &tail, 1u) == 0;
    mbedtls_sha256_free(&hash);
    return ok;
}

static enum ianus_executor_journal_result_vnext read_record(
    int directory, const struct ianus_executor_journal_context_vnext *context,
    struct ianus_executor_journal_record_vnext *record, void *payload, size_t capacity)
{
    if (!admissible(directory, context) || !temp_absent(directory)) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    struct stat named;
    if (fstatat(directory, journal, &named, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? IANUS_EXECUTOR_JOURNAL_MISSING : IANUS_EXECUTOR_JOURNAL_REJECTED;
    if (!file_valid(&named)) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    const int fd = openat(directory, journal, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    struct stat state;
    uint8_t header[HEADER_SIZE];
    bool ok = fstat(fd, &state) == 0 && file_valid(&state) &&
        state.st_dev == named.st_dev && state.st_ino == named.st_ino &&
        state.st_size >= HEADER_SIZE + DIGEST_SIZE &&
        state.st_size <= HEADER_SIZE + DIGEST_SIZE + IANUS_EXECUTOR_JOURNAL_VNEXT_LIMIT &&
        read_all(fd, header, sizeof(header));
    struct ianus_executor_journal_record_vnext decoded = {0};
    if (ok) {
        const uint64_t length = get_be(header + PAYLOAD_SIZE, 8u);
        const uint64_t phase = get_be(header + PHASE, 4u);
        decoded.sequence = get_be(header + SEQUENCE, 8u);
        ok = memcmp(header, magic, sizeof(magic)) == 0 && get_be(header + VERSION, 4u) == 1u &&
            phase_valid(phase) && decoded.sequence != 0u &&
            memcmp(header + BOOT, context->boot_id, sizeof(context->boot_id)) == 0 &&
            get_be(header + NETNS_DEV, 8u) == context->netns_dev &&
            get_be(header + NETNS_INO, 8u) == context->netns_ino &&
            length == (uint64_t)(state.st_size - HEADER_SIZE - DIGEST_SIZE) &&
            (!payload || length <= capacity);
        if (ok) {
            decoded.phase = (enum ianus_executor_journal_phase_vnext)phase;
            decoded.size = (size_t)length;
            ok = verify_digest(fd, header, payload, decoded.size) &&
                matching_name(directory, journal, &state, state.st_size) && temp_absent(directory);
        }
    }
    if (close(fd) != 0 || !ok) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    *record = decoded;
    return IANUS_EXECUTOR_JOURNAL_OK;
}

enum ianus_executor_journal_result_vnext ianus_executor_journal_vnext_read(
    int directory, const struct ianus_executor_journal_context_vnext *context,
    struct ianus_executor_journal_record_vnext *record, void *payload, size_t capacity)
{
    if (!record || !payload) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    return read_record(directory, context, record, payload, capacity);
}

enum ianus_executor_journal_result_vnext ianus_executor_journal_vnext_write(
    int directory, const struct ianus_executor_journal_context_vnext *context,
    uint64_t prior_sequence, enum ianus_executor_journal_phase_vnext phase,
    const void *payload, size_t size)
{
    if (!phase_valid(phase) || prior_sequence == UINT64_MAX || size > IANUS_EXECUTOR_JOURNAL_VNEXT_LIMIT ||
        (!payload && size != 0u)) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    struct ianus_executor_journal_record_vnext prior;
    const enum ianus_executor_journal_result_vnext current = read_record(directory, context, &prior, NULL, 0u);
    if (prior_sequence == 0u ? current != IANUS_EXECUTOR_JOURNAL_MISSING :
        (current != IANUS_EXECUTOR_JOURNAL_OK || prior.sequence != prior_sequence))
        return IANUS_EXECUTOR_JOURNAL_REJECTED;

    uint8_t header[HEADER_SIZE];
    memcpy(header, magic, sizeof(magic));
    put_be(header + VERSION, 4u, 1u);
    put_be(header + PHASE, 4u, phase);
    put_be(header + SEQUENCE, 8u, prior_sequence + 1u);
    memcpy(header + BOOT, context->boot_id, sizeof(context->boot_id));
    put_be(header + NETNS_DEV, 8u, context->netns_dev);
    put_be(header + NETNS_INO, 8u, context->netns_ino);
    put_be(header + PAYLOAD_SIZE, 8u, size);

    mbedtls_sha256_context hash;
    uint8_t digest[DIGEST_SIZE];
    mbedtls_sha256_init(&hash);
    const bool hashed = mbedtls_sha256_starts(&hash, 0) == 0 &&
        mbedtls_sha256_update(&hash, header, sizeof(header)) == 0 &&
        (size == 0u || mbedtls_sha256_update(&hash, payload, size) == 0) &&
        mbedtls_sha256_finish(&hash, digest) == 0;
    mbedtls_sha256_free(&hash);
    if (!hashed) return IANUS_EXECUTOR_JOURNAL_REJECTED;

    const int fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return IANUS_EXECUTOR_JOURNAL_REJECTED;
    struct stat state;
    const off_t length = (off_t)(HEADER_SIZE + DIGEST_SIZE + size);
    const bool staged = fstat(fd, &state) == 0 && file_valid(&state) &&
        write_all(fd, header, sizeof(header)) && write_all(fd, payload, size) &&
        write_all(fd, digest, sizeof(digest)) && fsync(fd) == 0 &&
        matching_name(directory, temporary, &state, length);
    if (close(fd) != 0 || !staged || renameat(directory, temporary, directory, journal) != 0 ||
        fsync(directory) != 0 || !matching_name(directory, journal, &state, length))
        return IANUS_EXECUTOR_JOURNAL_UNCERTAIN;
    return IANUS_EXECUTOR_JOURNAL_OK;
}
