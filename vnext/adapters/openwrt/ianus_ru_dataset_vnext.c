#define _GNU_SOURCE

#include "ianus_ru_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <mbedtls/sha256.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DATA_DIR "/usr/share/ianus-vnext/datasets/"
#define MANIFEST_BYTES 672u
#define LOOKUP_LIMIT 128u
#define READBACK_LIMIT (512u * 1024u)
#define CUSTOM_READBACK_LIMIT (2u * 1024u * 1024u)
#define NATIVE_LIMIT_MS UINT64_C(20000)
#define CLEANUP_LIMIT_MS UINT64_C(1000)
#define INPUT_LIMIT_MS UINT64_C(5000)
#define UPLOAD_LIMIT_MS UINT64_C(10000)
#define NFT_PATH "/usr/sbin/nft"
#define TABLE_NAME "ianus_vnext_ru"
#define SET_NAME "ru"
#define SET_COMMENT "Ianus bundled RU v1"
#define NFT_TABLE "ip " TABLE_NAME
#define NFT_SET NFT_TABLE " " SET_NAME

static const char manifest_sha[] = "cd72665c4e4c4d37f3de1cf7f77fa8fc6ee5acc6b56e67d6d9d46db1a3acdc28";
static const char dataset_sha[] = "4da1f3882b270c090034762cb2ebe967c9bc593164eb5bb76433eda623b1dd61";

struct dataset_selection {
    unsigned char *storage;
    const unsigned char *bytes;
    size_t size;
    const struct ianus_ru_vnext_range *ranges;
    size_t count;
    size_t input_count;
    void *decoded;
    bool custom;
    char sha[65];
    char id[65];
};

enum native_result {
    NATIVE_READY,
    NATIVE_FAILED,
    NATIVE_UNKNOWN,
    NATIVE_PENDING
};

static int private_fd(int fd)
{
    if (fd < 0 || fd >= 3) {
        return fd;
    }
    const int duplicate = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return duplicate;
}

static ssize_t read_retry(int fd, void *buffer, size_t size)
{
    for (unsigned int attempt = 0u; attempt < 16u; ++attempt) {
        const ssize_t count = read(fd, buffer, size);
        if (count >= 0 || errno != EINTR) {
            return count;
        }
    }
    return -1;
}

static bool checked_asset(const char *path, unsigned char *bytes, size_t size, const char *expected)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    struct stat info;
    bool valid = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size == (off_t)size;
    for (size_t offset = 0u; valid && offset < size;) {
        const ssize_t count = read_retry(fd, bytes + offset, size - offset);
        if (count <= 0) {
            valid = false;
        } else {
            offset += (size_t)count;
        }
    }
    unsigned char tail;
    valid = valid && read_retry(fd, &tail, sizeof(tail)) == 0;
    valid = close(fd) == 0 && valid;

    unsigned char digest[32];
    if (!valid || mbedtls_sha256(bytes, size, digest, 0) != 0) {
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t index = 0u; index < sizeof(digest); ++index) {
        if (expected[index * 2u] != hex[digest[index] >> 4u] ||
            expected[index * 2u + 1u] != hex[digest[index] & 15u]) {
            return false;
        }
    }
    return true;
}

static bool write_batch(FILE *program, const unsigned char *bytes, size_t size, bool replace)
{
    /* Boot creation refuses an existing table. Replacement is one nft batch. */
    const char *setup = replace ? "flush set " NFT_SET "\n" :
              "create table " NFT_TABLE "\n"
              "add set " NFT_SET " { type ipv4_addr; flags interval; auto-merge;"
              " comment \"" SET_COMMENT "\"; }\n";
    if (fputs(setup, program) == EOF || fputs("add element " NFT_SET " {\n", program) == EOF) {
        return false;
    }
    const unsigned char *cursor = bytes;
    const unsigned char *end = bytes + size;
    while (cursor != end) {
        const unsigned char *line_end = memchr(cursor, '\n', (size_t)(end - cursor));
        if (line_end == NULL) {
            return false;
        }
        const size_t length = (size_t)(line_end - cursor);
        if (fwrite(cursor, 1u, length, program) != length ||
            fputs(line_end + 1 == end ? "\n}\n" : ",\n", program) == EOF) {
            return false;
        }
        cursor = line_end + 1;
    }
    return true;
}

static int seal_batch(const unsigned char *bytes, size_t size, bool replace)
{
    int batch = private_fd(memfd_create("ianus-ru-nft", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (batch < 0) {
        return -1;
    }
    int writer = fcntl(batch, F_DUPFD_CLOEXEC, 3);
    FILE *program = writer < 0 ? NULL : fdopen(writer, "w");
    if (program == NULL) {
        if (writer >= 0) {
            close(writer);
        }
        close(batch);
        return -1;
    }
    const bool written = write_batch(program, bytes, size, replace);
    if (fclose(program) != 0 || !written ||
        fcntl(batch, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE | F_SEAL_SEAL) == -1 ||
        lseek(batch, 0, SEEK_SET) != 0) {
        close(batch);
        return -1;
    }
    return batch;
}

static bool monotonic_ms(uint64_t *out)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L ||
        (uint64_t)now.tv_sec > (UINT64_MAX - 1000u - NATIVE_LIMIT_MS) / 1000u) {
        return false;
    }
    *out = (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
    return true;
}

static pid_t child_status(pid_t child, int *status)
{
    for (unsigned int attempt = 0u; attempt < 16u; ++attempt) {
        const pid_t result = waitpid(child, status, WNOHANG);
        if (result >= 0 || errno != EINTR) {
            return result;
        }
    }
    return -1;
}

/* A wait failure is distinct from the child's exit status. */
static bool wait_child(pid_t child, int *status, uint64_t deadline, bool *reaped)
{
    uint64_t now;
    while (monotonic_ms(&now) && now < deadline) {
        const pid_t result = child_status(child, status);
        if (result == child) {
            *reaped = true;
            return monotonic_ms(&now) && now < deadline;
        }
        if (result < 0) {
            return false;
        }
        const struct timespec pause = { .tv_sec = 0, .tv_nsec = 10000000L };
        nanosleep(&pause, NULL);
    }
    return false;
}

static bool cap_readback(size_t maximum)
{
    struct rlimit limit;
    if (getrlimit(RLIMIT_FSIZE, &limit) != 0) {
        return false;
    }
    if (limit.rlim_cur > (rlim_t)maximum) {
        limit.rlim_cur = (rlim_t)maximum;
        return setrlimit(RLIMIT_FSIZE, &limit) == 0;
    }
    return true;
}

static void exec_nft(int batch, int readback, size_t readback_limit, int sink, pid_t parent)
{
    int input = batch >= 0 ? batch : sink;
    int output = readback >= 0 ? readback : sink;
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) == 0 &&
        getppid() == parent && (readback < 0 || cap_readback(readback_limit)) &&
        dup2(input, STDIN_FILENO) >= 0 && dup2(output, STDOUT_FILENO) >= 0 &&
        dup2(sink, STDERR_FILENO) >= 0) {
        char *const create[] = {NFT_PATH, "-f", "-", NULL};
        char *const list[] = {NFT_PATH, "-j", "-n", "list", "set", "ip", TABLE_NAME, SET_NAME, NULL};
        char *const environment[] = {"LC_ALL=C", NULL};
        execve(NFT_PATH, batch >= 0 ? create : list, environment);
    }
    _exit(126);
}

static enum native_result run_nft(int batch, int readback, size_t readback_limit, uint64_t deadline)
{
    int sink = private_fd(open("/dev/null", O_RDWR | O_CLOEXEC));
    uint64_t now = 0u;
    if (sink < 0 || !monotonic_ms(&now) || now >= deadline) {
        if (sink >= 0) {
            close(sink);
        }
        return NATIVE_FAILED;
    }
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child == 0) {
        exec_nft(batch, readback, readback_limit, sink, parent);
    }
    close(sink);
    if (child < 0) {
        return NATIVE_FAILED;
    }
    int status;
    bool reaped = false;
    if (wait_child(child, &status, deadline, &reaped)) {
        return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? NATIVE_READY : NATIVE_UNKNOWN;
    }
    /*
     * WNOHANG left the child unreaped. A final query also prevents signalling
     * after a wait error has lost custody.
     */
    if (!reaped) {
        const pid_t observed = child_status(child, &status);
        if (observed == child) {
            reaped = true;
        } else if (observed == 0) {
            kill(child, SIGKILL);
            if (monotonic_ms(&now)) {
                (void)wait_child(child, &status, now + CLEANUP_LIMIT_MS, &reaped);
            }
        }
    }
    return reaped ? NATIVE_UNKNOWN : NATIVE_PENDING;
}

static bool json_text(const json_t *value, const char *expected)
{
    const char *text = json_string_value(value);
    return text != NULL && json_string_length(value) == strlen(expected) && strcmp(text, expected) == 0;
}

static bool json_address(const json_t *value, uint32_t *out)
{
    return ianus_ru_vnext_parse_address(json_string_value(value), json_string_length(value), out);
}

static bool json_interval(const json_t *value, struct ianus_ru_vnext_range *out)
{
    if (json_address(value, &out->first)) {
        out->last = out->first;
        return true;
    }
    if (json_object_size(value) != 1u) {
        return false;
    }
    const json_t *prefix = json_object_get(value, "prefix");
    if (prefix != NULL) {
        const json_t *length = json_object_get(prefix, "len");
        const json_int_t bits = json_integer_value(length);
        if (!json_is_integer(length) || bits < 0 || bits > 32 ||
            !json_address(json_object_get(prefix, "addr"), &out->first)) {
            return false;
        }
        const uint32_t mask = (uint32_t)((UINT64_C(1) << (32u - (unsigned int)bits)) - 1u);
        out->last = out->first | mask;
        return (out->first & mask) == 0u;
    }
    const json_t *pair = json_object_get(value, "range");
    return json_array_size(pair) == 2u && json_address(json_array_get(pair, 0u), &out->first) &&
           json_address(json_array_get(pair, 1u), &out->last) && out->first <= out->last;
}

static int range_order(const void *left, const void *right)
{
    const struct ianus_ru_vnext_range *a = left;
    const struct ianus_ru_vnext_range *b = right;
    return (a->first > b->first) - (a->first < b->first);
}

static struct ianus_ru_vnext_range merged_range(const struct ianus_ru_vnext_range *ranges,
                                                size_t count, size_t *position)
{
    struct ianus_ru_vnext_range result = ranges[(*position)++];
    while (*position < count && ranges[*position].first <= (uint64_t)result.last + 1u) {
        if (ranges[*position].last > result.last) {
            result.last = ranges[*position].last;
        }
        ++*position;
    }
    return result;
}

static bool matches_union(const json_t *entries, const struct dataset_selection *dataset)
{
    const size_t count = json_array_size(entries);
    const size_t maximum = dataset->custom ? IANUS_RU_UPLOAD_PREFIXES : IANUS_RU_VNEXT_PREFIXES;
    if (count == 0u || count > maximum) {
        return false;
    }
    struct ianus_ru_vnext_range *ranges = calloc(count, sizeof(*ranges));
    if (ranges == NULL) {
        return false;
    }
    bool matches = true;
    for (size_t i = 0u; i < count && matches; ++i) {
        matches = json_interval(json_array_get(entries, i), &ranges[i]);
    }
    if (matches) {
        qsort(ranges, count, sizeof(*ranges), range_order);
    }
    size_t actual = 0u;
    size_t expected = 0u;
    while (matches && actual < count && expected < dataset->count) {
        const struct ianus_ru_vnext_range a = merged_range(ranges, count, &actual);
        const struct ianus_ru_vnext_range b = merged_range(dataset->ranges, dataset->count, &expected);
        matches = a.first == b.first && a.last == b.last;
    }
    free(ranges);
    return matches && actual == count && expected == dataset->count;
}

static bool matches_readback(int readback, size_t maximum, const struct dataset_selection *dataset)
{
    struct stat info;
    if (fstat(readback, &info) != 0 || info.st_size <= 0 || info.st_size > (off_t)maximum ||
        lseek(readback, 0, SEEK_SET) != 0) {
        return false;
    }
    json_t *root = json_loadfd(readback, JSON_REJECT_DUPLICATES, NULL);
    const json_t *rows = json_object_get(root, "nftables");
    const size_t count = json_array_size(rows);
    const json_t *set = json_object_get(json_array_get(rows, count == 3u ? 2u : 1u), "set");
    const json_t *flags = json_object_get(set, "flags");
    const json_t *table = json_object_get(json_array_get(rows, 1u), "table");
    const bool table_matches = count == 2u || (count == 3u &&
        json_text(json_object_get(table, "family"), "ip") && json_text(json_object_get(table, "name"), TABLE_NAME));
    const bool matches =
        table_matches && json_is_object(json_object_get(json_array_get(rows, 0u), "metainfo")) &&
        json_text(json_object_get(set, "family"), "ip") && json_text(json_object_get(set, "table"), TABLE_NAME) &&
        json_text(json_object_get(set, "name"), SET_NAME) && json_text(json_object_get(set, "type"), "ipv4_addr") &&
        json_text(json_object_get(set, "comment"), SET_COMMENT) && json_array_size(flags) == 1u &&
        json_text(json_array_get(flags, 0u), "interval") && matches_union(json_object_get(set, "elem"), dataset);
    json_decref(root);
    return matches;
}

static bool verify_set(const struct dataset_selection *dataset, uint64_t deadline)
{
    int readback = private_fd(memfd_create("ianus-ru-readback", MFD_CLOEXEC));
    if (readback < 0) {
        return false;
    }
    uint64_t after = 0u;
    const size_t maximum = dataset->custom ? CUSTOM_READBACK_LIMIT : READBACK_LIMIT;
    const bool verified = run_nft(-1, readback, maximum, deadline) == NATIVE_READY &&
                          matches_readback(readback, maximum, dataset) &&
                          monotonic_ms(&after) && after < deadline;
    return close(readback) == 0 && verified;
}

static enum native_result update_set(const struct dataset_selection *dataset, uint64_t deadline, bool replace)
{
    const int batch = seal_batch(dataset->bytes, dataset->size, replace);
    if (batch < 0) {
        return NATIVE_FAILED;
    }
    const enum native_result result = run_nft(batch, -1, 0u, deadline);
    close(batch);
    return result;
}

static enum native_result publish(const struct dataset_selection *dataset)
{
    uint64_t now = 0u;
    if (!monotonic_ms(&now)) {
        return NATIVE_FAILED;
    }
    const uint64_t deadline = now + NATIVE_LIMIT_MS;
    if (verify_set(dataset, deadline)) {
        return NATIVE_READY;
    }
    const enum native_result result = update_set(dataset, deadline, false);
    if (result != NATIVE_READY) {
        return result;
    }
    return verify_set(dataset, deadline) ? NATIVE_READY : NATIVE_UNKNOWN;
}

static int unavailable(const char *reason)
{
    printf("I_N5_RU unavailable %s\n", reason);
    return 1;
}

#define RU_WORK_DIR "/tmp/ianus-vnext"
#define RU_STATE_DIR "/etc/ianus-vnext"
#define RU_STATE "ru-dataset.v1"
#define RU_STATE_NEXT ".ru-dataset.next"
#define RU_PENDING "pending"
#define RU_PENDING_NEXT ".pending.next"
#define RU_INTENT "apply-in-progress"
#define RU_MAGIC "IANUSRU1"
#define RU_MAGIC_SIZE (sizeof(RU_MAGIC) - 1u)
#define RU_DIGEST_SIZE 32u
#define RU_ID_OFFSET (RU_MAGIC_SIZE + RU_DIGEST_SIZE)
#define RU_COUNT_OFFSET (RU_ID_OFFSET + RU_DIGEST_SIZE)
#define RU_SNAPSHOT_HEADER (RU_COUNT_OFFSET + 4u)
#define RU_RECOVERY_MS UINT64_C(5000)

enum snapshot_result { SNAPSHOT_MISSING, SNAPSHOT_VALID, SNAPSHOT_BAD, SNAPSHOT_ERROR };
enum lock_result { RU_LOCKED, RU_BUSY, RU_LOCK_ERROR };

struct ru_files {
    int temp;
    int state;
    int lock;
};

static void release_dataset(struct dataset_selection *dataset)
{
    free(dataset->decoded);
    free(dataset->storage);
    *dataset = (struct dataset_selection){0};
}

static enum snapshot_result bundled_dataset(struct dataset_selection *out)
{
    struct ianus_ru_vnext *parsed = malloc(sizeof(*parsed));
    unsigned char *bytes = malloc(IANUS_RU_VNEXT_BYTES);
    const bool allocated = parsed != NULL && bytes != NULL;
    if (!allocated || !checked_asset(DATA_DIR "ru-ipv4.txt", bytes, IANUS_RU_VNEXT_BYTES, dataset_sha) ||
        !ianus_ru_vnext_parse(bytes, IANUS_RU_VNEXT_BYTES, parsed)) {
        free(parsed);
        free(bytes);
        return allocated ? SNAPSHOT_BAD : SNAPSHOT_ERROR;
    }
    *out = (struct dataset_selection){ .storage = bytes, .bytes = bytes, .size = IANUS_RU_VNEXT_BYTES,
        .ranges = parsed->ranges, .count = parsed->count, .decoded = parsed };
    memcpy(out->sha, dataset_sha, sizeof(dataset_sha));
    return SNAPSHOT_VALID;
}

static bool read_exact(int fd, void *memory, size_t size)
{
    unsigned char *bytes = memory;
    while (size != 0u) {
        const ssize_t count = read_retry(fd, bytes, size);
        if (count <= 0) return false;
        bytes += (size_t)count;
        size -= (size_t)count;
    }
    unsigned char extra;
    return read_retry(fd, &extra, 1u) == 0;
}

static bool manual_ru_board(int fd, off_t size)
{
    static const char *const boards[] = { "tplink,archer-ax55-v1\n", "netcraze,nc-1812\n" };
    char name[32];
    if (size <= 0 || size > (off_t)sizeof(name) || !read_exact(fd, name, (size_t)size))
        return false;
    for (size_t i = 0u; i < sizeof(boards) / sizeof(boards[0]); ++i) {
        if (strlen(boards[i]) == (size_t)size && memcmp(name, boards[i], (size_t)size) == 0)
            return true;
    }
    return false;
}

static bool supports_manual_ru_dataset(void)
{
    struct stat identity;
    const int fd = open("/tmp/sysinfo/board_name", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    const bool match = fstat(fd, &identity) == 0 && S_ISREG(identity.st_mode) && identity.st_uid == 0u &&
        (identity.st_mode & 0022u) == 0u && manual_ru_board(fd, identity.st_size);
    return close(fd) == 0 && match;
}

static bool private_directory(int fd)
{
    struct stat info;
    return fd >= 0 && fstat(fd, &info) == 0 && S_ISDIR(info.st_mode) &&
        info.st_uid == 0u && (info.st_mode & 07777u) == 0700u;
}

static bool private_file(const struct stat *info)
{
    return S_ISREG(info->st_mode) && info->st_uid == 0u &&
        (info->st_mode & 07777u) == 0600u && info->st_nlink == 1;
}

static void close_ru_files(struct ru_files *files)
{
    if (files->lock >= 0) close(files->lock);
    if (files->state >= 0) close(files->state);
    if (files->temp >= 0) close(files->temp);
}

static int open_ru_temp(void)
{
    const int flags = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;
    const int parent = open(RU_WORK_DIR, flags);
    if (!private_directory(parent)) {
        if (parent >= 0) close(parent);
        return -1;
    }
    int temp = -1;
    if (mkdirat(parent, "ru-manual", 0700) == 0 || errno == EEXIST)
        temp = openat(parent, "ru-manual", flags);
    close(parent);
    if (private_directory(temp)) return temp;
    if (temp >= 0) close(temp);
    return -1;
}

static int open_lock(int dir, const char *leaf)
{
    struct stat info;
    const int fd = openat(dir, leaf, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &info) == 0 && private_file(&info) && info.st_size == 0) return fd;
    close(fd);
    return -1;
}

static enum lock_result take_lock(int fd, int operation, uint64_t wait_ms)
{
    uint64_t now;
    if (!monotonic_ms(&now)) return RU_LOCK_ERROR;
    const uint64_t deadline = now + wait_ms;
    do {
        if (flock(fd, operation | LOCK_NB) == 0) return RU_LOCKED;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return RU_LOCK_ERROR;
        if (wait_ms == 0u) break;
        const struct timespec pause = { .tv_sec = 0, .tv_nsec = 10000000L };
        nanosleep(&pause, NULL);
    } while (monotonic_ms(&now) && now < deadline);
    return RU_BUSY;
}

static enum lock_result open_ru_files(struct ru_files *files, bool exclusive, uint64_t wait_ms)
{
    files->temp = open_ru_temp();
    files->state = open(RU_STATE_DIR, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (files->temp < 0 || !private_directory(files->state)) return RU_LOCK_ERROR;
    files->lock = open_lock(files->temp, "lock");
    if (files->lock < 0) return RU_LOCK_ERROR;
    return take_lock(files->lock, exclusive ? LOCK_EX : LOCK_SH, wait_ms);
}

static bool absent_file(int dir, const char *leaf)
{
    struct stat info;
    return fstatat(dir, leaf, &info, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

static bool remove_private(int dir, const char *leaf)
{
    struct stat info;
    if (fstatat(dir, leaf, &info, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    return private_file(&info) && unlinkat(dir, leaf, 0) == 0;
}

static bool replaceable_file(int dir, const char *leaf)
{
    struct stat info;
    if (fstatat(dir, leaf, &info, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
    return private_file(&info);
}

static bool create_intent(int dir)
{
    const int fd = openat(dir, RU_INTENT, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    return fd >= 0 && close(fd) == 0;
}

static void hex_digest(const unsigned char digest[static RU_DIGEST_SIZE], char text[static 65])
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0u; i < RU_DIGEST_SIZE; ++i) {
        text[i * 2u] = hex[digest[i] >> 4u];
        text[i * 2u + 1u] = hex[digest[i] & 15u];
    }
    text[64] = '\0';
}

static uint32_t snapshot_count(const unsigned char *header)
{
    const unsigned char *encoded = header + RU_COUNT_OFFSET;
    return ((uint32_t)encoded[0] << 24u) | ((uint32_t)encoded[1] << 16u) |
        ((uint32_t)encoded[2] << 8u) | (uint32_t)encoded[3];
}

static void encode_snapshot_count(unsigned char *header, uint32_t count)
{
    unsigned char *encoded = header + RU_COUNT_OFFSET;
    for (size_t i = 0u; i < 4u; ++i) {
        encoded[3u - i] = (unsigned char)(count & 255u);
        count >>= 8u;
    }
}

static bool snapshot_checksum(const unsigned char *snapshot, size_t length,
                              unsigned char digest[static RU_DIGEST_SIZE])
{
    return mbedtls_sha256(snapshot + RU_ID_OFFSET, length - RU_ID_OFFSET, digest, 0) == 0;
}

static bool describe_snapshot(struct dataset_selection *out, unsigned char *snapshot, size_t length,
                              struct ianus_ru_upload_vnext *parsed)
{
    unsigned char digest[RU_DIGEST_SIZE];
    if (mbedtls_sha256(snapshot + RU_SNAPSHOT_HEADER, length - RU_SNAPSHOT_HEADER, digest, 0) != 0)
        return false;
    *out = (struct dataset_selection){ .storage = snapshot, .bytes = snapshot + RU_SNAPSHOT_HEADER,
        .size = length - RU_SNAPSHOT_HEADER, .ranges = parsed->ranges, .count = parsed->count,
        .input_count = snapshot_count(snapshot), .decoded = parsed, .custom = true };
    hex_digest(digest, out->sha);
    hex_digest(snapshot + RU_ID_OFFSET, out->id);
    return true;
}

static enum snapshot_result check_snapshot(struct dataset_selection *out, unsigned char *snapshot, size_t length)
{
    unsigned char digest[RU_DIGEST_SIZE];
    const uint32_t input = snapshot_count(snapshot);
    if (memcmp(snapshot, RU_MAGIC, RU_MAGIC_SIZE) != 0 ||
        input == 0u || input > IANUS_RU_UPLOAD_BYTES ||
        !snapshot_checksum(snapshot, length, digest) ||
        memcmp(snapshot + RU_MAGIC_SIZE, digest, sizeof(digest)) != 0)
        return SNAPSHOT_BAD;
    const size_t size = length - RU_SNAPSHOT_HEADER;
    unsigned char *canonical = malloc(size);
    struct ianus_ru_upload_vnext *parsed = malloc(sizeof(*parsed));
    enum snapshot_result result = SNAPSHOT_ERROR;
    if (canonical != NULL && parsed != NULL) {
        const enum ianus_ru_upload_result normalized = ianus_ru_vnext_normalize(
            snapshot + RU_SNAPSHOT_HEADER, size, canonical, size, parsed);
        if (normalized == IANUS_RU_UPLOAD_OK && parsed->size == size && parsed->count <= input &&
            memcmp(snapshot + RU_SNAPSHOT_HEADER, canonical, size) == 0) {
            if (describe_snapshot(out, snapshot, length, parsed)) result = SNAPSHOT_VALID;
        } else if (normalized != IANUS_RU_UPLOAD_UNAVAILABLE) {
            result = SNAPSHOT_BAD;
        }
    }
    free(canonical);
    if (result != SNAPSHOT_VALID) free(parsed);
    return result;
}

static enum snapshot_result read_snapshot(int dir, const char *leaf, struct dataset_selection *out)
{
    const int fd = openat(dir, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? SNAPSHOT_MISSING : errno == ELOOP ? SNAPSHOT_BAD : SNAPSHOT_ERROR;
    struct stat info;
    unsigned char *bytes = NULL;
    size_t size = 0u;
    if (fstat(fd, &info) == 0 && private_file(&info) && info.st_size > (off_t)RU_SNAPSHOT_HEADER &&
        info.st_size <= (off_t)(RU_SNAPSHOT_HEADER + IANUS_RU_UPLOAD_CANONICAL_BYTES)) {
        size = (size_t)info.st_size;
        bytes = malloc(size);
    }
    const bool read = bytes != NULL && read_exact(fd, bytes, size);
    const bool closed = close(fd) == 0;
    const enum snapshot_result result = read && closed ? check_snapshot(out, bytes, size) :
        size == 0u ? SNAPSHOT_BAD : SNAPSHOT_ERROR;
    if (result != SNAPSHOT_VALID) free(bytes);
    return result;
}

static enum snapshot_result selected_dataset(const struct ru_files *files, struct dataset_selection *out)
{
    if (files == NULL) return bundled_dataset(out);
    const enum snapshot_result result = read_snapshot(files->state, RU_STATE, out);
    return result == SNAPSHOT_MISSING ? bundled_dataset(out) : result;
}

static bool write_snapshot(int dir, const char *leaf, const struct dataset_selection *dataset, bool persistent)
{
    const int fd = openat(dir, leaf, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    const size_t length = RU_SNAPSHOT_HEADER + dataset->size;
    size_t used = 0u;
    bool written = true;
    while (used < length) {
        const ssize_t count = write(fd, dataset->storage + used, length - used);
        if (count <= 0) {
            written = false;
            break;
        }
        used += (size_t)count;
    }
    struct stat info;
    written = written && fstat(fd, &info) == 0 && private_file(&info) && info.st_size == (off_t)length &&
        (!persistent || fsync(fd) == 0);
    return close(fd) == 0 && written;
}

static int outcome(const char *status)
{
    printf("{\"outcome\":\"%s\"}\n", status);
    return fflush(stdout) == 0 ? 0 : 1;
}

static void print_pending(const struct dataset_selection *pending)
{
    if (pending == NULL) {
        fputs("null", stdout);
    } else {
        printf("{\"id\":\"%s\",\"input_prefixes\":%zu,\"prefixes\":%zu}",
            pending->id, pending->input_count, pending->count);
    }
}

static int unavailable_info(const char *error)
{
    if (error == NULL) puts("{\"available\":false}");
    else printf("{\"available\":true,\"outcome\":\"%s\"}\n", error);
    return fflush(stdout) == 0 ? 0 : 1;
}

static bool same_contents(const struct dataset_selection *a, const struct dataset_selection *b)
{
    return a->size == b->size && strcmp(a->sha, b->sha) == 0;
}

static bool durable_matches(const struct ru_files *files, const struct dataset_selection *expected)
{
    struct dataset_selection confirmed = {0};
    const enum snapshot_result selected = read_snapshot(files->state, RU_STATE, &confirmed);
    const bool match = expected->custom ? selected == SNAPSHOT_VALID &&
        same_contents(&confirmed, expected) && strcmp(confirmed.id, expected->id) == 0 :
        selected == SNAPSHOT_MISSING;
    release_dataset(&confirmed);
    return match;
}

static bool stdin_exact(unsigned char *bytes, size_t length, uint64_t limit_ms)
{
    uint64_t now;
    if (!monotonic_ms(&now)) return false;
    const uint64_t deadline = now + limit_ms;
    struct pollfd poller = { .fd = STDIN_FILENO, .events = POLLIN };
    while (monotonic_ms(&now) && now < deadline) {
        const int ready = poll(&poller, 1, (int)(deadline - now));
        if (ready == 0 || (ready < 0 && errno != EINTR)) return false;
        if (ready < 0) continue;
        if ((poller.revents & (POLLIN | POLLHUP)) == 0) return false;
        unsigned char extra;
        const ssize_t count = read(STDIN_FILENO, length != 0u ? bytes : &extra, length != 0u ? length : 1u);
        if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (length == 0u || count <= 0) return length == 0u && count == 0;
        bytes += (size_t)count;
        length -= (size_t)count;
    }
    return false;
}

static unsigned int decimal_size(const char *text, size_t *out)
{
    if (text[0] < '1' || text[0] > '9') return 400u;
    size_t size = 0u;
    bool too_large = false;
    for (const char *cursor = text; *cursor != '\0'; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return 400u;
        const size_t digit = (size_t)(*cursor - '0');
        if (size > (IANUS_RU_UPLOAD_BYTES - digit) / 10u) too_large = true;
        if (!too_large) size = size * 10u + digit;
    }
    if (too_large) return 413u;
    *out = size;
    return 200u;
}

static bool valid_id(const unsigned char id[static 64])
{
    for (size_t i = 0u; i < 64u; ++i) {
        if ((id[i] < '0' || id[i] > '9') && (id[i] < 'a' || id[i] > 'f')) return false;
    }
    return true;
}

static int read_and_stage(size_t length)
{
    unsigned char *raw = malloc(length);
    unsigned char *snapshot = malloc(RU_SNAPSHOT_HEADER + IANUS_RU_UPLOAD_CANONICAL_BYTES);
    struct ianus_ru_upload_vnext *parsed = malloc(sizeof(*parsed));
    const char *status = "unavailable";
    size_t line = 0u;
    struct dataset_selection candidate = {0};
    if (raw != NULL && snapshot != NULL && parsed != NULL) {
        if (!stdin_exact(raw, length, UPLOAD_LIMIT_MS)) {
            status = "invalid";
        } else {
            const enum ianus_ru_upload_result result = ianus_ru_vnext_normalize(raw, length,
                snapshot + RU_SNAPSHOT_HEADER, IANUS_RU_UPLOAD_CANONICAL_BYTES, parsed);
            if (result == IANUS_RU_UPLOAD_INVALID) {
                status = "invalid";
                line = parsed->bad_line;
            } else if (result == IANUS_RU_UPLOAD_LIMIT) {
                status = "too_large";
                line = parsed->bad_line;
            } else if (result == IANUS_RU_UPLOAD_OK &&
                getrandom(snapshot + RU_ID_OFFSET, RU_DIGEST_SIZE, GRND_NONBLOCK) == (ssize_t)RU_DIGEST_SIZE) {
                memcpy(snapshot, RU_MAGIC, RU_MAGIC_SIZE);
                encode_snapshot_count(snapshot, (uint32_t)parsed->input_count);
                const size_t total = RU_SNAPSHOT_HEADER + parsed->size;
                if (snapshot_checksum(snapshot, total, snapshot + RU_MAGIC_SIZE))
                    (void)describe_snapshot(&candidate, snapshot, total, parsed);
            }
        }
    }
    free(raw);
    if (candidate.storage == NULL) {
        free(snapshot);
        free(parsed);
        if (line == 0u) return outcome(status);
        printf("{\"outcome\":\"%s\",\"line\":%zu}\n", status, line);
        return fflush(stdout) == 0 ? 0 : 1;
    }

    struct ru_files files = { -1, -1, -1 };
    const enum lock_result locked = open_ru_files(&files, true, 0u);
    bool ready = false;
    if (locked == RU_BUSY || (locked == RU_LOCKED && !absent_file(files.temp, RU_INTENT))) {
        status = "busy";
    } else if (locked == RU_LOCKED && replaceable_file(files.temp, RU_PENDING) &&
               remove_private(files.temp, RU_PENDING_NEXT)) {
        ready = write_snapshot(files.temp, RU_PENDING_NEXT, &candidate, false) &&
            renameat(files.temp, RU_PENDING_NEXT, files.temp, RU_PENDING) == 0;
        if (!ready) (void)remove_private(files.temp, RU_PENDING_NEXT);
    }
    close_ru_files(&files);
    if (ready) {
        fputs("{\"outcome\":\"ready\",\"pending\":", stdout);
        print_pending(&candidate);
        puts("}");
    }
    release_dataset(&candidate);
    return ready ? (fflush(stdout) == 0 ? 0 : 1) : outcome(status);
}

static int stage_dataset(const char *length_arg)
{
    size_t length;
    const unsigned int declared = decimal_size(length_arg, &length);
    if (declared != 200u) return outcome(declared == 413u ? "too_large" : "invalid");
    const int temp = open_ru_temp();
    if (temp < 0) return outcome("unavailable");
    const int permit = open_lock(temp, "upload-lock");
    close(temp);
    if (permit < 0) return outcome("unavailable");
    const enum lock_result locked = take_lock(permit, LOCK_EX, 0u);
    const int result = locked == RU_LOCKED ? read_and_stage(length) :
        outcome(locked == RU_BUSY ? "busy" : "unavailable");
    close(permit);
    return result;
}

static int dataset_info(const struct ru_files *files, const struct dataset_selection *current)
{
    uint64_t now;
    const bool verified = absent_file(files->temp, RU_INTENT) && monotonic_ms(&now) &&
        verify_set(current, now + NATIVE_LIMIT_MS);
    struct dataset_selection pending = {0};
    const bool waiting = read_snapshot(files->temp, RU_PENDING, &pending) == SNAPSHOT_VALID &&
        (!current->custom || strcmp(current->id, pending.id) != 0);
    printf("{\"available\":true,\"source\":\"%s\",\"prefixes\":%zu,\"version\":%s,"
           "\"sha256\":\"%s\",\"verified\":%s,\"pending\":",
        current->custom ? "custom" : "bundled", current->count,
        current->custom ? "null" : "\"" IANUS_RU_VNEXT_VERSION "\"",
        current->sha, verified ? "true" : "false");
    print_pending(waiting ? &pending : NULL);
    puts("}");
    release_dataset(&pending);
    return fflush(stdout) == 0 ? 0 : 1;
}

static bool restore_runtime(const struct dataset_selection *previous, const struct dataset_selection *proposed)
{
    uint64_t now;
    if (!monotonic_ms(&now)) return false;
    const uint64_t deadline = now + RU_RECOVERY_MS;
    if (verify_set(previous, deadline)) return true;
    if (!verify_set(proposed, deadline)) return false;
    const enum native_result result = update_set(previous, deadline, true);
    return result != NATIVE_PENDING && verify_set(previous, deadline);
}

static const char *settle_failed(const struct ru_files *files, const struct dataset_selection *previous,
                                 const struct dataset_selection *proposed, bool may_have_changed)
{
    if (may_have_changed && !restore_runtime(previous, proposed)) return "unknown";
    if (!remove_private(files->state, RU_STATE_NEXT) || !remove_private(files->temp, RU_INTENT))
        return "unknown";
    return "not_applied";
}

static const char *replace_dataset(const struct ru_files *files, const struct dataset_selection *current,
                                   const struct dataset_selection *next, bool restore)
{
    if (!absent_file(files->temp, RU_INTENT)) return "unknown";
    uint64_t now;
    if (!monotonic_ms(&now)) return "unavailable";
    const uint64_t deadline = now + NATIVE_LIMIT_MS;
    if (!verify_set(current, deadline) || !remove_private(files->state, RU_STATE_NEXT))
        return "unavailable";
    if (restore && !current->custom) return "applied";
    if (!create_intent(files->temp)) return "unavailable";

    if (!restore && !write_snapshot(files->state, RU_STATE_NEXT, next, true))
        return settle_failed(files, current, next, false);

    const bool changed = !same_contents(current, next);
    if (changed) {
        const enum native_result applied = update_set(next, deadline, true);
        if (applied == NATIVE_PENDING) return "unknown";
        if (applied != NATIVE_READY || !verify_set(next, deadline))
            return settle_failed(files, current, next, applied != NATIVE_FAILED);
    }
    if (!monotonic_ms(&now) || now >= deadline)
        return settle_failed(files, current, next, changed);

    const bool committed = restore ? unlinkat(files->state, RU_STATE, 0) == 0 :
        renameat(files->state, RU_STATE_NEXT, files->state, RU_STATE) == 0;
    if (!committed) {
        return durable_matches(files, current) ?
            settle_failed(files, current, next, changed) : "unknown";
    }
    if (fsync(files->state) != 0 || !durable_matches(files, next) ||
        !remove_private(files->temp, RU_INTENT)) return "unknown";
    if (!restore) (void)remove_private(files->temp, RU_PENDING);
    return "applied";
}

static int manual_command(const char *verb, const char *arg)
{
    const bool info = strcmp(verb, "info") == 0;
    const bool download = strcmp(verb, "download") == 0;
    const bool restore = strcmp(verb, "restore") == 0;
    const bool apply = strcmp(verb, "apply") == 0;
    if (getuid() != 0u || geteuid() != 0u || !supports_manual_ru_dataset())
        return info ? unavailable_info(NULL) : download ? 1 : outcome("unavailable");
    (void)umask(0077u);
    if (strcmp(verb, "stage") == 0) return stage_dataset(arg);

    unsigned char id[64];
    if (apply && (!stdin_exact(id, sizeof(id), INPUT_LIMIT_MS) || !valid_id(id))) return outcome("stale");
    struct ru_files files = { -1, -1, -1 };
    const enum lock_result locked = open_ru_files(&files, !info && !download, 0u);
    if (locked != RU_LOCKED) {
        close_ru_files(&files);
        const char *error = locked == RU_BUSY ? "busy" : "unavailable";
        return info ? unavailable_info(error) : download ? 1 : outcome(error);
    }
    struct dataset_selection current = {0};
    struct dataset_selection next = {0};
    const char *status = "unavailable";
    int result = 1;
    unsigned char manifest[MANIFEST_BYTES];
    if (!checked_asset(DATA_DIR "ru-ipv4.manifest.json", manifest, sizeof(manifest), manifest_sha) ||
        selected_dataset(&files, &current) != SNAPSHOT_VALID) {
        result = info ? unavailable_info(status) : download ? 1 : outcome(status);
    } else if (info) {
        result = dataset_info(&files, &current);
    } else if (download) {
        uint64_t now;
        const bool active = absent_file(files.temp, RU_INTENT) && monotonic_ms(&now) &&
            verify_set(&current, now + NATIVE_LIMIT_MS);
        close_ru_files(&files);
        files = (struct ru_files){ -1, -1, -1 };
        result = active && fwrite(current.bytes, 1u, current.size, stdout) == current.size &&
            fflush(stdout) == 0 ? 0 : 1;
    } else {
        if (!absent_file(files.temp, RU_INTENT)) {
            status = "unknown";
        } else if (restore) {
            if (bundled_dataset(&next) == SNAPSHOT_VALID)
                status = replace_dataset(&files, &current, &next, true);
        } else {
            const enum snapshot_result pending = read_snapshot(files.temp, RU_PENDING, &next);
            if (pending == SNAPSHOT_MISSING || (pending == SNAPSHOT_VALID &&
                (memcmp(id, next.id, sizeof(id)) != 0 || strcmp(current.id, next.id) == 0))) {
                status = "stale";
            } else if (pending == SNAPSHOT_VALID) {
                status = replace_dataset(&files, &current, &next, false);
            }
        }
        result = outcome(status);
    }
    release_dataset(&next);
    release_dataset(&current);
    close_ru_files(&files);
    return result;
}

static bool contains_address(const struct dataset_selection *dataset, uint32_t address)
{
    size_t first = 0u;
    size_t last = dataset->count;
    while (first < last) {
        const size_t middle = first + (last - first) / 2u;
        const struct ianus_ru_vnext_range range = dataset->ranges[middle];
        if (address < range.first) last = middle;
        else if (address > range.last) first = middle + 1u;
        else return true;
    }
    return false;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        return 2;
    }
    const bool check = argc == 2 && strcmp(argv[1], "check") == 0;
    const bool load = argc == 2 && strcmp(argv[1], "load") == 0;
    const bool verify = argc == 2 && strcmp(argv[1], "verify") == 0;
    const bool lookup = argc > 2 && argc - 2 <= (int)LOOKUP_LIMIT && strcmp(argv[1], "lookup") == 0;
    if (!check && !load && !verify && !lookup) {
        if ((argc == 3 && strcmp(argv[1], "stage") == 0) ||
            (argc == 2 && (strcmp(argv[1], "info") == 0 || strcmp(argv[1], "download") == 0 ||
                           strcmp(argv[1], "apply") == 0 || strcmp(argv[1], "restore") == 0)))
            return manual_command(argv[1], argc == 3 ? argv[2] : NULL);
        return 2;
    }
    uint32_t addresses[LOOKUP_LIMIT];
    if (lookup) {
        for (int index = 2; index < argc; ++index) {
            const size_t length = strnlen(argv[index], 16u);
            if (!ianus_ru_vnext_parse_address(argv[index], length, &addresses[index - 2])) {
                return 2;
            }
        }
    }
    unsigned char manifest[MANIFEST_BYTES];
    if (!checked_asset(DATA_DIR "ru-ipv4.manifest.json", manifest, sizeof(manifest), manifest_sha)) {
        return unavailable("manifest");
    }

    struct ru_files files = { -1, -1, -1 };
    const bool manual = supports_manual_ru_dataset();
    if (manual) {
        (void)umask(0077u);
        if (open_ru_files(&files, load, load ? NATIVE_LIMIT_MS : UINT64_C(3000)) != RU_LOCKED ||
            !absent_file(files.temp, RU_INTENT)) {
            close_ru_files(&files);
            return unavailable("native_unknown");
        }
    }
    struct dataset_selection dataset = {0};
    const enum snapshot_result selected = selected_dataset(manual ? &files : NULL, &dataset);
    if (selected != SNAPSHOT_VALID) {
        close_ru_files(&files);
        return unavailable(selected == SNAPSHOT_ERROR ? "native_unknown" : "dataset");
    }

    enum native_result result = NATIVE_READY;
    if (lookup) {
        for (int index = 0; index < argc - 2; ++index) {
            if (puts(contains_address(&dataset, addresses[index]) ? "RU" : "NON_RU") == EOF) {
                result = NATIVE_FAILED;
                break;
            }
        }
    } else if (load) {
        result = publish(&dataset);
        if (manual && result == NATIVE_READY) (void)remove_private(files.state, RU_STATE_NEXT);
    } else if (verify) {
        uint64_t now;
        if (!monotonic_ms(&now) || !verify_set(&dataset, now + NATIVE_LIMIT_MS)) {
            result = NATIVE_UNKNOWN;
        }
    }
    release_dataset(&dataset);
    close_ru_files(&files);
    if (result != NATIVE_READY) {
        return lookup ? 1 : unavailable(result == NATIVE_FAILED ? "native_failed" : "native_unknown");
    }
    if (!lookup && puts(load ? "I_N5_RU ready" : verify ? "I_N5_RU verified" : "I_N5_RU valid") == EOF) {
        return 1;
    }
    return fflush(stdout) == 0 ? 0 : 1;
}
