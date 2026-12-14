#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "ianus_ipv4_nft_owner_vnext.h"

#include <inttypes.h>
#include <jansson.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <string.h>

#define NFT_TABLE "ianus_vnext_ru"
#define NFT_FAMILY "ip"

struct chain_definition {
    const char *name;
    const char *hook;
    int priority;
};

static const struct chain_definition known_chains[] = {
    [IANUS_IPV4_NFT_CLASSIFY] = {"ianus_classify_v1", "prerouting", -150},
    [IANUS_IPV4_NFT_FORWARD] = {"ianus_forward_v1", "forward", 0},
    [IANUS_IPV4_NFT_OUTPUT] = {"ianus_output_v1", "output", 0},
    [IANUS_IPV4_NFT_RECOVERY_CLASSIFY] = {IANUS_IPV4_RECOVERY_CLASSIFY, "prerouting", -149},
    [IANUS_IPV4_NFT_RECOVERY_FORWARD] = {IANUS_IPV4_RECOVERY_FORWARD, "forward", -1},
};

static size_t chain_count(bool recovery)
{
    return recovery ? 2u : IANUS_IPV4_NFT_CHAIN_LIMIT;
}

static enum ianus_ipv4_nft_lane chain_lane(bool recovery, size_t index)
{
    return (enum ianus_ipv4_nft_lane)(index + (recovery ? IANUS_IPV4_NFT_RECOVERY_CLASSIFY : 0u));
}

static bool json_text_is(const json_t *object, const char *key, const char *expected)
{
    const json_t *value = json_object_get(object, key);
    const char *text = json_string_value(value);
    return text != NULL && json_string_length(value) == strlen(expected) && strcmp(text, expected) == 0;
}

static bool handle_value(const json_t *object, uint64_t *out)
{
    const json_t *value = json_object_get(object, "handle");
    const json_int_t handle = json_integer_value(value);
    if (!json_is_integer(value) || handle <= 0) {
        return false;
    }
    *out = (uint64_t)handle;
    return true;
}

static const json_t *native_rows(const json_t *document)
{
    const json_t *rows = json_object_get(document, "nftables");
    const json_t *first = json_array_get(rows, 0u);
    if (json_object_size(document) != 1u || !json_is_array(rows) ||
        json_object_size(first) != 1u || !json_is_object(json_object_get(first, "metainfo"))) {
        return NULL;
    }
    return rows;
}

static bool scoped_table(const json_t *body, uint64_t *handle)
{
    return json_text_is(body, "family", NFT_FAMILY) && json_text_is(body, "name", NFT_TABLE) &&
           handle_value(body, handle);
}

static bool json_name(const json_t *object, const char *key)
{
    const json_t *value = json_object_get(object, key);
    const char *text = json_string_value(value);
    return text != NULL && json_string_length(value) != 0u && strlen(text) == json_string_length(value);
}

bool ianus_ipv4_nft_table_readback(const json_t *document, uint64_t *table_handle)
{
    const json_t *rows = native_rows(document);
    if (!rows || !table_handle) return false;
    uint64_t selected = 0u;
    for (size_t i = 1u; i < json_array_size(rows); ++i) {
        const json_t *entry = json_array_get(rows, i);
        const json_t *table = json_object_get(entry, "table");
        uint64_t observed;
        if (json_object_size(entry) != 1u || !json_text_is(table, "family", NFT_FAMILY) ||
            !json_name(table, "name") || !handle_value(table, &observed))
            return false;
        if (json_text_is(table, "name", NFT_TABLE)) {
            if (selected || !scoped_table(table, &selected)) return false;
        }
    }
    *table_handle = selected;
    return true;
}

static bool typed_chain(const json_t *body, const struct chain_definition *expected, uint64_t *handle)
{
    const json_t *priority = json_object_get(body, "prio");
    return json_object_size(body) == 8u && json_text_is(body, "family", NFT_FAMILY) &&
           json_text_is(body, "table", NFT_TABLE) && json_text_is(body, "name", expected->name) &&
           json_text_is(body, "type", "filter") && json_text_is(body, "hook", expected->hook) &&
           json_text_is(body, "policy", "accept") && json_is_integer(priority) &&
           json_integer_value(priority) == expected->priority && handle_value(body, handle);
}

static bool unique_rule(const struct ianus_ipv4_nft_chain_receipt *receipt, uint64_t handle)
{
    if (handle == 0u || handle == receipt->handle) {
        return false;
    }
    for (size_t i = 0u; i < receipt->rule_count; ++i) {
        if (receipt->rule_handles[i] == handle) {
            return false;
        }
    }
    return true;
}

static int digest_part(const char *bytes, size_t length, void *context)
{
    return mbedtls_sha256_update(context, (const unsigned char *)bytes, length) == 0 ? 0 : -1;
}

static bool capture_rule(const json_t *body, const struct chain_definition *expected,
                         struct ianus_ipv4_nft_chain_receipt *receipt, mbedtls_sha256_context *hash)
{
    const json_t *expressions = json_object_get(body, "expr");
    uint64_t handle = 0u;
    if (receipt->rule_count >= IANUS_IPV4_NFT_RULE_LIMIT || json_object_size(body) != 5u ||
        !json_text_is(body, "family", NFT_FAMILY) || !json_text_is(body, "table", NFT_TABLE) ||
        !json_text_is(body, "chain", expected->name) || !handle_value(body, &handle) ||
        !unique_rule(receipt, handle) || !json_is_array(expressions) ||
        json_array_size(expressions) == 0u || json_array_size(expressions) > 16u) {
        return false;
    }
    if (json_dump_callback(expressions, digest_part, hash, JSON_SORT_KEYS | JSON_COMPACT) != 0 ||
        digest_part("\n", 1u, hash) != 0) {
        return false;
    }
    receipt->rule_handles[receipt->rule_count++] = handle;
    return true;
}

bool ianus_ipv4_nft_chain_readback(const json_t *document, enum ianus_ipv4_nft_lane lane,
    uint64_t table_handle, size_t expected_rules, struct ianus_ipv4_nft_chain_receipt *out)
{
    if (out == NULL || (unsigned)lane >= sizeof(known_chains) / sizeof(known_chains[0]) || table_handle == 0u ||
        expected_rules == 0u || expected_rules > IANUS_IPV4_NFT_RULE_LIMIT) {
        return false;
    }
    const struct chain_definition *expected = &known_chains[lane];
    const json_t *rows = native_rows(document);
    const size_t count = json_array_size(rows);
    if (count != expected_rules + 2u && count != expected_rules + 3u) {
        return false;
    }
    size_t first_chain = 1u;
    if (count == expected_rules + 3u) {
        const json_t *row = json_array_get(rows, 1u);
        uint64_t observed = 0u;
        if (json_object_size(row) != 1u || !scoped_table(json_object_get(row, "table"), &observed) ||
            observed != table_handle) {
            return false;
        }
        ++first_chain;
    }
    struct ianus_ipv4_nft_chain_receipt receipt = {0};
    const json_t *chain = json_array_get(rows, first_chain);
    if (json_object_size(chain) != 1u || !typed_chain(json_object_get(chain, "chain"), expected, &receipt.handle)) {
        return false;
    }
    mbedtls_sha256_context digest;
    mbedtls_sha256_init(&digest);
    bool valid = mbedtls_sha256_starts(&digest, 0) == 0;
    for (size_t i = first_chain + 1u; valid && i < count; ++i) {
        const json_t *entry = json_array_get(rows, i);
        valid = json_object_size(entry) == 1u &&
                capture_rule(json_object_get(entry, "rule"), expected, &receipt, &digest);
    }
    valid = valid && receipt.rule_count == expected_rules &&
            mbedtls_sha256_finish(&digest, receipt.semantics) == 0;
    mbedtls_sha256_free(&digest);
    if (valid) {
        *out = receipt;
    }
    return valid;
}

static bool valid_owner_set(const struct ianus_ipv4_nft_owner *owner)
{
    uint64_t observed[IANUS_IPV4_NFT_RULE_LIMIT + IANUS_IPV4_NFT_CHAIN_LIMIT];
    size_t count = 0u;
    if (owner->table_handle == 0u || owner->namespace_inode == 0u || owner->generation == 0u) {
        return false;
    }
    for (size_t i = 0u; i < chain_count(owner->recovery); ++i) {
        const struct ianus_ipv4_nft_chain_receipt *chain = &owner->chains[i];
        if (chain->rule_count == 0u || chain->rule_count > IANUS_IPV4_NFT_RULE_LIMIT ||
            chain->rule_count + 1u > sizeof(observed) / sizeof(observed[0]) - count) {
            return false;
        }
        for (size_t j = 0u; j <= chain->rule_count; ++j) {
            const uint64_t handle = j == 0u ? chain->handle : chain->rule_handles[j - 1u];
            if (handle == 0u) {
                return false;
            }
            for (size_t previous = 0u; previous < count; ++previous) {
                if (observed[previous] == handle) {
                    return false;
                }
            }
            observed[count++] = handle;
        }
    }
    return true;
}

bool ianus_ipv4_nft_render_retirement(const struct ianus_ipv4_nft_owner *owner,
    char *scratch, size_t capacity, size_t *size)
{
    if (owner == NULL || !owner->acquired || owner->delete_dispatched || owner->replace_dispatched || owner->retired ||
        scratch == NULL || capacity == 0u || size == NULL || !valid_owner_set(owner)) {
        return false;
    }
    size_t used = 0u;
    for (size_t i = 0u; i < chain_count(owner->recovery); ++i) {
        const struct ianus_ipv4_nft_chain_receipt *chain = &owner->chains[i];
        for (size_t j = 0u; j < chain->rule_count; ++j) {
            const int wrote = snprintf(scratch + used, capacity - used, "delete rule " NFT_FAMILY
                " " NFT_TABLE " %s handle %" PRIu64 "\n", known_chains[chain_lane(owner->recovery, i)].name, chain->rule_handles[j]);
            if (wrote <= 0 || (size_t)wrote >= capacity - used) {
                return false;
            }
            used += (size_t)wrote;
        }
        const int wrote = snprintf(scratch + used, capacity - used,
            "delete chain " NFT_FAMILY " " NFT_TABLE " handle %" PRIu64 "\n", chain->handle);
        if (wrote <= 0 || (size_t)wrote >= capacity - used) {
            return false;
        }
        used += (size_t)wrote;
    }
    *size = used;
    return true;
}

#if defined(__linux__)

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NFT_TOOL "/usr/sbin/nft"
#define NFT_READ_LIMIT (256u * 1024u)
#define CLEANUP_MS UINT64_C(750)

static uint64_t tick(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L || (uint64_t)now.tv_sec > (UINT64_MAX - 1000u) / 1000u) {
        return 0u;
    }
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static bool timely(uint64_t deadline)
{
    const uint64_t now = tick();
    return now != 0u && now < deadline;
}

static bool same_namespace(uint64_t device, uint64_t inode)
{
    struct stat identity;
    return inode != 0u && stat("/proc/self/ns/net", &identity) == 0 &&
           (uint64_t)identity.st_dev == device && (uint64_t)identity.st_ino == inode;
}

static int own_fd(int fd)
{
    if (fd < 0 || fd >= 3) {
        return fd;
    }
    const int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    (void)close(fd);
    return moved;
}

static int sealed_batch(const char *bytes, size_t size, uint64_t deadline)
{
    const int fd = own_fd(memfd_create("ianus-ipv4-nft-retire", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (fd < 0) {
        return -1;
    }
    size_t position = 0u;
    while (position < size && timely(deadline)) {
        const ssize_t written = write(fd, bytes + position, size - position);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            break;
        }
        position += (size_t)written;
    }
    const int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    if (position == size && fcntl(fd, F_ADD_SEALS, seals) == 0 && fcntl(fd, F_GET_SEALS) == seals &&
        lseek(fd, 0, SEEK_SET) == 0 && timely(deadline)) {
        return fd;
    }
    (void)close(fd);
    return -1;
}

static _Noreturn void native_child(pid_t parent, char *const argv[], int input, int output, int sink)
{
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0ul, 0ul, 0ul) != 0 || getppid() != parent ||
        dup2(input < 0 ? sink : input, STDIN_FILENO) < 0 ||
        dup2(output < 0 ? sink : output, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0 ||
        syscall(SYS_close_range, 3u, UINT_MAX, 0u) != 0) {
        _exit(126);
    }
    if (output >= 0) {
        struct rlimit cap;
        if (getrlimit(RLIMIT_FSIZE, &cap) != 0) {
            _exit(126);
        }
        if (cap.rlim_cur > NFT_READ_LIMIT) {
            cap.rlim_cur = NFT_READ_LIMIT;
            if (setrlimit(RLIMIT_FSIZE, &cap) != 0) {
                _exit(126);
            }
        }
    }
    char *const environment[] = {"LC_ALL=C", NULL};
    execve(NFT_TOOL, argv, environment);
    _exit(127);
}

static int observe_child(struct ianus_ipv4_nft_owner *owner, int *status)
{
    const pid_t result = waitpid((pid_t)owner->pending_child, status, WNOHANG);
    if (result > 0) {
        owner->pending_child = 0;
        return 1;
    }
    return result == 0 || errno == EINTR ? 0 : -1;
}

static int wait_child(struct ianus_ipv4_nft_owner *owner, int *status, uint64_t deadline)
{
    while (timely(deadline)) {
        const int observed = observe_child(owner, status);
        if (observed != 0) {
            return observed;
        }
        const struct timespec pause = {.tv_nsec = 5000000L};
        (void)nanosleep(&pause, NULL);
    }
    return 0;
}

bool ianus_ipv4_nft_owner_reap(struct ianus_ipv4_nft_owner *owner)
{
    if (owner == NULL || owner->pending_child < 0) {
        return false;
    }
    int status = 0;
    return owner->pending_child == 0 || observe_child(owner, &status) == 1;
}

static bool complete(struct ianus_ipv4_nft_owner *owner, uint64_t deadline)
{
    int status = 0;
    int observed = wait_child(owner, &status, deadline);
    if (observed == 1) {
        return timely(deadline) && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    if (observed == 0) {
        observed = observe_child(owner, &status);
        if (observed == 0 && owner->pending_child > 0) {
            (void)kill(owner->pending_child, SIGKILL);
            (void)wait_child(owner, &status, deadline + CLEANUP_MS);
        }
    }
    return false;
}

static json_t *read_nft(struct ianus_ipv4_nft_owner *owner, char *const argv[], uint64_t device,
                        uint64_t inode, uint64_t deadline)
{
    int output = own_fd(memfd_create("ianus-ipv4-nft-observe", MFD_CLOEXEC));
    int sink = own_fd(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    json_t *document = NULL;
    if (output >= 0 && sink >= 0 && timely(deadline) && same_namespace(device, inode) &&
        owner->pending_child == 0) {
        const pid_t parent = getpid();
        const pid_t child = fork();
        if (child == 0) {
            native_child(parent, argv, -1, output, sink);
        }
        if (child > 0) {
            owner->pending_child = child;
            struct stat body;
            if (complete(owner, deadline) && fstat(output, &body) == 0 &&
                body.st_size > 0 && body.st_size <= (off_t)NFT_READ_LIMIT &&
                lseek(output, 0, SEEK_SET) == 0) {
                document = json_loadfd(output, JSON_REJECT_DUPLICATES, NULL);
            }
        }
    }
    if (output >= 0) {
        (void)close(output);
    }
    if (sink >= 0) {
        (void)close(sink);
    }
    if (!timely(deadline) || !same_namespace(device, inode)) {
        json_decref(document);
        return NULL;
    }
    return document;
}

static bool observe_table(struct ianus_ipv4_nft_owner *owner, uint64_t device, uint64_t inode,
    uint64_t deadline, uint64_t *handle)
{
    char *const argv[] = {NFT_TOOL, "-j", "-n", "-s", "-a", "list", "tables", NFT_FAMILY, NULL};
    json_t *result = read_nft(owner, argv, device, inode, deadline);
    const bool valid = ianus_ipv4_nft_table_readback(result, handle);
    json_decref(result);
    return valid;
}

static uint64_t table_identity(struct ianus_ipv4_nft_owner *owner, uint64_t device, uint64_t inode,
    uint64_t deadline)
{
    uint64_t handle;
    return observe_table(owner, device, inode, deadline, &handle) ? handle : 0u;
}

static bool observe_set(struct ianus_ipv4_nft_owner *runner, struct ianus_ipv4_nft_owner *proof,
                         const size_t expected[IANUS_IPV4_NFT_CHAIN_LIMIT], uint64_t deadline)
{
    const uint64_t device = proof->namespace_device;
    const uint64_t inode = proof->namespace_inode;
    proof->table_handle = table_identity(runner, device, inode, deadline);
    if (proof->table_handle == 0u) {
        return false;
    }
    for (size_t i = 0u; i < chain_count(proof->recovery); ++i) {
        const enum ianus_ipv4_nft_lane lane = chain_lane(proof->recovery, i);
        char name[32];
        const int length = snprintf(name, sizeof(name), "%s", known_chains[lane].name);
        if (length <= 0 || (size_t)length >= sizeof(name)) {
            return false;
        }
        char *const argv[] = {NFT_TOOL, "-j", "-n", "-s", "-a", "list", "chain", NFT_FAMILY, NFT_TABLE, name, NULL};
        json_t *document = read_nft(runner, argv, device, inode, deadline);
        const bool valid = ianus_ipv4_nft_chain_readback(document, lane,
                                                        proof->table_handle, expected[i], &proof->chains[i]);
        json_decref(document);
        if (!valid) {
            return false;
        }
    }
    return valid_owner_set(proof) && table_identity(runner, device, inode, deadline) == proof->table_handle;
}

static bool plan_amount_view(const struct ianus_ipv4_runtime_plan *plan, bool recovery,
    const struct ianus_ipv4_nft_health_guard *guard, char *scratch, size_t capacity,
    size_t ruler[IANUS_IPV4_NFT_CHAIN_LIMIT], uint8_t digest[IANUS_IPV4_NFT_DIGEST_BYTES], size_t *amount)
{
    size_t size = 0u;
    if (plan == NULL || plan->request.mode != IANUS_IPV4_MODE_SPLIT ||
        !(recovery ? ianus_ipv4_runtime_render_recovery_nft(plan, scratch, capacity, &size) :
            ianus_ipv4_runtime_render_health_nft(plan, guard ? guard->addresses : NULL, guard ? guard->count : 0u,
                scratch, capacity, &size)) || size == 0u ||
        mbedtls_sha256((const uint8_t *)scratch, size, digest, 0) != 0) {
        return false;
    }
    static const char add[] = "add rule " NFT_FAMILY " " NFT_TABLE " ";
    static const char create[] = "create chain " NFT_FAMILY " " NFT_TABLE " ";
    bool created[IANUS_IPV4_NFT_CHAIN_LIMIT] = {false};
    const char *cursor = scratch;
    const char *end = scratch + size;
    while (cursor < end) {
        const char *newline = memchr(cursor, '\n', (size_t)(end - cursor));
        if (newline == NULL) {
            return false;
        }
        const size_t bytes = (size_t)(newline - cursor);
        const bool adding = bytes > sizeof(add) && memcmp(cursor, add, sizeof(add) - 1u) == 0;
        const bool creating = bytes > sizeof(create) && memcmp(cursor, create, sizeof(create) - 1u) == 0;
        if (!adding && !creating) {
            return false;
        }
        cursor += adding ? sizeof(add) - 1u : sizeof(create) - 1u;
        size_t c = 0u;
        for (; c < chain_count(recovery); ++c) {
            const char *name = known_chains[chain_lane(recovery, c)].name;
            const size_t length = strlen(name);
            if ((size_t)(newline - cursor) > length && cursor[length] == ' ' &&
                memcmp(cursor, name, length) == 0) {
                break;
            }
        }
        if (c == chain_count(recovery) || created[c] != adding) {
            return false;
        }
        if (creating) {
            created[c] = true;
        } else if (++ruler[c] > IANUS_IPV4_NFT_RULE_LIMIT) {
            return false;
        }
        cursor = newline + 1;
    }
    for (size_t i = 0u; i < chain_count(recovery); ++i)
        if (!ruler[i]) return false;
    if (amount) *amount = size;
    return true;
}

static bool plan_amount(const struct ianus_ipv4_runtime_plan *plan, bool recovery, char *scratch, size_t capacity,
    size_t ruler[IANUS_IPV4_NFT_CHAIN_LIMIT], uint8_t digest[IANUS_IPV4_NFT_DIGEST_BYTES], size_t *amount)
{
    return plan_amount_view(plan, recovery, NULL, scratch, capacity, ruler, digest, amount);
}

static bool plan_matches_owner(const struct ianus_ipv4_nft_owner *owner, const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT])
{
    uint8_t hash[IANUS_IPV4_NFT_DIGEST_BYTES];
    const struct ianus_ipv4_nft_health_guard *guard = owner->health_guard.count ? &owner->health_guard : NULL;
    if (guard) {
        size_t base_rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
        if (owner->recovery || !plan_amount(plan, false, scratch, capacity, base_rules, hash, NULL) ||
            memcmp(hash, guard->base_sha, sizeof(hash)) != 0) return false;
    }
    return plan_amount_view(plan, owner->recovery, guard, scratch, capacity, rules, hash, NULL) &&
        memcmp(hash, owner->plan_sha, sizeof(hash)) == 0;
}

static enum ianus_ipv4_nft_owner_result unread(uint64_t deadline)
{
    return timely(deadline) ? IANUS_IPV4_NFT_UNKNOWN : IANUS_IPV4_NFT_TIMEOUT;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_acquire(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_effect *effect, char *scratch, size_t capacity, uint64_t deadline)
{
    if (owner == NULL || effect == NULL || !effect->nft_dispatched || !effect->nft_acknowledged ||
        !effect->ip_confirmed || effect->unresolved || effect->pending_child != 0 ||
        owner->recovery || owner->insert_dispatched || owner->acquired || owner->delete_dispatched ||
        owner->replace_dispatched || owner->retired || deadline > UINT64_MAX - CLEANUP_MS) {
        return IANUS_IPV4_NFT_REFUSED;
    }
    if (owner->pending_child != 0) {
        return IANUS_IPV4_NFT_UNKNOWN;
    }
    struct ianus_ipv4_nft_owner proof = {
        .namespace_device = effect->plan.request.namespace_device,
        .namespace_inode = effect->plan.request.namespace_inode,
        .generation = effect->plan.request.generation,
    };
    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    if (!plan_amount(&effect->plan, false, scratch, capacity, rules, proof.plan_sha, NULL) ||
        !same_namespace(proof.namespace_device, proof.namespace_inode)) {
        return IANUS_IPV4_NFT_REFUSED;
    }
    if (!observe_set(owner, &proof, rules, deadline)) {
        return unread(deadline);
    }
    proof.acquired = true;
    *owner = proof;
    return IANUS_IPV4_NFT_ACQUIRED;
}

static bool equal_chain(const struct ianus_ipv4_nft_chain_receipt *a, const struct ianus_ipv4_nft_chain_receipt *b)
{
    return a->handle == b->handle && a->rule_count == b->rule_count &&
        memcmp(a->rule_handles, b->rule_handles, a->rule_count * sizeof(a->rule_handles[0])) == 0 &&
        memcmp(a->semantics, b->semantics, sizeof(a->semantics)) == 0;
}

static bool equal_receipt(const struct ianus_ipv4_nft_owner *owner,
                          const struct ianus_ipv4_nft_owner *fresh)
{
    if (owner->table_handle != fresh->table_handle) {
        return false;
    }
    for (size_t i = 0u; i < chain_count(owner->recovery); ++i) {
        if (!equal_chain(&owner->chains[i], &fresh->chains[i])) {
            return false;
        }
    }
    return true;
}

static enum ianus_ipv4_nft_owner_result observe_owner(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline)
{
    if (owner && owner->replace_dispatched) return IANUS_IPV4_NFT_UNKNOWN;
    if (!owner || !owner->acquired || owner->retired || owner->delete_dispatched || !plan ||
        !valid_owner_set(owner) || owner->generation != plan->request.generation ||
        owner->namespace_device != plan->request.namespace_device ||
        owner->namespace_inode != plan->request.namespace_inode || deadline > UINT64_MAX - CLEANUP_MS ||
        !same_namespace(owner->namespace_device, owner->namespace_inode)) return IANUS_IPV4_NFT_REFUSED;
    if (!ianus_ipv4_nft_owner_reap(owner)) return IANUS_IPV4_NFT_UNKNOWN;

    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    if (!plan_matches_owner(owner, plan, scratch, capacity, rules))
        return IANUS_IPV4_NFT_REFUSED;
    struct ianus_ipv4_nft_owner fresh = {
        .namespace_device = owner->namespace_device,
        .namespace_inode = owner->namespace_inode,
        .generation = owner->generation,
        .recovery = owner->recovery,
    };
    if (!observe_set(owner, &fresh, rules, deadline)) return unread(deadline);
    return equal_receipt(owner, &fresh) ? IANUS_IPV4_NFT_ACQUIRED : IANUS_IPV4_NFT_REFUSED;
}

static bool complete_absence(struct ianus_ipv4_nft_owner *owner, uint64_t deadline)
{
    const uint64_t device = owner->namespace_device;
    const uint64_t inode = owner->namespace_inode;
    char *const argv[] = {NFT_TOOL, "-j", "-n", "-s", "-a", "list", "chains", NFT_FAMILY, NULL};
    json_t *document = read_nft(owner, argv, device, inode, deadline);
    const json_t *rows = native_rows(document);
    bool absent = rows != NULL;
    for (size_t i = 1u; absent && i < json_array_size(rows); ++i) {
        const json_t *entry = json_array_get(rows, i);
        const json_t *table = json_object_get(entry, "table");
        const json_t *chain = json_object_get(entry, "chain");
        uint64_t handle;
        if (json_object_size(entry) == 1u && json_name(table, "name") &&
            json_name(table, "family") && handle_value(table, &handle)) {
            continue;
        }
        if (json_object_size(entry) != 1u || !json_name(chain, "family") ||
            !json_name(chain, "table") || !json_name(chain, "name") || !handle_value(chain, &handle)) {
            absent = false;
        } else if (json_text_is(chain, "family", NFT_FAMILY) && json_text_is(chain, "table", NFT_TABLE)) {
            for (size_t c = 0u; c < chain_count(owner->recovery); ++c) {
                const char *name = known_chains[chain_lane(owner->recovery, c)].name;
                absent = absent && !json_text_is(chain, "name", name);
            }
        }
    }
    json_decref(document);
    return absent && table_identity(owner, device, inode, deadline) == owner->table_handle;
}

static enum ianus_ipv4_nft_owner_result dispatch_batch(struct ianus_ipv4_nft_owner *owner, int input, bool *dispatched,
    uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    int sink = own_fd(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    if (sink < 0) {
        return IANUS_IPV4_NFT_UNAVAILABLE;
    }
    pid_t child = -1;
    enum ianus_ipv4_nft_owner_result error = IANUS_IPV4_NFT_REFUSED;
    if (timely(deadline) && permit(context)) {
        if (timely(deadline) && same_namespace(owner->namespace_device, owner->namespace_inode)) {
            const pid_t parent = getpid();
            child = fork();
            if (child == 0) {
                char *const argv[] = {NFT_TOOL, "-f", "-", NULL};
                native_child(parent, argv, input, -1, sink);
            }
            if (child > 0) {
                *dispatched = true;
                owner->pending_child = child;
            } else {
                error = IANUS_IPV4_NFT_UNAVAILABLE;
            }
        }
        release(context);
    }
    (void)close(sink);
    if (child <= 0) {
        return timely(deadline) ? error : IANUS_IPV4_NFT_TIMEOUT;
    }
    return complete(owner, deadline) ? IANUS_IPV4_NFT_ACQUIRED : unread(deadline);
}

typedef bool (*render_replace)(const struct ianus_ipv4_runtime_plan *, const struct ianus_ipv4_runtime_plan *,
    const uint64_t *, size_t, char *, size_t, size_t *);

static enum ianus_ipv4_nft_owner_result replace_lane(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    enum ianus_ipv4_nft_lane lane, render_replace render, const struct ianus_ipv4_nft_health_guard *guard,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!owner || owner->recovery || !successor || !permit || !release || (render && owner->health_guard.count))
        return IANUS_IPV4_NFT_REFUSED;
    const enum ianus_ipv4_nft_owner_result observed = observe_owner(owner, current, scratch, capacity, deadline);
    if (observed != IANUS_IPV4_NFT_ACQUIRED) return observed;

    struct ianus_ipv4_nft_owner proof = {
        .namespace_device = owner->namespace_device,
        .namespace_inode = owner->namespace_inode,
        .generation = owner->generation,
    };
    if (guard) proof.health_guard = *guard;
    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    const struct ianus_ipv4_nft_chain_receipt *old = &owner->chains[lane];
    size_t retained = 0u;
    if (!render) {
        const size_t prior_health = owner->health_guard.count ? owner->health_guard.count : current->request.health_count;
        if (lane != IANUS_IPV4_NFT_OUTPUT || prior_health == 0u || prior_health >= old->rule_count)
            return IANUS_IPV4_NFT_REFUSED;
        retained = old->rule_count - prior_health;
    }
    size_t size;
    if (!plan_amount_view(successor, false, guard, scratch, capacity, rules, proof.plan_sha, NULL))
        return IANUS_IPV4_NFT_REFUSED;
    const bool rendered = render ?
        render(current, successor, old->rule_handles, old->rule_count, scratch, capacity, &size) :
        ianus_ipv4_runtime_render_health_output(successor, guard ? guard->addresses : NULL, guard ? guard->count : 0u,
            old->rule_handles + retained, old->rule_count - retained, scratch, capacity, &size);
    if (!rendered) return IANUS_IPV4_NFT_REFUSED;
    const int input = sealed_batch(scratch, size, deadline);
    if (input < 0) return timely(deadline) ? IANUS_IPV4_NFT_UNAVAILABLE : IANUS_IPV4_NFT_TIMEOUT;
    const enum ianus_ipv4_nft_owner_result sent = dispatch_batch(owner, input, &owner->replace_dispatched,
        deadline, permit, context, release);
    (void)close(input);
    if (sent != IANUS_IPV4_NFT_ACQUIRED)
        return owner->replace_dispatched ? IANUS_IPV4_NFT_UNKNOWN : sent;

    /* The exact sealed batch was acknowledged under the exclusive writer.
     * Reacquire that transaction's replacement rules in the same chain and
     * capture their ordered native expressions for subsequent comparisons. */
    const struct ianus_ipv4_nft_chain_receipt *next = &proof.chains[lane];
    if (!observe_set(owner, &proof, rules, deadline) || owner->table_handle != proof.table_handle ||
        old->handle != next->handle || retained > next->rule_count ||
        memcmp(old->rule_handles, next->rule_handles, retained * sizeof(old->rule_handles[0])) != 0)
        return IANUS_IPV4_NFT_UNKNOWN;
    for (size_t i = 0u; i < chain_count(false); ++i)
        if (i != (size_t)lane && !equal_chain(&owner->chains[i], &proof.chains[i]))
            return IANUS_IPV4_NFT_UNKNOWN;
    for (size_t i = retained; i < next->rule_count; ++i)
        if (!unique_rule(old, next->rule_handles[i])) return IANUS_IPV4_NFT_UNKNOWN;

    proof.acquired = true;
    *owner = proof;
    return IANUS_IPV4_NFT_ACQUIRED;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_replace_classifier(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return replace_lane(owner, current, successor, IANUS_IPV4_NFT_CLASSIFY,
        ianus_ipv4_runtime_render_classifier_replace, NULL, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_replace_wan_dns(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return replace_lane(owner, current, successor, IANUS_IPV4_NFT_OUTPUT,
        ianus_ipv4_runtime_render_wan_dns_output, NULL, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_stage_health(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (owner && owner->replace_dispatched) return IANUS_IPV4_NFT_UNKNOWN;
    if (!owner || owner->health_guard.count || !ianus_ipv4_runtime_health_transition(current, successor))
        return IANUS_IPV4_NFT_REFUSED;
    struct ianus_ipv4_nft_health_guard guard = {0};
    memcpy(guard.base_sha, owner->plan_sha, sizeof(guard.base_sha));
    const struct ianus_ipv4_runtime_request *request[] = {&current->request, &successor->request};
    for (size_t side = 0u; side < 2u; ++side) {
        for (size_t i = 0u; i < request[side]->health_count; ++i) {
            const struct ianus_ipv4_runtime_target target = request[side]->health[i];
            if (target.port != 443u) return IANUS_IPV4_NFT_REFUSED;
            size_t j = 0u;
            while (j < guard.count && guard.addresses[j] != target.address) ++j;
            if (j == guard.count) {
                if (guard.count == IANUS_IPV4_HEALTH_GUARD_LIMIT) return IANUS_IPV4_NFT_REFUSED;
                guard.addresses[guard.count++] = target.address;
            }
        }
    }
    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    if (!guard.count || !plan_amount(successor, false, scratch, capacity, rules, guard.successor_sha, NULL))
        return IANUS_IPV4_NFT_REFUSED;
    return replace_lane(owner, current, current, IANUS_IPV4_NFT_OUTPUT, NULL, &guard,
        scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_finish_health(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (owner && owner->replace_dispatched) return IANUS_IPV4_NFT_UNKNOWN;
    if (!owner || !owner->health_guard.count || !permit || !release ||
        deadline > UINT64_MAX - CLEANUP_MS || !ianus_ipv4_runtime_health_transition(current, successor))
        return IANUS_IPV4_NFT_REFUSED;
    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    uint8_t hash[IANUS_IPV4_NFT_DIGEST_BYTES];
    if (!plan_amount(successor, false, scratch, capacity, rules, hash, NULL) ||
        memcmp(hash, owner->health_guard.successor_sha, sizeof(hash)) != 0)
        return IANUS_IPV4_NFT_REFUSED;
    if (ianus_ipv4_runtime_observe_ip(successor, deadline) != IANUS_IPV4_RUNTIME_CENSUS_EXACT)
        return unread(deadline);
    return replace_lane(owner, current, successor, IANUS_IPV4_NFT_OUTPUT, NULL, NULL,
        scratch, capacity, deadline, permit, context, release);
}

static enum ianus_ipv4_nft_owner_result retire_owner(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (owner && owner->replace_dispatched) return IANUS_IPV4_NFT_UNKNOWN;
    if (owner == NULL || !owner->acquired || owner->retired || plan == NULL || !valid_owner_set(owner) ||
        owner->generation != plan->request.generation || owner->namespace_device != plan->request.namespace_device ||
        owner->namespace_inode != plan->request.namespace_inode || !permit || !release ||
        deadline > UINT64_MAX - CLEANUP_MS || !same_namespace(owner->namespace_device, owner->namespace_inode)) {
        return IANUS_IPV4_NFT_REFUSED;
    }
    if (owner->pending_child != 0) {
        return IANUS_IPV4_NFT_UNKNOWN;
    }
    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    if (!plan_matches_owner(owner, plan, scratch, capacity, rules)) {
        return IANUS_IPV4_NFT_REFUSED;
    }
    if (!owner->delete_dispatched) {
        struct ianus_ipv4_nft_owner fresh = {
            .namespace_device = owner->namespace_device,
            .namespace_inode = owner->namespace_inode,
            .generation = owner->generation,
            .recovery = owner->recovery,
        };
        if (!observe_set(owner, &fresh, rules, deadline)) {
            return unread(deadline);
        }
        if (!equal_receipt(owner, &fresh)) {
            return IANUS_IPV4_NFT_REFUSED;
        }
        size_t size = 0u;
        if (!ianus_ipv4_nft_render_retirement(owner, scratch, capacity, &size)) {
            return IANUS_IPV4_NFT_UNAVAILABLE;
        }
        const int input = sealed_batch(scratch, size, deadline);
        if (input < 0) {
            return timely(deadline) ? IANUS_IPV4_NFT_UNAVAILABLE : IANUS_IPV4_NFT_TIMEOUT;
        }
        const enum ianus_ipv4_nft_owner_result dispatched =
            dispatch_batch(owner, input, &owner->delete_dispatched, deadline, permit, context, release);
        (void)close(input);
        if (dispatched != IANUS_IPV4_NFT_ACQUIRED) {
            return dispatched;
        }
    }
    if (!complete_absence(owner, deadline)) {
        return unread(deadline);
    }
    owner->retired = true;
    return IANUS_IPV4_NFT_RETIRED;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_observe(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline)
{
    return owner && !owner->recovery ? observe_owner(owner, plan, scratch, capacity, deadline) :
        IANUS_IPV4_NFT_REFUSED;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_retire(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return owner && !owner->recovery ?
        retire_owner(owner, plan, scratch, capacity, deadline, permit, context, release) : IANUS_IPV4_NFT_REFUSED;
}

static enum ianus_ipv4_nft_owner_result observe_absence(struct ianus_ipv4_nft_owner *guard,
    uint64_t device, uint64_t inode, uint64_t deadline, bool recovery)
{
    if (!guard || guard->insert_dispatched || guard->acquired || guard->delete_dispatched ||
        deadline > UINT64_MAX - CLEANUP_MS || !same_namespace(device, inode)) return IANUS_IPV4_NFT_REFUSED;
    if (!ianus_ipv4_nft_owner_reap(guard)) return IANUS_IPV4_NFT_UNKNOWN;
    guard->recovery = recovery;
    guard->namespace_device = device;
    guard->namespace_inode = inode;
    guard->table_handle = 0u;
    if (!observe_table(guard, device, inode, deadline, &guard->table_handle)) return unread(deadline);
    return !guard->table_handle || complete_absence(guard, deadline) ? IANUS_IPV4_NFT_RETIRED : unread(deadline);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_absence(struct ianus_ipv4_nft_owner *guard,
    uint64_t device, uint64_t inode, uint64_t deadline)
{
    return observe_absence(guard, device, inode, deadline, true);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_active_absence(struct ianus_ipv4_nft_owner *probe,
    uint64_t device, uint64_t inode, uint64_t deadline)
{
    return observe_absence(probe, device, inode, deadline, false);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_install(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!guard || !plan || !permit || !release || guard->insert_dispatched || guard->acquired ||
        guard->delete_dispatched || guard->retired || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_NFT_REFUSED;
    struct ianus_ipv4_nft_owner proof = {
        .namespace_device = plan->request.namespace_device, .namespace_inode = plan->request.namespace_inode,
        .generation = plan->request.generation, .recovery = true,
    };
    size_t rules[IANUS_IPV4_NFT_CHAIN_LIMIT] = {0};
    size_t size;
    if (!plan_amount(plan, true, scratch, capacity, rules, proof.plan_sha, &size))
        return IANUS_IPV4_NFT_REFUSED;
    const enum ianus_ipv4_nft_owner_result empty =
        ianus_ipv4_nft_recovery_absence(guard, proof.namespace_device, proof.namespace_inode, deadline);
    if (empty != IANUS_IPV4_NFT_RETIRED) return empty;
    const uint64_t table = guard->table_handle;
    if (!table) return IANUS_IPV4_NFT_REFUSED;
    const int input = sealed_batch(scratch, size, deadline);
    if (input < 0) return timely(deadline) ? IANUS_IPV4_NFT_UNAVAILABLE : IANUS_IPV4_NFT_TIMEOUT;

    guard->generation = proof.generation;
    memcpy(guard->plan_sha, proof.plan_sha, sizeof(guard->plan_sha));
    const enum ianus_ipv4_nft_owner_result dispatched = dispatch_batch(guard, input, &guard->insert_dispatched, deadline,
        permit, context, release);
    (void)close(input);
    if (dispatched != IANUS_IPV4_NFT_ACQUIRED) return dispatched;
    if (!observe_set(guard, &proof, rules, deadline) || proof.table_handle != table) return unread(deadline);
    proof.insert_dispatched = true;
    proof.acquired = true;
    *guard = proof;
    return IANUS_IPV4_NFT_ACQUIRED;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_observe(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline)
{
    return guard && guard->recovery ? observe_owner(guard, plan, scratch, capacity, deadline) :
        IANUS_IPV4_NFT_REFUSED;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_retire(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return guard && guard->recovery ?
        retire_owner(guard, plan, scratch, capacity, deadline, permit, context, release) : IANUS_IPV4_NFT_REFUSED;
}

#else

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_stage_health(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_nft_owner_replace_classifier(owner, current, successor, scratch, capacity, deadline,
        permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_finish_health(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_nft_owner_stage_health(owner, current, successor, scratch, capacity, deadline,
        permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_replace_wan_dns(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_nft_owner_replace_classifier(owner, current, successor,
        scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_replace_classifier(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)owner;
    (void)current;
    (void)successor;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    (void)permit;
    (void)context;
    (void)release;
    return IANUS_IPV4_NFT_UNAVAILABLE;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_observe(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline)
{
    (void)owner;
    (void)plan;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    return IANUS_IPV4_NFT_UNAVAILABLE;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_acquire(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_effect *effect, char *scratch, size_t capacity, uint64_t deadline)
{
    (void)owner;
    (void)effect;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    return IANUS_IPV4_NFT_UNAVAILABLE;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_retire(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)owner;
    (void)plan;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    (void)permit;
    (void)context;
    (void)release;
    return IANUS_IPV4_NFT_UNAVAILABLE;
}

bool ianus_ipv4_nft_owner_reap(struct ianus_ipv4_nft_owner *owner)
{
    return owner != NULL && owner->pending_child == 0;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_install(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_nft_owner_retire(guard, plan, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_observe(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline)
{
    return ianus_ipv4_nft_owner_observe(guard, plan, scratch, capacity, deadline);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_retire(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_nft_owner_retire(guard, plan, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_absence(struct ianus_ipv4_nft_owner *guard,
    uint64_t device, uint64_t inode, uint64_t deadline)
{
    (void)guard;
    (void)device;
    (void)inode;
    (void)deadline;
    return IANUS_IPV4_NFT_UNAVAILABLE;
}

enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_active_absence(struct ianus_ipv4_nft_owner *probe,
    uint64_t device, uint64_t inode, uint64_t deadline)
{
    return ianus_ipv4_nft_recovery_absence(probe, device, inode, deadline);
}

#endif
