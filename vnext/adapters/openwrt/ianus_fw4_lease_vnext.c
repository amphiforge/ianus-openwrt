#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "ianus_fw4_lease_vnext.h"

#if defined(__linux__)

#include <jansson.h>
#include <string.h>

#define FW4_SET "ianus_vnext_awg_lease"
#define FW4_READ_LIMIT (128u * 1024u)

struct fw4_readback {
    uint64_t table;
    uint64_t set;
    uint64_t forward;
    uint64_t nat;
    bool present;
};

static bool text_is(const json_t *value, const char *text)
{
    const char *string = json_string_value(value);
    return string && json_string_length(value) == strlen(text) && strcmp(string, text) == 0;
}

static bool field_is(const json_t *object, const char *key, const char *text)
{
    return text_is(json_object_get(object, key), text);
}

static uint64_t handle(const json_t *object)
{
    const json_int_t value = json_integer_value(json_object_get(object, "handle"));
    return value > 0 ? (uint64_t)value : 0u;
}

static bool match_is(const json_t *term, const json_t *left, const json_t *right)
{
    const json_t *match = json_object_get(term, "match");
    return json_object_size(term) == 1u && json_object_size(match) == 3u &&
        field_is(match, "op", "==") && json_equal(json_object_get(match, "left"), left) &&
        json_equal(json_object_get(match, "right"), right);
}

static const char tuple_json[] =
    "{\"concat\":[{\"meta\":{\"key\":\"iif\"}},{\"meta\":{\"key\":\"oif\"}},{\"meta\":{\"key\":\"oifname\"}}]}";

static bool packaged_guard(const json_t *rule, const char *verdict, const json_t *tuple)
{
    const json_t *expr = json_object_get(rule, "expr");
    json_t *proto = json_pack("{s:{s:s}}", "meta", "key", "nfproto");
    json_t *ipv4 = json_integer(2);
    json_t *mark = json_pack("{s:[{s:{s:s}},I]}", "&", "meta", "key", "mark",
        (json_int_t)IANUS_IPV4_RUNTIME_MARK_MASK);
    json_t *mark_value = json_integer(IANUS_IPV4_RUNTIME_MARK_AWG);
    json_t *set = json_string("@" FW4_SET);
    const json_t *counter_term = json_array_get(expr, 3u);
    const json_t *counter = json_object_get(counter_term, "counter");
    const json_t *packets = json_object_get(counter, "packets");
    const json_t *bytes = json_object_get(counter, "bytes");
    const json_t *plain = json_array_get(expr, 4u);
    const bool valid = json_array_size(expr) == 5u && match_is(json_array_get(expr, 0u), proto, ipv4) &&
        match_is(json_array_get(expr, 1u), mark, mark_value) && match_is(json_array_get(expr, 2u), tuple, set) &&
        json_object_size(counter_term) == 1u && json_object_size(counter) == 2u &&
        json_is_integer(packets) && json_integer_value(packets) >= 0 &&
        json_is_integer(bytes) && json_integer_value(bytes) >= 0 &&
        json_object_size(plain) == 1u && json_is_null(json_object_get(plain, verdict));
    json_decref(proto);
    json_decref(ipv4);
    json_decref(mark);
    json_decref(mark_value);
    json_decref(set);
    return valid;
}

static bool exact_index(const json_t *value, uint32_t index, const char *name)
{
    /* The pinned nft JSON renderer emits a name for a resolvable ifindex. The
     * caller checks that link identity live before any active observation. */
    return json_integer_value(value) == (json_int_t)index || text_is(value, name);
}

static bool packaged_set(const json_t *set, const json_t *tuple,
    const struct ianus_fw4_lease *lease, struct fw4_readback *view)
{
    const json_t *type = json_object_get(set, "type");
    const json_t *elem = json_object_get(set, "elem");
    const json_t *first = json_array_get(elem, 0u);
    const json_t *parts = json_object_get(first, "concat");
    if (view->set || !(view->set = handle(set)) || json_object_size(type) != 1u ||
        !json_equal(json_object_get(type, "typeof"), tuple) ||
        json_object_size(set) != (elem ? 6u : 5u) || (elem && !json_is_array(elem)) ||
        json_array_size(elem) > 1u) {
        return false;
    }
    view->present = first != NULL;
    return !first || (lease && json_object_size(first) == 1u && json_array_size(parts) == 3u &&
        exact_index(json_array_get(parts, 0u), lease->lan_ifindex, lease->lan) &&
        exact_index(json_array_get(parts, 1u), lease->awg_ifindex, lease->awg) &&
        text_is(json_array_get(parts, 2u), lease->awg));
}

static bool empty_set_census(const json_t *document)
{
    const json_t *rows = json_object_get(document, "nftables");
    const json_t *meta = json_array_get(rows, 0u);
    json_t *tuple = json_loads(tuple_json, JSON_REJECT_DUPLICATES, NULL);
    bool valid = tuple && json_object_size(document) == 1u && json_array_size(rows) <= 1024u &&
        json_object_size(meta) == 1u && json_is_object(json_object_get(meta, "metainfo"));
    struct fw4_readback view = {0};
    for (size_t i = 1u; valid && i < json_array_size(rows); ++i) {
        const json_t *row = json_array_get(rows, i);
        void *entry = json_object_iter((json_t *)row);
        if (json_object_size(row) != 1u || !entry) {
            valid = false;
            break;
        }
        const char *kind = json_object_iter_key(entry);
        const json_t *body = json_object_iter_value(entry);
        if (strcmp(kind, "table") == 0) {
            valid = !view.table && field_is(body, "family", "inet") && field_is(body, "name", "fw4") &&
                (view.table = handle(body)) != 0u;
        } else if (!field_is(body, "family", "inet") || !field_is(body, "table", "fw4") ||
            strcmp(kind, "element") == 0) {
            valid = false;
        } else if (field_is(body, "name", FW4_SET)) {
            valid = strcmp(kind, "set") == 0 && packaged_set(body, tuple, NULL, &view);
        }
    }
    json_decref(tuple);
    return valid && view.table && view.set;
}

static bool interface_match(const json_t *term, const char *key, const char *name)
{
    const json_t *match = json_object_get(term, "match");
    const json_t *right = json_object_get(match, "right");
    const json_t *left = json_object_get(json_object_get(match, "left"), "meta");
    const json_t *set = json_object_get(right, "set");
    /* The first product path owns one selected LAN and one selected WAN.
     * Wider zone bindings and custom forwarding rules need another proof. */
    return json_object_size(term) == 1u && field_is(match, "op", "==") &&
        field_is(left, "key", key) && (text_is(right, name) ||
        (json_array_size(set) == 1u && text_is(json_array_get(set, 0u), name)));
}

static bool jump_to(const json_t *term, const char *target)
{
    return json_object_size(term) == 1u &&
        field_is(json_object_get(term, "jump"), "target", target);
}

static bool state_verdict(const json_t *expr)
{
    static const char established_related[] =
        "{\"vmap\":{\"key\":{\"ct\":{\"key\":\"state\"}},\"data\":{\"set\":[[2,{\"accept\":null}],[4,{\"accept\":null}]]}}}";
    static const char drop_invalid[] =
        "{\"vmap\":{\"key\":{\"ct\":{\"key\":\"state\"}},\"data\":{\"set\":[[2,{\"accept\":null}],[4,{\"accept\":null}],[1,{\"drop\":null}]]}}}";
    json_t *expected = json_loads(established_related, 0, NULL);
    json_t *with_invalid = json_loads(drop_invalid, 0, NULL);
    const json_t *first = json_array_get(expr, 0u);
    const bool valid = json_array_size(expr) == 1u &&
        (json_equal(first, expected) || json_equal(first, with_invalid));
    json_decref(expected);
    json_decref(with_invalid);
    return valid;
}

static bool base_chain(const json_t *chain, const char *type, const char *hook, int priority)
{
    const json_t *prio = json_object_get(chain, "prio");
    return handle(chain) && field_is(chain, "type", type) && field_is(chain, "hook", hook) &&
        json_is_integer(prio) && json_integer_value(prio) == priority;
}

static bool wan_mtu_rule(const json_t *expr, const char *role, const char *wan)
{
    static const char rewrite[] =
        "{\"mangle\":{\"key\":{\"tcp option\":{\"name\":\"maxseg\",\"field\":\"size\"}},"
        "\"value\":{\"rt\":{\"key\":\"mtu\"}}}}";
    json_t *expected = json_loads(rewrite, 0, NULL);
    const json_t *condition = json_array_get(expr, 1u);
    const bool valid = json_array_size(expr) == 3u &&
        interface_match(json_array_get(expr, 0u), role, wan) &&
        json_object_size(condition) == 1u && json_is_object(json_object_get(condition, "match")) &&
        json_equal(json_array_get(expr, 2u), expected);
    json_decref(expected);
    return valid;
}

static bool offload(const json_t *row)
{
    if (json_object_get(row, "flowtable")) {
        return true;
    }
    const json_t *terms = json_object_get(json_object_get(row, "rule"), "expr");
    for (size_t i = 0u; i < json_array_size(terms); ++i) {
        const json_t *term = json_array_get(terms, i);
        if (json_object_get(term, "flow") || json_object_get(term, "offload")) {
            return true;
        }
    }
    return false;
}

static bool dedicated_set_reference(const json_t *value, unsigned depth)
{
    if (depth == 0u || text_is(value, "@" FW4_SET) || text_is(value, FW4_SET)) {
        return true;
    }
    if (json_is_object(value)) {
        const char *key;
        json_t *child;
        json_object_foreach((json_t *)value, key, child) {
            if (dedicated_set_reference(child, depth - 1u)) {
                return true;
            }
        }
    } else if (json_is_array(value)) {
        size_t i;
        json_t *child;
        json_array_foreach((json_t *)value, i, child) {
            if (dedicated_set_reference(child, depth - 1u)) {
                return true;
            }
        }
    }
    return false;
}

static bool fw4_census(const json_t *document, const struct ianus_fw4_lease *lease, struct fw4_readback *view)
{
    const json_t *rows = json_object_get(document, "nftables");
    const json_t *first = json_array_get(rows, 0u);
    json_t *tuple = json_loads(tuple_json, JSON_REJECT_DUPLICATES, NULL);
    bool valid = tuple && json_object_size(document) == 1u && json_array_size(rows) <= 1024u &&
        json_object_size(first) == 1u && json_is_object(json_object_get(first, "metainfo"));
    bool forward_hook = false, nat_hook = false, forward_lan = false, seen_lan = false;
    bool seen_nat = false, lan_dispatch = false, wan_dispatch = false, terminal_reject = false;
    bool fw4_state = false;
    for (size_t i = 1u; valid && i < json_array_size(rows); ++i) {
        const json_t *row = json_array_get(rows, i);
        const char *kind = NULL;
        json_t *body = NULL;
        void *entry = json_object_iter((json_t *)row);
        if (json_object_size(row) != 1u || !entry || offload(row)) {
            valid = false;
            break;
        }
        kind = json_object_iter_key(entry);
        body = json_object_iter_value(entry);
        if (strcmp(kind, "table") == 0) {
            valid = !view->table && field_is(body, "name", "fw4") && field_is(body, "family", "inet") &&
                (view->table = handle(body)) != 0u;
            continue;
        }
        if (!field_is(body, "family", "inet") || !field_is(body, "table", "fw4")) {
            valid = false;
            break;
        }
        if (strcmp(kind, "set") == 0 && field_is(body, "name", FW4_SET)) {
            valid = packaged_set(body, tuple, lease, view);
        } else if (strcmp(kind, "chain") == 0) {
            if (field_is(body, "name", "forward")) {
                valid = !forward_hook && field_is(body, "policy", "drop") &&
                    (forward_hook = base_chain(body, "filter", "forward", 0));
            } else if (field_is(body, "name", "forward_lan")) {
                valid = !forward_lan && handle(body) && !json_object_get(body, "hook");
                forward_lan = valid;
            } else if (field_is(body, "name", "srcnat")) {
                valid = !nat_hook && field_is(body, "policy", "accept") &&
                    (nat_hook = base_chain(body, "nat", "postrouting", 100));
            } else if (field_is(body, "name", "mangle_forward")) {
                valid = field_is(body, "policy", "accept") && base_chain(body, "filter", "forward", -150);
            } else if (field_is(body, "name", "mangle_postrouting")) {
                valid = field_is(body, "policy", "accept") && base_chain(body, "filter", "postrouting", -150);
            } else if (field_is(body, "hook", "forward") || field_is(body, "hook", "postrouting")) {
                valid = false;
            }
        } else if (strcmp(kind, "rule") == 0) {
            const bool lan = field_is(body, "chain", "forward_lan");
            const bool nat = field_is(body, "chain", "srcnat");
            const bool guard_forward = field_is(body, "comment", "ianus-vnext awg lease forward");
            const bool guard_nat = field_is(body, "comment", "ianus-vnext awg lease nat");
            const json_t *expr = json_object_get(body, "expr");
            const size_t count = json_array_size(expr);
            const json_t *first_term = json_array_get(expr, 0u);
            const json_t *second = json_array_get(expr, 1u);
            if (guard_forward || guard_nat) {
                valid = guard_forward ? lan && !seen_lan && packaged_guard(body, "accept", tuple) &&
                    (view->forward = handle(body)) != 0u : nat && !seen_nat &&
                    packaged_guard(body, "masquerade", tuple) && (view->nat = handle(body)) != 0u;
            } else if (dedicated_set_reference(expr, 16u)) {
                valid = false;
            } else if (field_is(body, "chain", "forward")) {
                if (!fw4_state) {
                    valid = fw4_state = state_verdict(expr);
                } else if (!terminal_reject && count == 2u && jump_to(second, "forward_lan")) {
                    valid = !lan_dispatch && (lan_dispatch = interface_match(first_term, "iifname", lease->lan));
                } else if (!terminal_reject && count == 2u && jump_to(second, "forward_wan")) {
                    valid = !wan_dispatch && (wan_dispatch = interface_match(first_term, "iifname", lease->wan));
                } else {
                    valid = !terminal_reject && count == 1u && jump_to(first_term, "handle_reject");
                    terminal_reject = valid;
                }
            } else if (lan) {
                valid = count == 1u && (jump_to(first_term, "accept_to_lan") || jump_to(first_term, "accept_to_wan"));
            } else if (nat) {
                valid = count == 2u && interface_match(first_term, "oifname", lease->wan) &&
                    jump_to(second, "srcnat_wan");
            } else if (field_is(body, "chain", "mangle_forward")) {
                valid = wan_mtu_rule(expr, "iifname", lease->wan);
            } else if (field_is(body, "chain", "mangle_postrouting")) {
                valid = wan_mtu_rule(expr, "oifname", lease->wan);
            } else if (field_is(body, "chain", "accept_to_lan") || field_is(body, "chain", "accept_to_wan")) {
                /* The optional invalid-drop rule may lead with nfproto, but
                 * only exact zone egress can reach an accept verdict. */
                const char *egress = field_is(body, "chain", "accept_to_lan") ? lease->lan : lease->wan;
                valid = count >= 2u && count <= 5u &&
                    (interface_match(first_term, "oifname", egress) ||
                     (count >= 3u && interface_match(second, "oifname", egress) &&
                      json_object_size(first_term) == 1u && json_object_get(first_term, "match")));
                for (size_t term = 0u; valid && term + 1u < count; ++term) {
                    const json_t *item = json_array_get(expr, term);
                    valid = json_object_size(item) == 1u &&
                        (json_object_get(item, "match") || json_object_get(item, "counter"));
                }
                const json_t *last = json_array_get(expr, count - 1u);
                valid = valid && json_object_size(last) == 1u &&
                    (json_is_null(json_object_get(last, "accept")) || json_is_null(json_object_get(last, "drop")));
            } else if (field_is(body, "chain", "handle_reject")) {
                valid = count >= 1u && count <= 2u &&
                    json_object_size(json_array_get(expr, count - 1u)) == 1u &&
                    json_object_get(json_array_get(expr, count - 1u), "reject") &&
                    (count == 1u || (json_object_size(first_term) == 1u && json_object_get(first_term, "match")));
            }
            seen_lan |= lan;
            seen_nat |= nat;
        }
    }
    json_decref(tuple);
    return valid && view->table && view->set && view->forward && view->nat &&
        view->forward != view->nat && forward_hook && nat_hook && forward_lan && fw4_state &&
        lan_dispatch && wan_dispatch && terminal_reject;
}

#endif

#if defined(__linux__)

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NFT_TOOL "/usr/sbin/nft"
#define FW4_LOCK "/var/run/fw4.lock"

static bool timely(uint64_t deadline)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0 && now.tv_sec >= 0 &&
        (uint64_t)now.tv_sec <= (UINT64_MAX - 1000u) / 1000u &&
        (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u < deadline;
}

static bool safe_name(const char name[16])
{
    const size_t n = strnlen(name, 16u);
    return n > 0u && n < 16u &&
        strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == n;
}

static bool namespace_matches(const struct ianus_fw4_lease *lease)
{
    struct stat info;
    return lease->namespace_inode && stat("/proc/self/ns/net", &info) == 0 &&
        (uint64_t)info.st_dev == lease->namespace_device && (uint64_t)info.st_ino == lease->namespace_inode;
}

static bool links_match(const struct ianus_fw4_lease *lease)
{
    return if_nametoindex(lease->lan) == lease->lan_ifindex &&
        if_nametoindex(lease->awg) == lease->awg_ifindex &&
        if_nametoindex(lease->wan) == lease->wan_ifindex;
}

static int own_fd(int fd)
{
    if (fd < 0 || fd >= 3) {
        return fd;
    }
    const int duplicate = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    (void)close(fd);
    return duplicate;
}

static void close_fd(int fd)
{
    if (fd >= 0) {
        (void)close(fd);
    }
}

static bool reap(struct ianus_fw4_lease *lease, int *status)
{
    if (lease->pending_child == 0) {
        return true;
    }
    const pid_t child = waitpid(lease->pending_child, status, WNOHANG);
    if (child < 0 && errno == ECHILD) {
        lease->pending_child = 0;
        *status = -1;
        return true;
    }
    if (child != lease->pending_child) {
        return false;
    }
    lease->pending_child = 0;
    return true;
}

static bool take_lock(struct ianus_fw4_lease *lease, uint64_t deadline, bool *contended)
{
    int status;
    if (!timely(deadline) || !namespace_matches(lease) || !reap(lease, &status)) {
        return false;
    }
    if (lease->pending_lock >= 3) {
        return true;
    }
    const int fd = own_fd(open(FW4_LOCK, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat info;
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0) {
        close_fd(fd);
        return false;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int error = errno;
        struct stat named;
        if (contended && (error == EWOULDBLOCK || error == EAGAIN)) {
            *contended = lstat(FW4_LOCK, &named) == 0 && S_ISREG(named.st_mode) && named.st_uid == 0 &&
                named.st_dev == info.st_dev && named.st_ino == info.st_ino &&
                namespace_matches(lease) && timely(deadline);
        }
        close_fd(fd);
        return false;
    }
    lease->pending_lock = fd;
    return true;
}

static enum ianus_fw4_lease_result finish(struct ianus_fw4_lease *lease, enum ianus_fw4_lease_result result)
{
    if (!lease->pending_child && lease->pending_lock >= 3) {
        close_fd(lease->pending_lock);
        lease->pending_lock = 0;
    }
    return result;
}

bool ianus_fw4_lease_reap(struct ianus_fw4_lease *lease)
{
    int status;
    if (!lease || !reap(lease, &status)) {
        return false;
    }
    (void)finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    return true;
}

static _Noreturn void run_child(pid_t parent, char *const argv[], int input, int output, int sink, int lock)
{
    struct rlimit cap;
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0ul, 0ul, 0ul) != 0 || getppid() != parent ||
        dup2(input < 0 ? sink : input, STDIN_FILENO) < 0 ||
        dup2(output < 0 ? sink : output, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0 ||
        (lock == 3 ? fcntl(lock, F_SETFD, 0) : dup2(lock, 3)) < 0 ||
        syscall(SYS_close_range, 4u, UINT_MAX, 0u) != 0 || getrlimit(RLIMIT_FSIZE, &cap) != 0) {
        _exit(126);
    }
    if (output >= 0 && cap.rlim_cur > FW4_READ_LIMIT) {
        cap.rlim_cur = FW4_READ_LIMIT;
        if (setrlimit(RLIMIT_FSIZE, &cap) != 0) {
            _exit(126);
        }
    }
    char *const environment[] = {"LC_ALL=C", NULL};
    execve(NFT_TOOL, argv, environment);
    _exit(127);
}

static pid_t launch(char *const argv[], int input, int output, int sink, int lock)
{
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child == 0) {
        run_child(parent, argv, input, output, sink, lock);
    }
    return child;
}

static bool wait_command(struct ianus_fw4_lease *lease, pid_t child, uint64_t deadline)
{
    if (child <= 0) {
        return false;
    }
    lease->pending_child = child;
    int status = 0;
    do {
        if (reap(lease, &status)) {
            return status >= 0 && timely(deadline) && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        const struct timespec pause = {.tv_nsec = 2000000L};
        (void)nanosleep(&pause, NULL);
    } while (timely(deadline));
    if (!reap(lease, &status)) {
        (void)kill(child, SIGKILL);
        (void)reap(lease, &status);
    }
    return false;
}

static json_t *read_census(struct ianus_fw4_lease *lease, uint64_t deadline)
{
    char *const argv[] = {NFT_TOOL, "-j", "-n", "-a", "list", "table", "inet", "fw4", NULL};
    const int output = own_fd(memfd_create("ianus-fw4-census", MFD_CLOEXEC));
    const int sink = own_fd(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    json_t *document = NULL;
    struct stat info;
    if (output >= 0 && sink >= 0 && timely(deadline) &&
        wait_command(lease, launch(argv, -1, output, sink, lease->pending_lock), deadline) &&
        fstat(output, &info) == 0 && info.st_size > 0 && info.st_size <= (off_t)FW4_READ_LIMIT &&
        lseek(output, 0, SEEK_SET) == 0) {
        document = json_loadfd(output, JSON_REJECT_DUPLICATES, NULL);
    }
    close_fd(output);
    close_fd(sink);
    if (timely(deadline) && namespace_matches(lease)) return document;
    json_decref(document);
    return NULL;
}

static bool census(struct ianus_fw4_lease *lease, uint64_t deadline, struct fw4_readback *view)
{
    json_t *document = read_census(lease, deadline);
    const bool valid = fw4_census(document, lease, view) && timely(deadline) && namespace_matches(lease);
    json_decref(document);
    return valid;
}

static enum ianus_fw4_lease_result observe_empty(struct ianus_fw4_lease *probe,
    uint64_t device, uint64_t inode, uint64_t deadline, bool initial)
{
    if (!probe || probe->prepared || probe->insert_dispatched || probe->delete_dispatched || probe->retired)
        return IANUS_FW4_LEASE_REFUSED;
    if (probe->pending_child && (probe->namespace_device != device || probe->namespace_inode != inode))
        return IANUS_FW4_LEASE_UNKNOWN;
    probe->namespace_device = device;
    probe->namespace_inode = inode;
    const bool clean = probe->pending_child == 0 && probe->pending_lock == 0;
    bool contended = false;
    if (!take_lock(probe, deadline, initial && clean ? &contended : NULL))
        return finish(probe, contended ? IANUS_FW4_LEASE_BUSY : IANUS_FW4_LEASE_UNKNOWN);
    json_t *document = read_census(probe, deadline);
    const bool absent = empty_set_census(document) && timely(deadline) && namespace_matches(probe);
    json_decref(document);
    return finish(probe, absent ? IANUS_FW4_LEASE_EMPTY : IANUS_FW4_LEASE_UNKNOWN);
}

enum ianus_fw4_lease_result ianus_fw4_lease_absence(struct ianus_fw4_lease *probe,
    uint64_t device, uint64_t inode, uint64_t deadline)
{
    return observe_empty(probe, device, inode, deadline, false);
}

enum ianus_fw4_lease_result ianus_fw4_lease_vnext_initial_absence(struct ianus_fw4_lease *probe,
    uint64_t device, uint64_t inode, uint64_t deadline)
{
    return observe_empty(probe, device, inode, deadline, true);
}

static bool same_set(const struct ianus_fw4_lease *lease, const struct fw4_readback *view)
{
    return lease->table_handle == view->table && lease->set_handle == view->set;
}

static bool same_graph(const struct ianus_fw4_lease *lease, const struct fw4_readback *view)
{
    return same_set(lease, view) && lease->forward_handle == view->forward && lease->nat_handle == view->nat;
}

static bool mutate(struct ianus_fw4_lease *lease, bool add, uint64_t deadline, bool (*permit)(void *),
    void *context, void (*release)(void *))
{
    char text[192];
    const int size = snprintf(text, sizeof(text), "%s element inet fw4 " FW4_SET
        " { %" PRIu32 " . %" PRIu32 " . \"%s\" }\n", add ? "add" : "delete",
        lease->lan_ifindex, lease->awg_ifindex, lease->awg);
    const int input = own_fd(memfd_create("ianus-fw4-element", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    const int sink = own_fd(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    const int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    pid_t child = -1;
    if (input >= 0 && sink >= 0 && size > 0 && (size_t)size < sizeof(text) &&
        write(input, text, (size_t)size) == size && fcntl(input, F_ADD_SEALS, seals) == 0 &&
        lseek(input, 0, SEEK_SET) == 0 && timely(deadline) && permit(context)) {
        if (timely(deadline) && namespace_matches(lease) && (!add || links_match(lease))) {
            char *const argv[] = {NFT_TOOL, "-f", "-", NULL};
            child = launch(argv, input, -1, sink, lease->pending_lock);
            if (child > 0) {
                if (add) {
                    lease->insert_dispatched = true;
                } else {
                    lease->delete_dispatched = true;
                }
            }
        }
        release(context);
    }
    close_fd(input);
    close_fd(sink);
    return wait_command(lease, child, deadline);
}

enum ianus_fw4_lease_result ianus_fw4_lease_prepare(struct ianus_fw4_lease *lease,
    const struct ianus_ipv4_runtime_request *request, uint64_t deadline)
{
    if (!lease || !request || lease->prepared || lease->insert_dispatched || lease->retired ||
        lease->pending_child || request->mode != IANUS_IPV4_MODE_SPLIT || request->wan.sample != IANUS_WAN_SAMPLE_UP ||
        !safe_name(request->lan.name) || !safe_name(request->awg.name) || !safe_name(request->wan.device) ||
        !request->lan.ifindex || !request->awg.ifindex || request->lan.ifindex == request->awg.ifindex ||
        !request->wan.ifindex || request->wan.ifindex == request->lan.ifindex ||
        request->wan.ifindex == request->awg.ifindex ||
        request->namespace_device != request->awg.namespace_device ||
        request->namespace_inode != request->awg.namespace_inode ||
        strcmp(request->lan.name, request->wan.device) == 0 ||
        strcmp(request->awg.name, request->wan.device) == 0) {
        return IANUS_FW4_LEASE_REFUSED;
    }
    lease->namespace_device = request->namespace_device;
    lease->namespace_inode = request->namespace_inode;
    lease->lan_ifindex = request->lan.ifindex;
    lease->awg_ifindex = request->awg.ifindex;
    lease->wan_ifindex = request->wan.ifindex;
    memcpy(lease->lan, request->lan.name, sizeof(lease->lan));
    memcpy(lease->awg, request->awg.name, sizeof(lease->awg));
    memcpy(lease->wan, request->wan.device, sizeof(lease->wan));
    struct fw4_readback view = {0};
    if (!links_match(lease) || !take_lock(lease, deadline, NULL) || !census(lease, deadline, &view) ||
        !links_match(lease)) {
        return finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    }
    if (view.present) {
        return finish(lease, IANUS_FW4_LEASE_REFUSED);
    }
    lease->table_handle = view.table;
    lease->set_handle = view.set;
    lease->forward_handle = view.forward;
    lease->nat_handle = view.nat;
    lease->prepared = true;
    return finish(lease, IANUS_FW4_LEASE_EMPTY);
}

static enum ianus_fw4_lease_result observe(struct ianus_fw4_lease *lease, uint64_t deadline,
    bool (*publish)(void *), bool (*before_refresh)(void *), void *context)
{
    const bool revalidate = before_refresh != NULL;
    if (!lease || !lease->prepared || (revalidate && lease->retired)) {
        return IANUS_FW4_LEASE_REFUSED;
    }
    struct fw4_readback view = {0};
    if (!take_lock(lease, deadline, NULL) || !census(lease, deadline, &view) ||
        !(revalidate ? same_set(lease, &view) : same_graph(lease, &view))) {
        return finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    }
    if (!view.present) {
        return finish(lease, IANUS_FW4_LEASE_EMPTY);
    }
    if (!lease->insert_dispatched || lease->delete_dispatched || !links_match(lease) || !timely(deadline)) {
        return finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    }
    if (revalidate && !same_graph(lease, &view)) {
        if (!before_refresh(context) || !timely(deadline) || !links_match(lease))
            return finish(lease, IANUS_FW4_LEASE_REFUSED);
        lease->forward_handle = view.forward;
        lease->nat_handle = view.nat;
    }
    return finish(lease, !publish || publish(context) ? IANUS_FW4_LEASE_ACTIVE : IANUS_FW4_LEASE_REFUSED);
}

enum ianus_fw4_lease_result ianus_fw4_lease_observe(struct ianus_fw4_lease *lease, uint64_t deadline)
{
    return observe(lease, deadline, NULL, NULL, NULL);
}

enum ianus_fw4_lease_result ianus_fw4_lease_revalidate(struct ianus_fw4_lease *lease, uint64_t deadline,
    bool (*before_refresh)(void *), void *context)
{
    return before_refresh ? observe(lease, deadline, NULL, before_refresh, context) : IANUS_FW4_LEASE_REFUSED;
}

enum ianus_fw4_lease_result ianus_fw4_lease_observe_then(struct ianus_fw4_lease *lease, uint64_t deadline,
    bool (*publish)(void *), void *context)
{
    return publish ? observe(lease, deadline, publish, NULL, context) : IANUS_FW4_LEASE_REFUSED;
}

enum ianus_fw4_lease_result ianus_fw4_lease_install(struct ianus_fw4_lease *lease, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!lease || !lease->prepared || lease->insert_dispatched || lease->retired || !permit || !release) {
        return IANUS_FW4_LEASE_REFUSED;
    }
    struct fw4_readback view = {0};
    if (!take_lock(lease, deadline, NULL) || !census(lease, deadline, &view) || !same_graph(lease, &view) ||
        view.present || !links_match(lease)) {
        return finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    }
    if (!mutate(lease, true, deadline, permit, context, release)) {
        return finish(lease, lease->insert_dispatched ? IANUS_FW4_LEASE_UNKNOWN : IANUS_FW4_LEASE_REFUSED);
    }
    return ianus_fw4_lease_observe(lease, deadline);
}

enum ianus_fw4_lease_result ianus_fw4_lease_revoke(struct ianus_fw4_lease *lease, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!lease || !lease->prepared || !permit || !release) {
        return IANUS_FW4_LEASE_REFUSED;
    }
    struct fw4_readback view = {0};
    bool contended = false;
    if (!take_lock(lease, deadline, &contended)) {
        return finish(lease, contended ? IANUS_FW4_LEASE_BUSY : IANUS_FW4_LEASE_UNKNOWN);
    }
    json_t *document = read_census(lease, deadline);
    const bool valid = fw4_census(document, lease, &view);
    /* A WAN reload can replace the zone graph and discard the tuple. An
     * exact empty dedicated set proves absence without adopting the new graph. */
    const bool absent = valid ? !view.present : empty_set_census(document);
    json_decref(document);
    if (!timely(deadline) || !namespace_matches(lease) || (!valid && !absent)) {
        return finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    }
    if (absent) {
        lease->retired = true;
        return finish(lease, IANUS_FW4_LEASE_EMPTY);
    }
    /* Reload replaces rule handles and invalidates the active receipt. On
     * cleanup, a lease still in the same exact table/set can be withdrawn. */
    if (!same_set(lease, &view) || !lease->insert_dispatched || lease->delete_dispatched || lease->retired) {
        return finish(lease, IANUS_FW4_LEASE_UNKNOWN);
    }
    if (!mutate(lease, false, deadline, permit, context, release)) {
        return finish(lease, lease->delete_dispatched ? IANUS_FW4_LEASE_UNKNOWN : IANUS_FW4_LEASE_REFUSED);
    }
    struct fw4_readback after = {0};
    lease->retired = census(lease, deadline, &after) && !after.present &&
        view.table == after.table && view.set == after.set;
    return finish(lease, lease->retired ? IANUS_FW4_LEASE_EMPTY : IANUS_FW4_LEASE_UNKNOWN);
}

#endif
