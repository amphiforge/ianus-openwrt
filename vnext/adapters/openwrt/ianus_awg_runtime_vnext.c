#define _GNU_SOURCE

#include "ianus_awg_runtime_vnext.h"

#include "ianus_awg_network_vnext.h"
#include <arpa/inet.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define AWG_TOOL "/usr/bin/awg"
#define AWG_KIND "amneziawg"
#define CONFIG_MAX (128u * 1024u)
#define PUBLIC_KEY_BYTES 44u
#define TOOL_MS UINT64_C(3000)
#define TERM_MS UINT64_C(100)
#define KILL_MS UINT64_C(500)
#define DELETE_MS UINT64_C(1000)

struct link_proof {
    uint32_t index;
    bool down;
};

struct fork_guard {
    bool (*permit)(void *);
    void *context;
    void (*release)(void *);
};

struct link_message {
    struct nlmsghdr header;
    struct ifinfomsg info;
    uint8_t attrs[64];
};

enum worker_result {
    WORKER_OK, WORKER_EXIT, WORKER_TIMEOUT, WORKER_UNKNOWN, WORKER_UNAVAILABLE, WORKER_REVOKED
};
enum child_state { CHILD_LIVE, CHILD_REAPED, CHILD_UNPROVED };

const char *ianus_awg_runtime_stage_name(enum ianus_awg_runtime_stage stage)
{
    switch (stage) {
    case IANUS_AWG_STAGE_NONE: return "none";
    case IANUS_AWG_STAGE_INPUT: return "input";
    case IANUS_AWG_STAGE_IDENTITY: return "identity";
    case IANUS_AWG_STAGE_PRE_CREATE_READBACK: return "pre_create_readback";
    case IANUS_AWG_STAGE_SEALED_INPUT: return "sealed_input";
    case IANUS_AWG_STAGE_CREATE: return "create";
    case IANUS_AWG_STAGE_CREATE_READBACK: return "create_readback";
    case IANUS_AWG_STAGE_SETCONF: return "setconf";
    case IANUS_AWG_STAGE_PEER_READBACK: return "peer_readback";
    case IANUS_AWG_STAGE_FINAL_READBACK: return "final_readback";
    case IANUS_AWG_STAGE_COMPLETE: return "complete";
    }
    return "none";
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 ||
        (uint64_t)ts.tv_sec > (UINT64_MAX - UINT64_C(999)) / UINT64_C(1000)) return UINT64_MAX;
    return (uint64_t)ts.tv_sec * UINT64_C(1000) + (uint64_t)ts.tv_nsec / UINT64_C(1000000);
}

static uint64_t future_ms(uint64_t interval)
{
    uint64_t now = monotonic_ms();
    return now > UINT64_MAX - interval ? UINT64_MAX : now + interval;
}

static uint64_t earlier(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

static int wait_ready(int fd, short events, uint64_t deadline)
{
    struct pollfd pfd = {.fd = fd, .events = events};
    for (;;) {
        uint64_t now = monotonic_ms();
        if (now >= deadline) return 0;
        int rc = poll(&pfd, 1u, (int)earlier(deadline - now, INT_MAX));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return rc;
        return (pfd.revents & (POLLERR | POLLNVAL)) != 0 ? -1 : 1;
    }
}

static bool namespace_id(uint64_t *device, uint64_t *inode)
{
    struct stat ns;
    if (stat("/proc/self/ns/net", &ns) != 0 || ns.st_ino == 0) return false;
    *device = (uint64_t)ns.st_dev;
    *inode = (uint64_t)ns.st_ino;
    return true;
}

static unsigned base32_digit(char ch)
{
    if (ch >= '0' && ch <= '9') return (unsigned)(ch - '0');
    if (ch >= 'a' && ch <= 'v') return (unsigned)(ch - 'a') + 10u;
    return 32u;
}

bool ianus_awg_runtime_reserve(uint64_t lease, struct ianus_awg_instance *owned)
{
    static const char base32[] = "0123456789abcdefghijklmnopqrstuv";
    struct ianus_awg_instance res = {0};
    if (!owned || !lease || !namespace_id(&res.namespace_device, &res.namespace_inode)) return false;
    res.name[0] = 'i';
    res.name[1] = 'a';
    for (unsigned i = 0u; i < 13u; ++i) res.name[14u - i] = base32[(lease >> (i * 5u)) & UINT64_C(31)];
    res.group = (uint32_t)(lease ^ (lease >> 32u));
    if (res.group == 0u) res.group = 1u;
    *owned = res;
    return true;
}

static bool expected_identity(const struct ianus_awg_instance *owned)
{
    if (!owned || owned->name[0] != 'i' || owned->name[1] != 'a' || owned->name[15] != '\0') return false;
    uint64_t lease = base32_digit(owned->name[2]);
    if (lease > 15u) return false;
    for (size_t i = 3u; i < 15u; ++i) {
        unsigned digit = base32_digit(owned->name[i]);
        if (digit > 31u) return false;
        lease = (lease << 5u) | (uint64_t)digit;
    }
    struct ianus_awg_instance check;
    return ianus_awg_runtime_reserve(lease, &check) &&
        check.namespace_device == owned->namespace_device && check.namespace_inode == owned->namespace_inode &&
        owned->group == check.group && memcmp(owned->name, check.name, sizeof(check.name)) == 0;
}

static size_t align4(size_t value)
{
    return (value + 3u) & ~(size_t)3u;
}

static bool append_attr(uint8_t *data, size_t cap, size_t *used, uint16_t type, const void *value, size_t size)
{
    if (size > UINT16_MAX - sizeof(struct rtattr)) return false;
    size_t len = sizeof(struct rtattr) + size;
    size_t step = align4(len);
    if (*used > cap || step > cap - *used) return false;
    struct rtattr attr = {.rta_len = (uint16_t)len, .rta_type = type};
    memcpy(data + *used, &attr, sizeof(attr));
    memcpy(data + *used + sizeof(attr), value, size);
    memset(data + *used + len, 0, step - len);
    *used += step;
    return true;
}

static const uint8_t *find_attr(const uint8_t *data, size_t len, unsigned type, size_t *size)
{
    const uint8_t *found = NULL;
    while (len >= sizeof(struct rtattr)) {
        struct rtattr attr;
        memcpy(&attr, data, sizeof(attr));
        if (attr.rta_len < sizeof(attr) || attr.rta_len > len) return NULL;
        if (((unsigned)attr.rta_type & 0x3fffu) == type) {
            if (found) return NULL;
            found = data + sizeof(attr);
            *size = (size_t)attr.rta_len - sizeof(attr);
        }
        size_t step = align4(attr.rta_len);
        if (step > len) return NULL;
        data += step;
        len -= step;
    }
    return len == 0u ? found : NULL;
}

static bool attr_string(const uint8_t *data, size_t len, unsigned type, const char *expected)
{
    size_t size = 0u;
    const uint8_t *value = find_attr(data, len, type, &size);
    return value && size == strlen(expected) + 1u && memcmp(value, expected, size) == 0;
}

static bool read_link(const uint8_t *data, size_t len, const struct ianus_awg_instance *owned,
                      struct link_proof *proof)
{
    struct ifinfomsg info;
    if (len < sizeof(info)) return false;
    memcpy(&info, data, sizeof(info));
    if (info.ifi_index <= 0 || (owned->ifindex != 0u && (uint32_t)info.ifi_index != owned->ifindex)) return false;
    data += sizeof(info);
    len -= sizeof(info);
    size_t nested_size = 0u;
    const uint8_t *nested = find_attr(data, len, IFLA_LINKINFO, &nested_size);
    size_t group_size = 0u;
    const uint8_t *group_attr = find_attr(data, len, IFLA_GROUP, &group_size);
    uint32_t group;
    if (!group_attr || group_size != sizeof(group)) return false;
    memcpy(&group, group_attr, sizeof(group));
    if (!nested || !attr_string(nested, nested_size, IFLA_INFO_KIND, AWG_KIND) ||
        !attr_string(data, len, IFLA_IFNAME, owned->name) || group != owned->group) return false;
    *proof = (struct link_proof){.index = (uint32_t)info.ifi_index, .down = (info.ifi_flags & IFF_UP) == 0u};
    return true;
}

static enum ianus_awg_runtime_result parse_reply(const uint8_t *data, size_t len, unsigned command,
    const struct ianus_awg_instance *owned, struct link_proof *proof)
{
    struct nlmsghdr header;
    if (len < sizeof(header)) return IANUS_AWG_RUNTIME_UNKNOWN;
    memcpy(&header, data, sizeof(header));
    if (header.nlmsg_seq != 1u || header.nlmsg_len < sizeof(header) ||
        align4(header.nlmsg_len) != len) return IANUS_AWG_RUNTIME_UNKNOWN;
    data += sizeof(header);
    len = (size_t)header.nlmsg_len - sizeof(header);
    if (header.nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr error;
        if (len < sizeof(error)) return IANUS_AWG_RUNTIME_UNKNOWN;
        memcpy(&error, data, sizeof(error));
        if (error.msg.nlmsg_seq != 1u || error.msg.nlmsg_type != command) return IANUS_AWG_RUNTIME_UNKNOWN;
        if (command == RTM_NEWLINK) {
            if (error.error == 0) return IANUS_AWG_RUNTIME_APPLIED;
            return error.error < 0 && error.error != -EEXIST ? IANUS_AWG_RUNTIME_REFUSED : IANUS_AWG_RUNTIME_UNKNOWN;
        }
        if (error.error == -ENODEV || error.error == -ENXIO) return IANUS_AWG_RUNTIME_REFUSED;
        return error.error == 0 && command == RTM_DELLINK ? IANUS_AWG_RUNTIME_APPLIED : IANUS_AWG_RUNTIME_UNKNOWN;
    }
    return command == RTM_GETLINK && header.nlmsg_type == RTM_NEWLINK && read_link(data, len, owned, proof) ?
        IANUS_AWG_RUNTIME_APPLIED : IANUS_AWG_RUNTIME_UNKNOWN;
}

static enum ianus_awg_runtime_result exchange_link(const struct link_message *request,
    const struct ianus_awg_instance *owned, struct link_proof *proof, uint64_t deadline,
    const struct fork_guard *guard, bool *attempted)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return IANUS_AWG_RUNTIME_UNAVAILABLE;
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    enum ianus_awg_runtime_result result = IANUS_AWG_RUNTIME_UNKNOWN;
    ssize_t sent = -1;
    if (monotonic_ms() >= deadline) result = IANUS_AWG_RUNTIME_TIMEOUT;
    else if (guard && guard->permit && !guard->permit(guard->context)) result = IANUS_AWG_RUNTIME_REFUSED;
    else {
        if (monotonic_ms() >= deadline) result = IANUS_AWG_RUNTIME_TIMEOUT;
        else {
            if (attempted) *attempted = true;
            sent = sendto(fd, request, request->header.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel));
        }
        if (guard && guard->permit && guard->release) guard->release(guard->context);
    }
    if (sent == (ssize_t)request->header.nlmsg_len) {
        int rc = wait_ready(fd, POLLIN, deadline);
        if (rc == 0) result = IANUS_AWG_RUNTIME_TIMEOUT;
        if (rc > 0) {
            uint8_t buffer[8192];
            struct sockaddr_nl from = {0};
            socklen_t length = sizeof(from);
            ssize_t count = recvfrom(fd, buffer, sizeof(buffer), MSG_TRUNC, (struct sockaddr *)&from, &length);
            if (count > 0 && (size_t)count <= sizeof(buffer) && length == sizeof(from) &&
                from.nl_family == AF_NETLINK && from.nl_pid == 0u && from.nl_groups == 0u &&
                monotonic_ms() < deadline)
                result = parse_reply(buffer, (size_t)count, request->header.nlmsg_type, owned, proof);
        }
    }
    (void)close(fd);
    return result;
}

static enum ianus_awg_runtime_result inspect_link(const struct ianus_awg_instance *owned,
    struct link_proof *proof, uint64_t deadline)
{
    if (!expected_identity(owned)) return IANUS_AWG_RUNTIME_UNKNOWN;
    struct link_message request = {0};
    size_t used = 0u;
    if (!append_attr(request.attrs, sizeof(request.attrs), &used, IFLA_IFNAME, owned->name, sizeof(owned->name)))
        return IANUS_AWG_RUNTIME_UNAVAILABLE;
    request.header.nlmsg_len = (uint32_t)(sizeof(request.header) + sizeof(request.info) + used);
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1u;
    request.info.ifi_family = AF_UNSPEC;
    return exchange_link(&request, owned, proof, deadline, NULL, NULL);
}

static enum ianus_awg_runtime_result create_link(const struct ianus_awg_instance *owned,
    uint64_t deadline, const struct fork_guard *guard, bool *attempted)
{
    struct link_message request = {0};
    uint8_t kind[32];
    size_t nested = 0u, used = 0u;
    /* Linux applies IFLA_GROUP before registration. IFLA_IFALIAS is only
     * applied on update and cannot establish an atomic ownership witness. */
    if (!append_attr(kind, sizeof(kind), &nested, IFLA_INFO_KIND, AWG_KIND, sizeof(AWG_KIND)) ||
        !append_attr(request.attrs, sizeof(request.attrs), &used, IFLA_IFNAME, owned->name, sizeof(owned->name)) ||
        !append_attr(request.attrs, sizeof(request.attrs), &used, IFLA_GROUP, &owned->group, sizeof(owned->group)) ||
        !append_attr(request.attrs, sizeof(request.attrs), &used, IFLA_LINKINFO | NLA_F_NESTED, kind, nested))
        return IANUS_AWG_RUNTIME_UNAVAILABLE;
    request.header.nlmsg_len = (uint32_t)(sizeof(request.header) + sizeof(request.info) + used);
    request.header.nlmsg_type = RTM_NEWLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    request.header.nlmsg_seq = 1u;
    request.info.ifi_family = AF_UNSPEC;
    return exchange_link(&request, owned, NULL, deadline, guard, attempted);
}

enum ianus_awg_runtime_result ianus_awg_runtime_inspect(const struct ianus_awg_instance *owned,
    uint64_t deadline)
{
    struct link_proof proof;
    if (!owned || owned->pending_child) return IANUS_AWG_RUNTIME_UNKNOWN;
    return inspect_link(owned, &proof, deadline);
}

static enum child_state collect_child(pid_t child, int *status)
{
    pid_t result = waitpid(child, status, WNOHANG);
    if (result == child) return CHILD_REAPED;
    if (result == 0 || (result < 0 && errno == EINTR)) return CHILD_LIVE;
    return CHILD_UNPROVED;
}

static enum child_state wait_child(pid_t child, int *status, uint64_t deadline)
{
    while (monotonic_ms() < deadline) {
        enum child_state state = collect_child(child, status);
        if (state != CHILD_LIVE) return state;
        const struct timespec slice = {.tv_nsec = 2000000L};
        (void)nanosleep(&slice, NULL);
    }
    return collect_child(child, status);
}

static bool finish_worker(pid_t child)
{
    int status;
    enum child_state state = collect_child(child, &status);
    if (state != CHILD_LIVE) return state == CHILD_REAPED;
    /* A direct child cannot reuse its PID until collected. */
    (void)kill(child, SIGTERM);
    state = wait_child(child, &status, future_ms(TERM_MS));
    if (state != CHILD_LIVE) return state == CHILD_REAPED;
    (void)kill(child, SIGKILL);
    return wait_child(child, &status, future_ms(KILL_MS)) == CHILD_REAPED;
}

static _Noreturn void exec_child(pid_t parent, int input, int output, int null_fd, char *const argv[])
{
    static char path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    static char locale[] = "LC_ALL=C";
    static char retries[] = "WG_ENDPOINT_RESOLUTION_RETRIES=0";
    char *const env[] = {path, locale, retries, NULL};
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) != 0 || getppid() != parent ||
        dup2(input, STDIN_FILENO) < 0 || dup2(output, STDOUT_FILENO) < 0 || dup2(null_fd, STDERR_FILENO) < 0)
        _exit(127);
    execve(argv[0], argv, env);
    _exit(127);
}

static enum worker_result collect_output(int fd, uint8_t *out, size_t max, size_t *used, uint64_t deadline)
{
    for (;;) {
        int ready = wait_ready(fd, POLLIN, deadline);
        if (ready <= 0) return ready == 0 ? WORKER_TIMEOUT : WORKER_UNKNOWN;
        uint8_t extra;
        size_t available = max - *used;
        ssize_t count = read(fd, available ? out + *used : &extra, available ? available : 1u);
        if (count == 0) return WORKER_OK;
        if (count < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (count < 0 || !available) return WORKER_UNKNOWN;
        *used += (size_t)count;
    }
}

static int own_descriptor(int fd)
{
    if (fd < 0 || fd > STDERR_FILENO) return fd;
    int replacement = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    (void)close(fd);
    return replacement;
}

static enum worker_result run_tool(char *const argv[], int input, uint8_t *out, size_t max, size_t *used,
    uint64_t deadline, int *pending_child, const struct fork_guard *guard)
{
    deadline = earlier(deadline, future_ms(TOOL_MS));
    if (monotonic_ms() >= deadline) return WORKER_TIMEOUT;
    int null_fd = own_descriptor(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    if (null_fd < 0) return WORKER_UNAVAILABLE;
    struct stat sink;
    if (fstat(null_fd, &sink) != 0 || !S_ISCHR(sink.st_mode) || major(sink.st_rdev) != 1u || minor(sink.st_rdev) != 3u) {
        (void)close(null_fd);
        return WORKER_UNAVAILABLE;
    }
    int ends[2];
    if (pipe2(ends, O_CLOEXEC) != 0) {
        (void)close(null_fd);
        return WORKER_UNAVAILABLE;
    }
    ends[0] = own_descriptor(ends[0]);
    ends[1] = own_descriptor(ends[1]);
    if (ends[0] < 0 || ends[1] < 0) {
        if (ends[0] >= 0) (void)close(ends[0]);
        if (ends[1] >= 0) (void)close(ends[1]);
        (void)close(null_fd);
        return WORKER_UNAVAILABLE;
    }
    pid_t parent = getpid();
    pid_t child = -1;
    bool admitted = false;
    enum worker_result result = WORKER_TIMEOUT;
    if (monotonic_ms() < deadline) {
        admitted = !guard || !guard->permit || guard->permit(guard->context);
        if (!admitted) result = WORKER_REVOKED;
        else if (monotonic_ms() < deadline) {
            result = WORKER_UNAVAILABLE;
            child = fork();
        }
    }
    if (child == 0) exec_child(parent, input < 0 ? null_fd : input, ends[1], null_fd, argv);
    if (admitted && guard && guard->permit && guard->release) guard->release(guard->context);
    (void)close(ends[1]);
    (void)close(null_fd);
    if (child > 0) {
        int status;
        *used = 0u;
        result = collect_output(ends[0], out, max, used, deadline);
        enum child_state state = result == WORKER_OK ? wait_child(child, &status, deadline) : CHILD_LIVE;
        if (state == CHILD_REAPED) {
            if (!WIFEXITED(status)) result = WORKER_UNKNOWN;
            else if (monotonic_ms() >= deadline) result = WORKER_TIMEOUT;
            else if (WEXITSTATUS(status) == 127) result = WORKER_UNAVAILABLE;
            else result = WEXITSTATUS(status) == 0 ? WORKER_OK : WORKER_EXIT;
        } else {
            if (result == WORKER_OK) result = WORKER_TIMEOUT;
            if (state == CHILD_UNPROVED || !finish_worker(child)) {
                *pending_child = (int)child;
                result = WORKER_UNKNOWN;
            }
        }
    }
    (void)close(ends[0]);
    return result;
}

static bool base64_byte(uint8_t ch)
{
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
        (ch >= '0' && ch <= '9') || ch == '+' || ch == '/';
}

static bool inline_space(uint8_t ch)
{
    return ch == ' ' || (ch >= '\t' && ch <= '\r');
}

static const uint8_t *key_word(const uint8_t *line, const uint8_t *end, const char *word)
{
    for (; *word; ++word) {
        while (line != end && inline_space(*line)) ++line;
        if (line == end) return NULL;
        uint8_t ch = *line++;
        if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + ('a' - 'A'));
        if (ch != (uint8_t)*word) return NULL;
    }
    return line;
}

static bool canonical_peer(const uint8_t *value, const uint8_t *end, uint8_t answer[PUBLIC_KEY_BYTES + 1u])
{
    size_t used = 0u;
    for (; value != end; ++value) {
        if (inline_space(*value)) continue;
        if (used == PUBLIC_KEY_BYTES || (used == PUBLIC_KEY_BYTES - 1u ? *value != '=' : !base64_byte(*value)))
            return false;
        answer[used++] = *value;
    }
    /* Thirty-two decoded bytes leave two zero bits before the final padding. */
    if (used != PUBLIC_KEY_BYTES || strchr("AEIMQUYcgkosw048", answer[PUBLIC_KEY_BYTES - 2u]) == NULL)
        return false;
    answer[PUBLIC_KEY_BYTES] = '\n';
    return true;
}

static bool find_public_peer(const uint8_t *native, size_t len, uint8_t answer[PUBLIC_KEY_BYTES + 1u])
{
    const uint8_t *const last = native + len;
    bool in_peer = false, seen_peer = false, witnessed = false;
    for (const uint8_t *cursor = native; cursor != last;) {
        const uint8_t *line = cursor;
        const uint8_t *end = memchr(line, '\n', (size_t)(last - line));
        cursor = end ? end + 1 : last;
        if (end == NULL) end = last;
        const uint8_t *comment = memchr(line, '#', (size_t)(end - line));
        if (comment) end = comment;
        while (line != end && inline_space(*line)) ++line;
        if (line == end) continue;

        if (*line == '[') {
            const uint8_t *tail = key_word(line, end, "[peer]");
            while (tail && tail != end && inline_space(*tail)) ++tail;
            in_peer = tail == end;
            if (in_peer && seen_peer) return false;
            if (in_peer) seen_peer = true;
        } else if (in_peer) {
            const uint8_t *value = key_word(line, end, "publickey=");
            /* The pinned provider overwrites the peer key on each assignment.
             * Only this witness changes. The provider still sees every line. */
            if (value) witnessed = canonical_peer(value, end, answer);
        }
    }
    return witnessed;
}

static enum ianus_awg_runtime_result match_peer(struct ianus_awg_instance *owned,
    const uint8_t expected[PUBLIC_KEY_BYTES + 1u], uint64_t deadline)
{
    struct link_proof before, after;
    uint8_t output[PUBLIC_KEY_BYTES + 1u];
    size_t used = 0u;
    char *argv[] = {AWG_TOOL, "show", owned->name, "peers", NULL};
    enum ianus_awg_runtime_result first = inspect_link(owned, &before, deadline);
    if (first != IANUS_AWG_RUNTIME_APPLIED) return first;
    enum worker_result worker = run_tool(argv, -1, output, sizeof(output), &used, deadline, &owned->pending_child, NULL);
    if (worker == WORKER_TIMEOUT) return IANUS_AWG_RUNTIME_TIMEOUT;
    if (worker != WORKER_OK || used != sizeof(output) || memcmp(output, expected, sizeof(output)) != 0 ||
        inspect_link(owned, &after, deadline) != IANUS_AWG_RUNTIME_APPLIED || before.index != after.index)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    return IANUS_AWG_RUNTIME_APPLIED;
}

enum ianus_awg_runtime_result ianus_awg_runtime_match(struct ianus_awg_instance *owned,
    const uint8_t *native, size_t size, uint64_t deadline)
{
    uint8_t peer[PUBLIC_KEY_BYTES + 1u];
    if (!owned || !owned->ifindex || owned->pending_child) return IANUS_AWG_RUNTIME_UNKNOWN;
    if (!native || !size || size > CONFIG_MAX || !find_public_peer(native, size, peer)) return IANUS_AWG_RUNTIME_UNAVAILABLE;
    const enum ianus_awg_runtime_result result = match_peer(owned, peer, deadline);
    if (result == IANUS_AWG_RUNTIME_APPLIED) memcpy(owned->public_peer, peer, sizeof(owned->public_peer));
    return result;
}

enum ianus_awg_runtime_result ianus_awg_runtime_handshake(struct ianus_awg_instance *owned,
    uint64_t deadline, uint64_t *native_marker)
{
    if (!owned || !native_marker || !owned->ifindex || owned->pending_child || !owned->public_peer[0])
        return IANUS_AWG_RUNTIME_UNKNOWN;

    struct link_proof before, after;
    const enum ianus_awg_runtime_result first = inspect_link(owned, &before, deadline);
    if (first != IANUS_AWG_RUNTIME_APPLIED) return first;
    uint8_t output[IANUS_AWG_RUNTIME_PEER_BYTES + 22u];
    size_t used = 0u;
    char *argv[] = {AWG_TOOL, "show", owned->name, "latest-handshakes", NULL};
    const enum worker_result worker =
        run_tool(argv, -1, output, sizeof(output), &used, deadline, &owned->pending_child, NULL);
    if (worker == WORKER_TIMEOUT) return IANUS_AWG_RUNTIME_TIMEOUT;
    if (worker != WORKER_OK || used < IANUS_AWG_RUNTIME_PEER_BYTES + 3u ||
        output[IANUS_AWG_RUNTIME_PEER_BYTES] != '\t' || output[used - 1u] != '\n' ||
        memcmp(output, owned->public_peer, sizeof(owned->public_peer)) != 0)
        return IANUS_AWG_RUNTIME_UNKNOWN;

    uint64_t marker = 0u;
    for (size_t i = IANUS_AWG_RUNTIME_PEER_BYTES + 1u; i + 1u < used; ++i) {
        if (output[i] < '0' || output[i] > '9') return IANUS_AWG_RUNTIME_UNKNOWN;
        const uint64_t digit = (uint64_t)(output[i] - '0');
        if (marker > (UINT64_MAX - digit) / 10u) return IANUS_AWG_RUNTIME_UNKNOWN;
        marker = marker * 10u + digit;
    }
    if (inspect_link(owned, &after, deadline) != IANUS_AWG_RUNTIME_APPLIED ||
        after.index != before.index || monotonic_ms() >= deadline)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    *native_marker = marker;
    return IANUS_AWG_RUNTIME_APPLIED;
}

#define IP_FULL "/usr/libexec/ip-full"
#define ADDR_DUMP_LIMIT 128u

enum ianus_awg_runtime_result ianus_awg_runtime_endpoint_ipv4(struct ianus_awg_instance *owned,
    uint64_t deadline, uint32_t *address, uint16_t *port)
{
    if (!owned || !owned->ifindex || owned->pending_child || !owned->public_peer[0] || !address || !port)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    struct link_proof before, after;
    enum ianus_awg_runtime_result check = inspect_link(owned, &before, deadline);
    if (check != IANUS_AWG_RUNTIME_APPLIED) return check;

    uint8_t output[IANUS_AWG_RUNTIME_PEER_BYTES + 1u + INET6_ADDRSTRLEN + 10u];
    size_t used = 0u;
    char *argv[] = { AWG_TOOL, "show", owned->name, "endpoints", NULL };
    const enum worker_result worker = run_tool(argv, -1, output, sizeof(output), &used,
        deadline, &owned->pending_child, NULL);
    if (worker == WORKER_TIMEOUT) return IANUS_AWG_RUNTIME_TIMEOUT;
    if (worker != WORKER_OK || used < IANUS_AWG_RUNTIME_PEER_BYTES + 4u ||
        output[IANUS_AWG_RUNTIME_PEER_BYTES] != '\t' || output[used - 1u] != '\n' ||
        memcmp(output, owned->public_peer, sizeof(owned->public_peer)) != 0 ||
        inspect_link(owned, &after, deadline) != IANUS_AWG_RUNTIME_APPLIED ||
        before.index != after.index || monotonic_ms() >= deadline) return IANUS_AWG_RUNTIME_UNKNOWN;

    const uint8_t *value = output + IANUS_AWG_RUNTIME_PEER_BYTES + 1u;
    const uint8_t *end = output + used - 1u;
    if (*value == '[' || ((size_t)(end - value) == sizeof("(none)") - 1u &&
        memcmp(value, "(none)", sizeof("(none)") - 1u) == 0)) return IANUS_AWG_RUNTIME_UNAVAILABLE;
    const uint8_t *separator = memchr(value, ':', (size_t)(end - value));
    char host[INET_ADDRSTRLEN] = {0};
    if (!separator || separator == value || (size_t)(separator - value) >= sizeof(host) ||
        memchr(value, '\0', (size_t)(separator - value)) || end - separator < 2 || end - separator > 6)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    memcpy(host, value, (size_t)(separator - value));
    struct in_addr ipv4;
    if (inet_pton(AF_INET, host, &ipv4) != 1 || ipv4.s_addr == 0u) return IANUS_AWG_RUNTIME_UNKNOWN;
    unsigned int parsed_port = 0u;
    for (const uint8_t *byte = separator + 1; byte != end; ++byte) {
        if (*byte < '0' || *byte > '9') return IANUS_AWG_RUNTIME_UNKNOWN;
        parsed_port = parsed_port * 10u + (unsigned int)(*byte - '0');
    }
    if (!parsed_port || parsed_port > UINT16_MAX) return IANUS_AWG_RUNTIME_UNKNOWN;
    *address = ntohl(ipv4.s_addr);
    *port = (uint16_t)parsed_port;
    return IANUS_AWG_RUNTIME_APPLIED;
}

static enum ianus_awg_runtime_result configure_owned(struct ianus_awg_instance *owned, char *const argv[],
    uint64_t deadline, const struct fork_guard *guard)
{
    if (ianus_awg_runtime_inspect(owned, deadline) != IANUS_AWG_RUNTIME_APPLIED)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    size_t used = 0u;
    const enum worker_result worker = run_tool(argv, -1, NULL, 0u, &used, deadline, &owned->pending_child, guard);
    if (worker == WORKER_TIMEOUT) return IANUS_AWG_RUNTIME_TIMEOUT;
    if (worker == WORKER_REVOKED || worker == WORKER_EXIT) return IANUS_AWG_RUNTIME_REFUSED;
    if (worker != WORKER_OK || ianus_awg_runtime_inspect(owned, deadline) != IANUS_AWG_RUNTIME_APPLIED)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    return IANUS_AWG_RUNTIME_APPLIED;
}

static bool account_address(const struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, bool installed, const uint8_t *data, size_t length,
    uint32_t *seen)
{
    struct ifaddrmsg row;
    if (length < sizeof(row)) return false;
    memcpy(&row, data, sizeof(row));
    if (row.ifa_family != AF_INET || row.ifa_index == 0u) return false;
    data += sizeof(row);
    length -= sizeof(row);
    size_t size = 0u;
    const uint8_t *local = find_attr(data, length, IFA_LOCAL, &size);
    uint32_t raw;
    if (!local || size != sizeof(raw)) return false;
    memcpy(&raw, local, sizeof(raw));
    const uint32_t value = ntohl(raw);
    for (size_t i = 0u; i < network->address_count; ++i) {
        if (value != network->addresses[i].address) continue;
        const uint32_t bit = UINT32_C(1) << i;
        if (!installed || row.ifa_index != owned->ifindex || row.ifa_prefixlen != network->addresses[i].prefix ||
            (*seen & bit) != 0u) return false;
        const uint8_t *flags = find_attr(data, length, IFA_FLAGS, &size);
        uint32_t extended_flags;
        if (!flags || size != sizeof(extended_flags)) return false;
        memcpy(&extended_flags, flags, sizeof(extended_flags));
        if ((extended_flags & IFA_F_NOPREFIXROUTE) == 0u) return false;
        *seen |= bit;
        return true;
    }
    return row.ifa_index != owned->ifindex;
}

static bool read_address_projection(int fd, uint32_t port, const struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, bool installed, uint64_t deadline)
{
    uint32_t seen = 0u;
    for (size_t datagram = 0u; datagram < ADDR_DUMP_LIMIT; ++datagram) {
        if (wait_ready(fd, POLLIN, deadline) <= 0) return false;
        uint8_t buffer[8192];
        struct sockaddr_nl source = {0};
        socklen_t size = sizeof(source);
        const ssize_t got = recvfrom(fd, buffer, sizeof(buffer), MSG_TRUNC, (struct sockaddr *)&source, &size);
        if (got <= 0 || (size_t)got > sizeof(buffer) || size != sizeof(source) ||
            source.nl_family != AF_NETLINK || source.nl_pid != 0u || source.nl_groups != 0u) return false;
        size_t left = (size_t)got;
        const uint8_t *cursor = buffer;
        while (left >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr header;
            memcpy(&header, cursor, sizeof(header));
            const size_t step = align4(header.nlmsg_len);
            if (header.nlmsg_len < sizeof(header) || step > left || header.nlmsg_seq != 1u ||
                header.nlmsg_pid != port || (header.nlmsg_flags & NLM_F_DUMP_INTR) != 0u) return false;
            const uint8_t *payload = cursor + sizeof(header);
            const size_t length = header.nlmsg_len - sizeof(header);
            if (header.nlmsg_type == NLMSG_DONE) {
                int error = 0;
                if (length == sizeof(error)) memcpy(&error, payload, sizeof(error));
                const uint32_t expected = installed ? (UINT32_C(1) << network->address_count) - 1u : 0u;
                return (length == 0u || length == sizeof(error)) && error == 0 && step == left &&
                    seen == expected && monotonic_ms() < deadline;
            }
            if (header.nlmsg_type != RTM_NEWADDR ||
                !account_address(owned, network, installed, payload, length, &seen)) return false;
            cursor += step;
            left -= step;
        }
        if (left) return false;
    }
    return false;
}

static bool address_projection(const struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, bool installed, uint64_t deadline)
{
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return false;
    struct sockaddr_nl local = { .nl_family = AF_NETLINK };
    socklen_t size = sizeof(local);
    bool valid = false;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0 &&
        getsockname(fd, (struct sockaddr *)&local, &size) == 0 && size == sizeof(local) && local.nl_pid != 0u &&
        monotonic_ms() < deadline) {
        const struct { struct nlmsghdr header; struct ifaddrmsg address; } request = {
            .header = { .nlmsg_len = sizeof(request), .nlmsg_type = RTM_GETADDR,
                .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1u, .nlmsg_pid = local.nl_pid },
            .address = { .ifa_family = AF_INET } };
        const struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
        valid = sendto(fd, &request, sizeof(request), 0, (const struct sockaddr *)&kernel, sizeof(kernel)) ==
            (ssize_t)sizeof(request) && read_address_projection(fd, local.nl_pid, owned, network, installed, deadline);
    }
    return close(fd) == 0 && valid;
}

static bool format_mark(uint32_t mark, char value[11])
{
    const int size = snprintf(value, 11u, "0x%x", (unsigned int)mark);
    return size > 0 && size < 11;
}

static bool read_mark(struct ianus_awg_instance *owned, const char *expected, uint64_t deadline)
{
    uint8_t output[11];
    size_t used = 0u;
    char *show[] = { AWG_TOOL, "show", owned->name, "fwmark", NULL };
    const enum worker_result worker = run_tool(show, -1, output, sizeof(output), &used,
        deadline, &owned->pending_child, NULL);
    const size_t length = strlen(expected);
    return worker == WORKER_OK && used == length + 1u && output[length] == '\n' &&
        memcmp(output, expected, length) == 0;
}

enum ianus_awg_runtime_result ianus_awg_runtime_prepare_ipv4(struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, uint32_t mark, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!owned || !network || network->address_count == 0u || network->address_count > IANUS_AWG_IPV4_LIMIT ||
        mark == 0u) return IANUS_AWG_RUNTIME_REFUSED;
    for (size_t i = 0u; i < network->address_count; ++i)
        if (network->addresses[i].prefix > 32u) return IANUS_AWG_RUNTIME_REFUSED;
    struct link_proof proof;
    if (!owned->ifindex || owned->prepared_mark || owned->pending_child ||
        inspect_link(owned, &proof, deadline) != IANUS_AWG_RUNTIME_APPLIED || !proof.down ||
        !address_projection(owned, network, false, deadline))
        return IANUS_AWG_RUNTIME_UNKNOWN;
    const struct fork_guard guard = { permit, context, release };
    char fwmark[11];
    if (!format_mark(mark, fwmark)) return IANUS_AWG_RUNTIME_UNAVAILABLE;
    char *mark_argv[] = { AWG_TOOL, "set", owned->name, "fwmark", fwmark, NULL };
    enum ianus_awg_runtime_result result = configure_owned(owned, mark_argv, deadline, &guard);
    if (result != IANUS_AWG_RUNTIME_APPLIED) return result;

    if (network->mtu != 0u) {
        char mtu[6];
        const int length = snprintf(mtu, sizeof(mtu), "%u", (unsigned int)network->mtu);
        if (length <= 0 || (size_t)length >= sizeof(mtu)) return IANUS_AWG_RUNTIME_UNAVAILABLE;
        char *argv[] = { IP_FULL, "link", "set", "dev", owned->name, "mtu", mtu, NULL };
        result = configure_owned(owned, argv, deadline, &guard);
        if (result != IANUS_AWG_RUNTIME_APPLIED) return result;
    }
    for (size_t i = 0u; i < network->address_count; ++i) {
        const uint32_t value = network->addresses[i].address;
        char cidr[19];
        const int length = snprintf(cidr, sizeof(cidr), "%u.%u.%u.%u/%u",
            (unsigned int)(value >> 24u), (unsigned int)((value >> 16u) & 255u),
            (unsigned int)((value >> 8u) & 255u), (unsigned int)(value & 255u),
            (unsigned int)network->addresses[i].prefix);
        if (length <= 0 || (size_t)length >= sizeof(cidr)) return IANUS_AWG_RUNTIME_UNAVAILABLE;
        char *argv[] = { IP_FULL, "-4", "addr", "add", cidr, "dev", owned->name, "noprefixroute", NULL };
        result = configure_owned(owned, argv, deadline, &guard);
        if (result != IANUS_AWG_RUNTIME_APPLIED) return result;
    }
    if (!read_mark(owned, fwmark, deadline) || !address_projection(owned, network, true, deadline) ||
        inspect_link(owned, &proof, deadline) != IANUS_AWG_RUNTIME_APPLIED || !proof.down)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    owned->prepared_mark = mark;
    return IANUS_AWG_RUNTIME_APPLIED;
}

enum ianus_awg_runtime_result ianus_awg_runtime_raise_ipv4(struct ianus_awg_instance *owned,
    uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    struct link_proof proof;
    char fwmark[11];
    if (!owned || !owned->ifindex || !owned->prepared_mark || owned->pending_child ||
        !format_mark(owned->prepared_mark, fwmark) ||
        inspect_link(owned, &proof, deadline) != IANUS_AWG_RUNTIME_APPLIED || !proof.down ||
        !read_mark(owned, fwmark, deadline)) return IANUS_AWG_RUNTIME_UNKNOWN;

    const struct fork_guard guard = { permit, context, release };
    char *up[] = { IP_FULL, "link", "set", "dev", owned->name, "up", NULL };
    const enum ianus_awg_runtime_result result = configure_owned(owned, up, deadline, &guard);
    if (result != IANUS_AWG_RUNTIME_APPLIED) return result;
    if (inspect_link(owned, &proof, deadline) != IANUS_AWG_RUNTIME_APPLIED || proof.down ||
        !read_mark(owned, fwmark, deadline)) return IANUS_AWG_RUNTIME_UNKNOWN;
    return IANUS_AWG_RUNTIME_APPLIED;
}

enum ianus_awg_runtime_result ianus_awg_runtime_start_ipv4(struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, uint32_t mark, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    const enum ianus_awg_runtime_result prepared =
        ianus_awg_runtime_prepare_ipv4(owned, network, mark, deadline, permit, context, release);
    if (prepared != IANUS_AWG_RUNTIME_APPLIED) return prepared;
    return ianus_awg_runtime_raise_ipv4(owned, deadline, permit, context, release);
}

static int sealed_input(const uint8_t *native, size_t size, uint64_t deadline)
{
    const int mask = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int writer = memfd_create("ianus-awg", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (writer < 0) return -1;
    size_t sent = 0u;
    while (sent < size && monotonic_ms() < deadline) {
        ssize_t count = write(writer, native + sent, size - sent);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        sent += (size_t)count;
    }
    int reader = -1;
    char proc_path[48];
    int length = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", writer);
    if (sent == size && length > 0 && (size_t)length < sizeof(proc_path) &&
        fcntl(writer, F_ADD_SEALS, mask) == 0 && fcntl(writer, F_GET_SEALS) == mask) {
        reader = own_descriptor(open(proc_path, O_RDONLY | O_CLOEXEC));
        struct stat from, to;
        int mode = reader < 0 ? -1 : fcntl(reader, F_GETFL);
        if (reader >= 0 && (fstat(writer, &from) != 0 || fstat(reader, &to) != 0 || from.st_dev != to.st_dev ||
            from.st_ino != to.st_ino || to.st_nlink != 0u || !S_ISREG(to.st_mode) || to.st_size != (off_t)size ||
            mode < 0 || (mode & O_ACCMODE) != O_RDONLY || fcntl(reader, F_GET_SEALS) != mask ||
            lseek(reader, 0, SEEK_CUR) != 0)) {
            (void)close(reader);
            reader = -1;
        }
    }
    (void)close(writer);
    return reader;
}

enum ianus_awg_runtime_result ianus_awg_runtime_retire(struct ianus_awg_instance *owned, uint64_t deadline)
{
    if (!owned || !expected_identity(owned)) return IANUS_AWG_RUNTIME_UNKNOWN;
    if (owned->pending_child < 0 || owned->pending_child == 1) return IANUS_AWG_RUNTIME_UNKNOWN;
    if (owned->pending_child) {
        if (!finish_worker((pid_t)owned->pending_child)) return IANUS_AWG_RUNTIME_UNKNOWN;
        owned->pending_child = 0;
    }
    struct link_proof proof;
    enum ianus_awg_runtime_result check = inspect_link(owned, &proof, deadline);
    if (check == IANUS_AWG_RUNTIME_REFUSED) {
        memset(owned, 0, sizeof(*owned));
        return IANUS_AWG_RUNTIME_REFUSED;
    }
    if (check != IANUS_AWG_RUNTIME_APPLIED) return IANUS_AWG_RUNTIME_UNKNOWN;
    struct link_message request = {0};
    request.header.nlmsg_len = (uint32_t)(sizeof(request.header) + sizeof(request.info));
    request.header.nlmsg_type = RTM_DELLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    request.header.nlmsg_seq = 1u;
    request.info.ifi_family = AF_UNSPEC;
    request.info.ifi_index = (int)proof.index;
    (void)exchange_link(&request, owned, &proof, deadline, NULL, NULL);
    if (inspect_link(owned, &proof, deadline) != IANUS_AWG_RUNTIME_REFUSED) return IANUS_AWG_RUNTIME_UNKNOWN;
    memset(owned, 0, sizeof(*owned));
    return IANUS_AWG_RUNTIME_APPLIED;
}

static enum ianus_awg_runtime_result remove_candidate(struct ianus_awg_instance *owned,
    enum ianus_awg_runtime_result failure)
{
    enum ianus_awg_runtime_stage stage = owned->stage;
    enum ianus_awg_runtime_result cleanup = ianus_awg_runtime_retire(owned, future_ms(DELETE_MS));
    owned->stage = stage;
    return cleanup == IANUS_AWG_RUNTIME_APPLIED || cleanup == IANUS_AWG_RUNTIME_REFUSED ? failure : IANUS_AWG_RUNTIME_UNKNOWN;
}

static enum ianus_awg_runtime_result configure_link(int input, struct ianus_awg_instance *owned,
    const uint8_t peer[PUBLIC_KEY_BYTES + 1u], uint64_t deadline, const struct fork_guard *guard)
{
    size_t used = 0u;
    char *argv[] = {AWG_TOOL, "setconf", owned->name, "/proc/self/fd/0", NULL};
    owned->stage = IANUS_AWG_STAGE_SETCONF;
    enum worker_result result = run_tool(argv, input, NULL, 0u, &used, deadline, &owned->pending_child, guard);
    if (result == WORKER_EXIT || result == WORKER_REVOKED) return remove_candidate(owned, IANUS_AWG_RUNTIME_REFUSED);
    if (result == WORKER_UNAVAILABLE) return remove_candidate(owned, IANUS_AWG_RUNTIME_UNAVAILABLE);
    if (result == WORKER_TIMEOUT) return remove_candidate(owned, IANUS_AWG_RUNTIME_TIMEOUT);
    if (result != WORKER_OK) return IANUS_AWG_RUNTIME_UNKNOWN;
    owned->stage = IANUS_AWG_STAGE_PEER_READBACK;
    if (match_peer(owned, peer, deadline) != IANUS_AWG_RUNTIME_APPLIED) return IANUS_AWG_RUNTIME_UNKNOWN;
    owned->stage = IANUS_AWG_STAGE_FINAL_READBACK;
    struct link_proof proof;
    if (inspect_link(owned, &proof, deadline) != IANUS_AWG_RUNTIME_APPLIED || !proof.down)
        return IANUS_AWG_RUNTIME_UNKNOWN;
    memcpy(owned->public_peer, peer, sizeof(owned->public_peer));
    owned->stage = IANUS_AWG_STAGE_COMPLETE;
    return IANUS_AWG_RUNTIME_APPLIED;
}

enum ianus_awg_runtime_result ianus_awg_runtime_apply_guarded(const uint8_t *native, size_t size, uint64_t lease,
    uint64_t deadline, struct ianus_awg_instance *owned, bool (*permit)(void *), void *context,
    void (*release)(void *))
{
    if (!owned) return IANUS_AWG_RUNTIME_UNAVAILABLE;
    memset(owned, 0, sizeof(*owned));
    owned->stage = IANUS_AWG_STAGE_INPUT;
    uint8_t peer[PUBLIC_KEY_BYTES + 1u];
    if (!native || !size || size > CONFIG_MAX || !find_public_peer(native, size, peer)) return IANUS_AWG_RUNTIME_REFUSED;
    owned->stage = IANUS_AWG_STAGE_IDENTITY;
    if (!ianus_awg_runtime_reserve(lease, owned)) return IANUS_AWG_RUNTIME_UNAVAILABLE;
    owned->stage = IANUS_AWG_STAGE_PRE_CREATE_READBACK;
    struct link_proof proof;
    enum ianus_awg_runtime_result check = inspect_link(owned, &proof, deadline);
    if (check != IANUS_AWG_RUNTIME_REFUSED) return check == IANUS_AWG_RUNTIME_APPLIED ? IANUS_AWG_RUNTIME_UNKNOWN : check;
    owned->stage = IANUS_AWG_STAGE_SEALED_INPUT;
    int input = sealed_input(native, size, deadline);
    if (input < 0) return monotonic_ms() >= deadline ? IANUS_AWG_RUNTIME_TIMEOUT : IANUS_AWG_RUNTIME_UNAVAILABLE;
    struct fork_guard guard = { .permit = permit, .context = context, .release = release };
    owned->stage = IANUS_AWG_STAGE_CREATE;
    bool attempted = false;
    enum ianus_awg_runtime_result created = create_link(owned, deadline, &guard, &attempted);
    enum ianus_awg_runtime_result result = IANUS_AWG_RUNTIME_UNKNOWN;
    if (!attempted) {
        memset(owned, 0, sizeof(*owned));
        owned->stage = IANUS_AWG_STAGE_CREATE;
        result = created;
    } else if (created == IANUS_AWG_RUNTIME_REFUSED) {
        result = remove_candidate(owned, IANUS_AWG_RUNTIME_REFUSED);
    } else if (created == IANUS_AWG_RUNTIME_APPLIED) {
        owned->stage = IANUS_AWG_STAGE_CREATE_READBACK;
        if (inspect_link(owned, &proof, deadline) == IANUS_AWG_RUNTIME_APPLIED && proof.down) {
            owned->ifindex = proof.index;
            result = configure_link(input, owned, peer, deadline, &guard);
        }
    }
    (void)close(input);
    return result;
}

enum ianus_awg_runtime_result ianus_awg_runtime_apply(const uint8_t *native, size_t size, uint64_t lease,
    uint64_t deadline, struct ianus_awg_instance *owned)
{
    return ianus_awg_runtime_apply_guarded(native, size, lease, deadline, owned, NULL, NULL, NULL);
}
