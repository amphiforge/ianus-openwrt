#define _GNU_SOURCE

#include "ianus_dns_runtime_vnext.h"

#include <stdio.h>
#include <string.h>

#define DNS_PUBLIC_FIRST UINT32_C(0x01010101)
#define DNS_PUBLIC_SECOND UINT32_C(0x01000001)
#define DNS_DEVICE_LIMIT 16u

static bool upstream_valid(uint32_t address, uint32_t listener)
{
    const uint32_t first = address >> 24u;
    return first != 0u && first != 127u && first < 224u && address != listener &&
           (address & UINT32_C(0xffff0000)) != UINT32_C(0xa9fe0000);
}

static bool device_valid(const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    for (size_t i = 0u; i < DNS_DEVICE_LIMIT; ++i) {
        const char ch = name[i];
        if (ch == '\0') {
            return true;
        }
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.')) {
            return false;
        }
    }
    return false;
}

static bool endpoint_valid(const struct ianus_registry_dns_suffix *endpoint)
{
    size_t label = 0u;
    bool numeric = true;
    if (endpoint->length == 0u || endpoint->length > sizeof(endpoint->bytes)) {
        return false;
    }
    for (size_t i = 0u; i < endpoint->length; ++i) {
        const char ch = endpoint->bytes[i];
        if (ch == '.') {
            if (label == 0u || endpoint->bytes[i - 1u] == '-') {
                return false;
            }
            label = 0u;
            continue;
        }
        const bool digit = ch >= '0' && ch <= '9';
        if (!(digit || (ch >= 'a' && ch <= 'z') || (ch == '-' && label != 0u)) || ++label > 63u) {
            return false;
        }
        numeric = numeric && digit;
    }
    return !numeric && label != 0u && endpoint->bytes[endpoint->length - 1u] != '-';
}

static bool suffix_equal(const struct ianus_registry_dns_suffix *a,
                         const struct ianus_registry_dns_suffix *b)
{
    return a->length == b->length && memcmp(a->bytes, b->bytes, a->length) == 0;
}

static void include_address(struct ianus_dns_runtime_pool *out, uint32_t address)
{
    for (size_t i = 0u; i < out->count; ++i) {
        if (out->addresses[i] == address) {
            return;
        }
    }
    out->addresses[out->count++] = address;
}

static bool add_upstreams(struct ianus_dns_runtime_pool *out, const struct ianus_dns_runtime_pool *from,
                          size_t limit, uint32_t listener)
{
    if (from->count > limit) {
        return false;
    }
    for (size_t i = 0u; i < from->count; ++i) {
        if (!upstream_valid(from->addresses[i], listener)) {
            return false;
        }
        include_address(out, from->addresses[i]);
    }
    return true;
}

static bool prepare_roles(const struct ianus_dns_runtime_policy *policy, struct ianus_dns_runtime_roles *out)
{
    if (policy->mode == IANUS_DNS_RUNTIME_NO_UPSTREAM) {
        return true;
    }
    if (policy->mode == IANUS_DNS_RUNTIME_DIRECT) {
        out->wan_source = policy->wan_source;
        if (!device_valid(policy->wan_device) || !upstream_valid(policy->wan_source, policy->local_listener) ||
            !add_upstreams(&out->wan, &policy->wan, IANUS_DNS_RUNTIME_WAN_LIMIT, policy->local_listener))
            return false;
        if (policy->direct_public_fallback) {
            if (upstream_valid(DNS_PUBLIC_FIRST, policy->local_listener)) include_address(&out->wan, DNS_PUBLIC_FIRST);
            if (upstream_valid(DNS_PUBLIC_SECOND, policy->local_listener)) include_address(&out->wan, DNS_PUBLIC_SECOND);
        }
        return out->wan.count != 0u;
    }
    const bool guarded = policy->mode == IANUS_DNS_RUNTIME_GUARDED;
    if ((!guarded && policy->mode != IANUS_DNS_RUNTIME_RECOVERY) ||
        !ianus_registry_dns_validate(policy->wan_suffixes) ||
        policy->endpoint_count > IANUS_DNS_RUNTIME_ENDPOINT_LIMIT) {
        return false;
    }
    if (guarded) {
        if (!device_valid(policy->awg_device) ||
            !add_upstreams(&out->awg, &policy->profile, IANUS_DNS_RUNTIME_PROFILE_LIMIT, policy->local_listener) ||
            !upstream_valid(DNS_PUBLIC_FIRST, policy->local_listener) ||
            !upstream_valid(DNS_PUBLIC_SECOND, policy->local_listener) ||
            !upstream_valid(policy->awg_source, policy->local_listener)) {
            return false;
        }
        out->awg_source = policy->awg_source;
        include_address(&out->awg, DNS_PUBLIC_FIRST);
        include_address(&out->awg, DNS_PUBLIC_SECOND);
    } else if (policy->profile.count != 0u || policy->awg_device != NULL || policy->awg_source != 0u) {
        return false;
    }
    for (size_t i = 0u; i < policy->endpoint_count; ++i) {
        if (!endpoint_valid(&policy->endpoints[i])) {
            return false;
        }
    }
    if (policy->wan_suffixes->count == 0u && policy->endpoint_count == 0u) {
        return true;
    }
    out->wan_source = policy->wan_source;
    return policy->wan.count != 0u && device_valid(policy->wan_device) &&
           upstream_valid(policy->wan_source, policy->local_listener) &&
           (!guarded || (policy->wan_source != policy->awg_source &&
                         strcmp(policy->awg_device, policy->wan_device) != 0)) &&
           add_upstreams(&out->wan, &policy->wan, IANUS_DNS_RUNTIME_WAN_LIMIT, policy->local_listener);
}

static bool emit_servers(char *bytes, size_t capacity, size_t *used,
                         const struct ianus_registry_dns_suffix *suffix,
                         const struct ianus_dns_runtime_pool *pool, uint32_t source)
{
    for (size_t i = 0u; i < pool->count; ++i) {
        const uint32_t address = pool->addresses[i];
        const char *slash = suffix == NULL ? "" : "/";
        const int count = snprintf(bytes + *used, capacity - *used,
            "server=%s%.*s%s%u.%u.%u.%u@%u.%u.%u.%u\n", slash,
            suffix == NULL ? 0 : (int)suffix->length, suffix == NULL ? "" : suffix->bytes, slash,
            (unsigned)(address >> 24u), (unsigned)((address >> 16u) & 255u),
            (unsigned)((address >> 8u) & 255u), (unsigned)(address & 255u),
            (unsigned)(source >> 24u), (unsigned)((source >> 16u) & 255u),
            (unsigned)((source >> 8u) & 255u), (unsigned)(source & 255u));
        if (count < 0 || (size_t)count >= capacity - *used) {
            return false;
        }
        *used += (size_t)count;
    }
    return true;
}

static bool endpoint_already_emitted(const struct ianus_dns_runtime_policy *policy, size_t index)
{
    const struct ianus_registry_dns_suffix *endpoint = &policy->endpoints[index];
    for (size_t i = 0u; i < policy->wan_suffixes->count; ++i) {
        if (suffix_equal(endpoint, &policy->wan_suffixes->suffixes[i])) {
            return true;
        }
    }
    return index != 0u && suffix_equal(endpoint, &policy->endpoints[0]);
}

bool ianus_dns_runtime_render(const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, size_t *size, struct ianus_dns_runtime_roles *roles)
{
    static const char header[] = "no-resolv\nno-poll\n";
    static const char failover[] = "strict-order\nfast-dns-retry=500,8000\nordered-failover\n";
    if (policy == NULL || scratch == NULL || size == NULL || roles == NULL || capacity < sizeof(header)) {
        return false;
    }
    struct ianus_dns_runtime_roles prepared = {0};
    if (!prepare_roles(policy, &prepared)) {
        return false;
    }
    if (capacity > IANUS_DNS_RUNTIME_CONFIG_LIMIT) {
        capacity = IANUS_DNS_RUNTIME_CONFIG_LIMIT;
    }
    memcpy(scratch, header, sizeof(header));
    size_t used = sizeof(header) - 1u;
    if (policy->mode == IANUS_DNS_RUNTIME_DIRECT) {
        if (policy->direct_public_fallback) {
            if (capacity - used < sizeof(failover)) return false;
            memcpy(scratch + used, failover, sizeof(failover));
            used += sizeof(failover) - 1u;
        }
        if (!emit_servers(scratch, capacity, &used, NULL, &prepared.wan, prepared.wan_source)) return false;
    }
    if (policy->mode == IANUS_DNS_RUNTIME_GUARDED &&
        !emit_servers(scratch, capacity, &used, NULL, &prepared.awg, prepared.awg_source)) {
        return false;
    }
    if (policy->mode == IANUS_DNS_RUNTIME_GUARDED || policy->mode == IANUS_DNS_RUNTIME_RECOVERY) {
        for (size_t i = 0u; i < policy->wan_suffixes->count; ++i) {
            if (!emit_servers(scratch, capacity, &used, &policy->wan_suffixes->suffixes[i],
                              &prepared.wan, prepared.wan_source)) {
                return false;
            }
        }
        for (size_t i = 0u; i < policy->endpoint_count; ++i) {
            if (!endpoint_already_emitted(policy, i) &&
                !emit_servers(scratch, capacity, &used, &policy->endpoints[i], &prepared.wan, prepared.wan_source)) {
                return false;
            }
        }
    }
    *roles = prepared;
    *size = used;
    return true;
}

const char *ianus_dns_runtime_stage_name(enum ianus_dns_runtime_stage stage)
{
    switch (stage) {
    case IANUS_DNS_STAGE_NONE: return "none";
    case IANUS_DNS_STAGE_POLICY: return "policy";
    case IANUS_DNS_STAGE_SERVICE: return "service";
    case IANUS_DNS_STAGE_SYNTAX: return "syntax";
    case IANUS_DNS_STAGE_DISPATCH: return "dispatch";
    case IANUS_DNS_STAGE_RETIREMENT: return "retirement";
    case IANUS_DNS_STAGE_READBACK: return "readback";
    case IANUS_DNS_STAGE_COMPLETE: return "complete";
    }
    return "none";
}

#ifdef __linux__

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DNS_PARENT "/tmp/ianus-vnext"
#define DNS_DIR_NAME "dns.d"
#define DNS_INSTANCE_LIMIT 48u
#define DNS_NATIVE_TEXT_LIMIT 16384u
#define DNS_MAIN_LIMIT 65536u
#define DNS_PATH_LIMIT 128u

static char dnsmasq_program[] = "/usr/sbin/dnsmasq";
static char ubus_program[] = "/bin/ubus";
static char init_program[] = "/etc/init.d/dnsmasq";

struct service_process {
    int directory;
    int handle;
    pid_t pid;
    uint64_t start;
};

struct service_generation {
    struct service_process jail;
    struct service_process master;
};

static uint64_t now_ms(void)
{
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock) != 0 || clock.tv_sec < 0 ||
        clock.tv_nsec < 0 || clock.tv_nsec >= 1000000000L ||
        (uint64_t)clock.tv_sec > (UINT64_MAX - 999u) / 1000u) {
        return UINT64_MAX;
    }
    return (uint64_t)clock.tv_sec * 1000u + (uint64_t)clock.tv_nsec / 1000000u;
}

static void delay_observation(void)
{
    const struct timespec pause = {.tv_nsec = 20000000L};
    (void)nanosleep(&pause, NULL);
}

static int own_fd(int fd)
{
    if (fd < 0 || fd > STDERR_FILENO) {
        return fd;
    }
    const int duplicate = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    (void)close(fd);
    return duplicate;
}

static void close_process(struct service_process *process)
{
    if (process->handle >= 0) {
        (void)close(process->handle);
    }
    if (process->directory >= 0) {
        (void)close(process->directory);
    }
    *process = (struct service_process){.directory = -1, .handle = -1};
}

static bool same_inode(const struct stat *left, const struct stat *right)
{
    return left->st_dev == right->st_dev && left->st_ino == right->st_ino;
}

static int wait_child(pid_t child, int *status, uint64_t deadline)
{
    while (now_ms() < deadline) {
        const pid_t result = waitpid(child, status, WNOHANG);
        if (result == child) {
            return 1;
        }
        if (result < 0 && errno != EINTR) {
            return -1;
        }
        delay_observation();
    }
    return 0;
}

static bool finish_command(struct ianus_dns_runtime *state, pid_t child, uint64_t deadline)
{
    int status;
    int waited = wait_child(child, &status, deadline);
    if (waited == 1) {
        return now_ms() < deadline && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    /* The direct child is owned until waitpid reaps it. Any unknown procd
     * service action remains unresolved even after the shell is reaped. */
    if (waited == 0) {
        const pid_t still_owned = waitpid(child, &status, WNOHANG);
        if (still_owned == child) {
            return false;
        }
        if (still_owned == 0) {
            (void)kill(child, SIGKILL);
            const uint64_t now = now_ms();
            if (now < UINT64_MAX - 300u) {
                waited = wait_child(child, &status, now + 300u);
            }
        }
    }
    if (waited != 1) {
        state->pending_child = (int)child;
    }
    return false;
}

static _Noreturn void exec_command(pid_t parent, int sink, int output, char *const argv[])
{
    static char path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    static char locale[] = "LC_ALL=C";
    char *const environment[] = {path, locale, NULL};
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) != 0 ||
        getppid() != parent || dup2(sink, STDIN_FILENO) < 0 ||
        dup2(output < 0 ? sink : output, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0) {
        _exit(126);
    }
    if (output >= 0) {
        struct rlimit limit;
        if (getrlimit(RLIMIT_FSIZE, &limit) != 0) {
            _exit(126);
        }
        if (limit.rlim_cur > DNS_NATIVE_TEXT_LIMIT) {
            limit.rlim_cur = DNS_NATIVE_TEXT_LIMIT;
            if (setrlimit(RLIMIT_FSIZE, &limit) != 0) {
                _exit(126);
            }
        }
    }
    execve(argv[0], argv, environment);
    _exit(126);
}

static bool read_command(struct ianus_dns_runtime *state, char *const argv[], int output, uint64_t deadline)
{
    if (state->pending_child != 0 || now_ms() >= deadline) {
        return false;
    }
    const int sink = own_fd(open("/dev/null", O_RDWR | O_NOFOLLOW | O_CLOEXEC));
    if (sink < 0) {
        return false;
    }
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child == 0) {
        exec_command(parent, sink, output, argv);
    }
    (void)close(sink);
    return child > 0 && finish_command(state, child, deadline);
}

static bool read_bounded(int directory, const char *name, char *data, size_t capacity, size_t *size,
                         uint64_t deadline)
{
    const int fd = openat(directory, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    struct stat info;
    size_t used = 0u;
    bool complete = false;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode)) {
        while (used < capacity && now_ms() < deadline) {
            const ssize_t count = read(fd, data + used, capacity - used);
            if (count == 0) {
                complete = true;
                break;
            }
            if (count < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            used += (size_t)count;
        }
    }
    (void)close(fd);
    if (!complete) {
        return false;
    }
    data[used] = '\0';
    *size = used;
    return true;
}

static bool valid_instance(const char *instance)
{
    if (instance == NULL || instance[0] == '\0') {
        return false;
    }
    for (size_t i = 0u; i <= DNS_INSTANCE_LIMIT; ++i) {
        const char ch = instance[i];
        if (ch == '\0') {
            return true;
        }
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_')) {
            return false;
        }
    }
    return false;
}

static bool dnsmasq_paths(const char *instance, char config[DNS_PATH_LIMIT], char pid[DNS_PATH_LIMIT])
{
    const int config_length = snprintf(config, DNS_PATH_LIMIT, "/var/etc/dnsmasq.conf.%s", instance);
    const int pid_length = snprintf(pid, DNS_PATH_LIMIT, "/var/run/dnsmasq/dnsmasq.%s.pid", instance);
    return config_length > 0 && (size_t)config_length < DNS_PATH_LIMIT &&
        pid_length > 0 && (size_t)pid_length < DNS_PATH_LIMIT;
}

static bool service_waiting(const json_t *reply, const char *instance)
{
    if (!json_is_object(reply)) return false;
    if (json_object_size(reply) == 0u) return true;
    const json_t *dnsmasq = json_object_get(reply, "dnsmasq");
    if (json_object_size(reply) != 1u || !json_is_object(dnsmasq)) return false;
    if (json_object_size(dnsmasq) == 0u) return true;
    const json_t *instances = json_object_get(dnsmasq, "instances");
    if (json_object_size(dnsmasq) != 1u || !json_is_object(instances)) return false;
    if (json_object_size(instances) == 0u) return true;
    if (json_object_size(instances) != 1u) return false;

    const json_t *selected = json_object_get(instances, instance);
    if (!json_is_false(json_object_get(selected, "running")) || json_object_get(selected, "pid")) return false;
    const json_t *command = json_object_get(selected, "command");
    if (!command) return json_object_size(selected) == 1u;
    char config[DNS_PATH_LIMIT], pid[DNS_PATH_LIMIT];
    const char *const expected[] = {dnsmasq_program, "-C", config, "-k", "-x", pid};
    if (json_array_size(command) != sizeof(expected) / sizeof(expected[0]) ||
        !dnsmasq_paths(instance, config, pid)) return false;
    for (size_t i = 0u; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        const char *argument = json_string_value(json_array_get(command, i));
        if (!argument || strcmp(argument, expected[i]) != 0) return false;
    }
    return true;
}

static pid_t registered_jail(struct ianus_dns_runtime *state, const char *instance, uint64_t deadline, bool *waiting)
{
    static char timeout_option[] = "-t", timeout[] = "1", call[] = "call", service[] = "service";
    static char list[] = "list", selector[] = "{\"name\":\"dnsmasq\"}";
    char *const argv[] = {ubus_program, timeout_option, timeout, call, service, list, selector, NULL};
    const int output = own_fd(memfd_create("ianus-dns-procd", MFD_CLOEXEC));
    if (output < 0) {
        return -1;
    }
    json_t *reply = NULL;
    if (read_command(state, argv, output, deadline) && lseek(output, 0, SEEK_SET) == 0) {
        reply = json_loadfd(output, JSON_REJECT_DUPLICATES, NULL);
    }
    (void)close(output);
    const json_t *instances = json_object_get(json_object_get(reply, "dnsmasq"), "instances");
    const json_t *selected = json_object_get(instances, instance);
    const json_t *pid_value = json_object_get(selected, "pid");
    const json_int_t number = json_integer_value(pid_value);
    const bool valid = json_object_size(instances) == 1u && json_is_true(json_object_get(selected, "running")) &&
                       json_is_integer(pid_value) && number > 1 && number <= INT_MAX;
    if (waiting && !valid) *waiting = service_waiting(reply, instance);
    json_decref(reply);
    return valid ? (pid_t)number : -1;
}

static bool process_live(int handle)
{
    struct pollfd poller = {.fd = handle, .events = POLLIN};
    return poll(&poller, 1u, 0) == 0;
}

static bool process_start(int directory, uint64_t deadline, uint64_t *out)
{
    char text[1025];
    size_t length;
    if (!read_bounded(directory, "stat", text, sizeof(text) - 1u, &length, deadline)) return false;
    text[length] = '\0';
    const char *field = strrchr(text, ')');
    if (!field || field[1] != ' ') return false;
    field += 2;
    for (unsigned int number = 3u; number < 22u; ++number) {
        field = strchr(field, ' ');
        if (!field || !field[1]) return false;
        ++field;
    }
    if (*field < '0' || *field > '9') return false;
    char *end;
    errno = 0;
    const unsigned long long start = strtoull(field, &end, 10);
    if (errno != 0 || *end != ' ' || start == 0u) return false;
    *out = (uint64_t)start;
    return true;
}

static bool identify(pid_t pid, const char *program, struct service_process *process, uint64_t deadline)
{
#ifdef SYS_pidfd_open
    char path[40];
    const int length = snprintf(path, sizeof(path), "/proc/%d", (int)pid);
    if (pid <= 1 || length <= 0 || (size_t)length >= sizeof(path)) {
        return false;
    }
    struct stat opened, exists, actual, expected;
    process->directory = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
    if (process->directory < 0 || fstat(process->directory, &opened) != 0 ||
        fstatat(process->directory, "exe", &actual, 0) != 0 || stat(program, &expected) != 0 ||
        !same_inode(&actual, &expected)) {
        return false;
    }
    const long handle = syscall(SYS_pidfd_open, pid, 0u);
    if (handle < 0 || handle > INT_MAX) {
        return false;
    }
    process->handle = (int)handle;
    if (stat(path, &exists) != 0 || !same_inode(&exists, &opened) ||
        fstatat(process->directory, "exe", &actual, 0) != 0 || !same_inode(&actual, &expected) ||
        !process_start(process->directory, deadline, &process->start) || !process_live(process->handle)) {
        return false;
    }
    process->pid = pid;
    return true;
#else
    (void)pid;
    (void)program;
    (void)process;
    (void)deadline;
    return false;
#endif
}

static pid_t dnsmasq_child(const struct service_process *parent, uint64_t deadline)
{
    struct stat expected;
    if (stat(dnsmasq_program, &expected) != 0) {
        return -1;
    }
    DIR *processes = opendir("/proc");
    if (processes == NULL) {
        return -1;
    }
    pid_t child = -1;
    bool complete = false;
    /* Check only exact dnsmasq executables, without CONFIG_PROC_CHILDREN. */
    for (size_t i = 0u; i < 2048u && now_ms() < deadline; ++i) {
        errno = 0;
        const struct dirent *entry = readdir(processes);
        if (entry == NULL) {
            complete = errno == 0;
            break;
        }
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') {
            continue;
        }
        char *end;
        const long number = strtol(entry->d_name, &end, 10);
        if (*end != '\0' || number <= 1 || number > INT_MAX) {
            continue;
        }
        const int candidate = openat(dirfd(processes), entry->d_name,
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (candidate < 0) {
            continue;
        }
        struct stat actual;
        const bool dnsmasq = fstatat(candidate, "exe", &actual, 0) == 0 && same_inode(&actual, &expected);
        char status[4097];
        size_t length;
        const bool readable = dnsmasq && read_bounded(candidate, "status", status,
                                                      sizeof(status) - 1u, &length, deadline);
        (void)close(candidate);
        if (!dnsmasq) {
            continue;
        }
        const char *line = readable ? strstr(status, "\nPPid:") : NULL;
        int owner;
        if (line == NULL || sscanf(line, "\nPPid: %d", &owner) != 1) {
            break;
        }
        if (owner == (int)parent->pid) {
            if (child != -1) {
                break;
            }
            child = (pid_t)number;
        }
    }
    (void)closedir(processes);
    return complete ? child : -1;
}

/* The qualified ujail starts the dnsmasq master as PID 1 of a distinct
 * child namespace. Its kernel lifetime ends only with that worker cohort. */
static bool jailed_master(const struct service_generation *generation, uint64_t deadline)
{
    struct stat jail_ns, master_ns;
    char status[4097];
    size_t length;
    if (fstatat(generation->jail.directory, "ns/pid", &jail_ns, 0) != 0 ||
        fstatat(generation->master.directory, "ns/pid", &master_ns, 0) != 0 ||
        same_inode(&jail_ns, &master_ns) ||
        !read_bounded(generation->master.directory, "status", status, sizeof(status) - 1u, &length, deadline)) {
        return false;
    }
    (void)length;
    const char *namespace = strstr(status, "\nNSpid:");
    const char *parent = strstr(status, "\nPPid:");
    int host_pid, local_pid, parent_pid;
    char more;
    if (namespace == NULL || parent == NULL) {
        return false;
    }
    const size_t line = strcspn(namespace + 1, "\n");
    if (line >= 80u) {
        return false;
    }
    char mapping[80];
    memcpy(mapping, namespace + 1, line);
    mapping[line] = '\0';
    return sscanf(mapping, "NSpid: %d %d %c", &host_pid, &local_pid, &more) == 2 &&
           sscanf(parent, "\nPPid: %d", &parent_pid) == 1 &&
           host_pid == (int)generation->master.pid && local_pid == 1 &&
           parent_pid == (int)generation->jail.pid;
}

static bool capture_generation(struct ianus_dns_runtime *state, const char *instance,
                               struct service_generation *generation, uint64_t deadline, bool *waiting)
{
    const pid_t jail = registered_jail(state, instance, deadline, waiting);
    if (!identify(jail, "/sbin/ujail", &generation->jail, deadline)) {
        return false;
    }
    const pid_t master = dnsmasq_child(&generation->jail, deadline);
    return identify(master, dnsmasq_program, &generation->master, deadline) && jailed_master(generation, deadline) &&
           process_live(generation->jail.handle) && process_live(generation->master.handle);
}

static void close_generation(struct service_generation *generation)
{
    close_process(&generation->jail);
    close_process(&generation->master);
}

static bool await_retirement(const struct service_generation *generation, uint64_t deadline)
{
    struct pollfd polls[] = {
        {.fd = generation->jail.handle, .events = POLLIN},
        {.fd = generation->master.handle, .events = POLLIN},
    };
    while (now_ms() < deadline) {
        const int ready = poll(polls, 2u, 0);
        if (ready == 2 && (polls[0].revents & POLLHUP) != 0 && (polls[1].revents & POLLHUP) != 0) {
            return (polls[0].revents & (POLLERR | POLLNVAL)) == 0 &&
                   (polls[1].revents & (POLLERR | POLLNVAL)) == 0 && now_ms() < deadline;
        }
        if (ready < 0 && errno != EINTR) {
            return false;
        }
        delay_observation();
    }
    return false;
}

static bool protected_directory(int fd)
{
    struct stat info;
    return fd >= 0 && fstat(fd, &info) == 0 && S_ISDIR(info.st_mode) &&
           info.st_uid == 0u && (info.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* The application owns exactly this one fragment. Keep the directory closed
 * to other config sources, including links and dnsmasq's ignore-pattern cases. */
static bool sole_fragment(int directory, bool required)
{
    int duplicate = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (duplicate < 0) {
        return false;
    }
    DIR *entries = fdopendir(duplicate);
    if (entries == NULL) {
        (void)close(duplicate);
        return false;
    }
    bool found = false;
    bool valid = true;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(entries);
        if (entry == NULL) {
            valid = errno == 0;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        struct stat info;
        if (found || strcmp(entry->d_name, IANUS_DNS_RUNTIME_FRAGMENT) != 0 ||
            fstatat(directory, entry->d_name, &info, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(info.st_mode) || info.st_uid != 0u || info.st_nlink != 1u ||
            (info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            valid = false;
            break;
        }
        found = true;
    }
    (void)closedir(entries);
    return valid && (!required || found);
}

static bool exact_argv(const struct service_process *master, const char *instance,
                       char config[DNS_PATH_LIMIT], uint64_t deadline)
{
    char argv[513], expected_pid[DNS_PATH_LIMIT];
    size_t used;
    if (!dnsmasq_paths(instance, config, expected_pid) ||
        !read_bounded(master->directory, "cmdline", argv, sizeof(argv) - 1u, &used, deadline)) {
        return false;
    }
    const char *const expected[] = {dnsmasq_program, "-C", config, "-k", "-x", expected_pid};
    size_t offset = 0u;
    for (size_t i = 0u; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        const size_t length = strlen(expected[i]) + 1u;
        if (length > used - offset || memcmp(argv + offset, expected[i], length) != 0) {
            return false;
        }
        offset += length;
    }
    return offset == used;
}

static int config_directory(int root, const char *directory)
{
    /* The selected OpenWrt image aliases /var to /tmp. Keep that alias in
     * the observed filesystem root and reject all other config symlinks. */
    if (strncmp(directory, "var/", 4u) == 0) {
        char link[8];
        const ssize_t length = readlinkat(root, "var", link, sizeof(link));
        if (length < 0 && errno != EINVAL) {
            return -1;
        }
        if (length >= 0) {
            if (!((length == 4 && memcmp(link, "/tmp", 4u) == 0) ||
                  (length == 3 && memcmp(link, "tmp", 3u) == 0))) {
                return -1;
            }
            char path[DNS_PATH_LIMIT];
            const int written = snprintf(path, sizeof(path), "tmp/%s", directory + 4);
            if (written <= 0 || (size_t)written >= sizeof(path)) {
                return -1;
            }
            return config_directory(root, path);
        }
    }
    int fd = openat(root, ".", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    while (fd >= 0 && directory[0] != '\0') {
        char name[DNS_PATH_LIMIT];
        const size_t length = strcspn(directory, "/");
        if (length == 0u || length >= sizeof(name)) {
            (void)close(fd);
            return -1;
        }
        memcpy(name, directory, length);
        name[length] = '\0';
        const int next = openat(fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
        (void)close(fd);
        fd = next;
        directory += length;
        if (directory[0] == '/') {
            ++directory;
        }
    }
    return fd;
}

static bool managed_file(int root, const char *path, char *bytes, size_t limit, size_t *used,
                         uint64_t deadline)
{
    const char *slash = strrchr(path, '/');
    if (path[0] != '/' || slash == NULL || slash == path || slash[1] == '\0') {
        return false;
    }
    char directory[DNS_PATH_LIMIT];
    const size_t length = (size_t)(slash - path - 1);
    if (length >= sizeof(directory)) {
        return false;
    }
    memcpy(directory, path + 1, length);
    directory[length] = '\0';
    const int fd = config_directory(root, directory);
    if (fd < 0) {
        return false;
    }
    struct stat entry;
    const bool valid = fstatat(fd, slash + 1, &entry, AT_SYMLINK_NOFOLLOW) == 0 &&
                       S_ISREG(entry.st_mode) && entry.st_uid == 0u &&
                       (entry.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
                       read_bounded(fd, slash + 1, bytes, limit, used, deadline);
    (void)close(fd);
    return valid;
}

static bool equal_file(int directory, const char *name, const char *expected, size_t size,
                       uint64_t deadline)
{
    const int file = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (file < 0) {
        return false;
    }
    struct stat info;
    bool valid = fstat(file, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == 0u &&
                 (info.st_mode & (S_IWGRP | S_IWOTH)) == 0 && info.st_size == (off_t)size;
    char block[4096];
    size_t compared = 0u;
    while (valid && compared < size && now_ms() < deadline) {
        const size_t length = size - compared < sizeof(block) ? size - compared : sizeof(block);
        const ssize_t count = read(file, block, length);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        valid = count > 0 && memcmp(block, expected + compared, (size_t)count) == 0;
        if (valid) {
            compared += (size_t)count;
        }
    }
    valid = valid && compared == size && read(file, block, 1u) == 0 && now_ms() < deadline;
    (void)close(file);
    return valid;
}

static bool permitted_directive(const char *key, const char *value)
{
    static const char *const ordinary[] = {
        "addn-hosts", "bind-dynamic", "bind-interfaces", "bogus-priv", "cache-size", "domain",
        "domain-needed", "dns-forward-max", "edns-packet-max", "enable-ra", "enable-ubus",
        "except-interface", "expand-hosts", "group", "interface", "listen-address",
        "local-service", "local-ttl", "localise-queries", "log-dhcp", "log-facility", "log-queries",
        "max-cache-ttl", "max-port", "max-ttl", "min-cache-ttl", "min-port", "no-hosts", "no-ping",
        "no-poll", "no-negcache", "no-resolv", "no-dhcp-interface", "port", "query-port", "quiet-dhcp",
        "quiet-dhcp6", "quiet-ra", "read-ethers", "rebind-localhost-ok", "script-arp",
        "stop-dns-rebind", "user",
    };
    if (strncmp(key, "dhcp-", 5u) == 0) {
        return true;
    }
    if (strcmp(key, "server") == 0 || strcmp(key, "local") == 0) {
        /* Stock RFC6761 rules terminate within dnsmasq (e.g. /test/). */
        const size_t length = value == NULL ? 0u : strlen(value);
        return length > 2u && value[0] == '/' && value[length - 1u] == '/';
    }
    for (size_t i = 0u; i < sizeof(ordinary) / sizeof(ordinary[0]); ++i) {
        if (strcmp(key, ordinary[i]) == 0) {
            return true;
        }
    }
    return false;
}

static const char *const allowed_includes[] = {
    "/etc/dnsmasq.conf",
    "/usr/share/dnsmasq/dhcpbogushostname.conf",
    "/usr/share/dnsmasq/rfc6761.conf",
};

static bool checked_directives(char *data, size_t size, bool main, unsigned *includes)
{
    if ((size != 0u && data[size - 1u] != '\n') || memchr(data, '\0', size) != NULL) {
        return false;
    }
    size_t directories = 0u;
    size_t no_resolv = 0u;
    for (char *line = data; line != data + size;) {
        char *next = strchr(line, '\n');
        *next++ = '\0';
        for (char *ch = line; *ch != '\0'; ++ch) {
            if (*ch != '\t' && (unsigned char)*ch < 0x20u) {
                return false;
            }
        }
        line += strspn(line, " \t");
        if (*line != '\0' && *line != '#') {
            char *value = strchr(line, '=');
            if (value != NULL) {
                *value++ = '\0';
            }
            if (strcmp(line, "conf-dir") == 0) {
                if (!main || value == NULL || strcmp(value, IANUS_DNS_RUNTIME_DIRECTORY) != 0) {
                    return false;
                }
                ++directories;
            } else if (strcmp(line, "conf-file") == 0) {
                if (!main || value == NULL) {
                    return false;
                }
                size_t i = 0u;
                while (i < sizeof(allowed_includes) / sizeof(allowed_includes[0]) &&
                       strcmp(value, allowed_includes[i]) != 0) {
                    ++i;
                }
                if (i == sizeof(allowed_includes) / sizeof(allowed_includes[0]) ||
                    (*includes & (1u << i)) != 0u) {
                    return false;
                }
                *includes |= 1u << i;
            } else if (strcmp(line, "no-resolv") == 0 && value == NULL) {
                ++no_resolv;
            } else if (!permitted_directive(line, value)) {
                return false;
            }
        }
        line = next;
    }
    return !main || (directories == 1u && no_resolv == 1u);
}

static bool configuration_envelope(const struct service_process *master, const char *instance,
                                   int root, uint64_t deadline)
{
    char path[DNS_PATH_LIMIT];
    if (!exact_argv(master, instance, path, deadline)) {
        return false;
    }
    char *data = malloc(DNS_MAIN_LIMIT + 1u);
    if (data == NULL) {
        return false;
    }
    size_t used;
    unsigned includes = 0u;
    bool valid = managed_file(root, path, data, DNS_MAIN_LIMIT, &used, deadline) &&
                 checked_directives(data, used, true, &includes);
    for (size_t i = 0u; valid && i < sizeof(allowed_includes) / sizeof(allowed_includes[0]); ++i) {
        if ((includes & (1u << i)) != 0u) {
            valid = managed_file(root, allowed_includes[i], data, DNS_MAIN_LIMIT, &used, deadline) &&
                    checked_directives(data, used, false, &includes);
        }
    }
    free(data);
    return valid;
}

static bool effective_configuration(const struct service_generation *generation, const char *instance,
                                    const char *fragment, size_t size, bool installed, uint64_t deadline)
{
    const int root = openat(generation->master.directory, "root", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) {
        return false;
    }
    const int directory = config_directory(root, &IANUS_DNS_RUNTIME_DIRECTORY[1]);
    const bool checked = protected_directory(directory) && sole_fragment(directory, installed) &&
        (!installed || equal_file(directory, IANUS_DNS_RUNTIME_FRAGMENT, fragment, size, deadline)) &&
        configuration_envelope(&generation->master, instance, root, deadline) &&
        process_live(generation->jail.handle) && process_live(generation->master.handle) && now_ms() < deadline;
    if (directory >= 0) {
        (void)close(directory);
    }
    (void)close(root);
    return checked;
}

static bool write_fragment(int fd, const char *data, size_t size, uint64_t deadline)
{
    size_t offset = 0u;
    while (offset < size && now_ms() < deadline) {
        const ssize_t count = write(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += (size_t)count;
    }
    return offset == size;
}

static enum ianus_dns_runtime_result dispatch_restart(struct ianus_dns_runtime *state,
    int parent_dir, int confdir, const char *temp, uint64_t deadline, const struct service_generation *old,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    static char restart[] = "restart";
    char *const argv[] = {init_program, restart, NULL};
    if (now_ms() >= deadline) {
        return IANUS_DNS_RUNTIME_TIMEOUT;
    }
    const int sink = own_fd(open("/dev/null", O_RDWR | O_NOFOLLOW | O_CLOEXEC));
    if (sink < 0) {
        return IANUS_DNS_RUNTIME_UNAVAILABLE;
    }
    pid_t child = -1;
    enum ianus_dns_runtime_result result = IANUS_DNS_RUNTIME_REFUSED;
    const pid_t parent = getpid();
    if (permit == NULL || permit(context)) {
        if (now_ms() >= deadline) {
            result = IANUS_DNS_RUNTIME_TIMEOUT;
        } else if (!process_live(old->jail.handle) || !process_live(old->master.handle)) {
            result = IANUS_DNS_RUNTIME_REFUSED;
        } else if (renameat(parent_dir, temp, confdir, IANUS_DNS_RUNTIME_FRAGMENT) != 0) {
            result = IANUS_DNS_RUNTIME_UNAVAILABLE;
        } else {
            state->unresolved_effect = true;
            result = IANUS_DNS_RUNTIME_UNKNOWN;
            if (now_ms() < deadline) {
                child = fork();
            }
        }
        if (child == 0) {
            exec_command(parent, sink, -1, argv);
        }
        if (release != NULL) {
            release(context);
        }
    }
    (void)close(sink);
    if (child > 0 && finish_command(state, child, deadline)) {
        return IANUS_DNS_RUNTIME_APPLIED;
    }
    return result;
}

static enum ianus_dns_runtime_result restart_checked(struct ianus_dns_runtime *state, const char *instance,
    const char *fragment, size_t size, int parent_dir, int confdir, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    struct service_generation old = {
        .jail = {.directory = -1, .handle = -1}, .master = {.directory = -1, .handle = -1},
    };
    state->stage = IANUS_DNS_STAGE_SERVICE;
    if (!capture_generation(state, instance, &old, deadline, NULL) ||
        !effective_configuration(&old, instance, NULL, 0u, false, deadline)) {
        close_generation(&old);
        return now_ms() >= deadline ? IANUS_DNS_RUNTIME_TIMEOUT : IANUS_DNS_RUNTIME_UNAVAILABLE;
    }
    state->stage = IANUS_DNS_STAGE_SYNTAX;
    char temp[] = DNS_PARENT "/.dns-stage-XXXXXX";
    const int fd = mkostemp(temp, O_CLOEXEC);
    if (fd < 0) {
        close_generation(&old);
        return IANUS_DNS_RUNTIME_UNAVAILABLE;
    }
    const char *name = temp + sizeof(DNS_PARENT);
    const bool written = fchmod(fd, 0644) == 0 && write_fragment(fd, fragment, size, deadline);
    const int closed = close(fd);
    static char test[] = "--test", conf[] = "-C";
    char *const check[] = {dnsmasq_program, test, conf, temp, NULL};
    enum ianus_dns_runtime_result result = IANUS_DNS_RUNTIME_UNAVAILABLE;
    if (written && closed == 0 && read_command(state, check, -1, deadline)) {
        state->stage = IANUS_DNS_STAGE_DISPATCH;
        result = dispatch_restart(state, parent_dir, confdir, name, deadline, &old, permit, context, release);
    } else if (now_ms() >= deadline) {
        result = IANUS_DNS_RUNTIME_TIMEOUT;
    }
    if (result != IANUS_DNS_RUNTIME_APPLIED) {
        (void)unlinkat(parent_dir, name, 0);
        close_generation(&old);
        return result;
    }

    state->stage = IANUS_DNS_STAGE_RETIREMENT;
    const bool retired = await_retirement(&old, deadline);
    close_generation(&old);
    state->stage = IANUS_DNS_STAGE_READBACK;
    while (retired && state->pending_child == 0 && now_ms() < deadline) {
        struct service_generation fresh = {
            .jail = {.directory = -1, .handle = -1}, .master = {.directory = -1, .handle = -1},
        };
        const bool checked = capture_generation(state, instance, &fresh, deadline, NULL) &&
            effective_configuration(&fresh, instance, fragment, size, true, deadline);
        if (checked && now_ms() < deadline) {
            state->jail_pid = fresh.jail.pid;
            state->master_pid = fresh.master.pid;
            state->jail_start = fresh.jail.start;
            state->master_start = fresh.master.start;
            close_generation(&fresh);
            state->stage = IANUS_DNS_STAGE_COMPLETE;
            state->unresolved_effect = false;
            return IANUS_DNS_RUNTIME_APPLIED;
        }
        close_generation(&fresh);
        delay_observation();
    }
    return IANUS_DNS_RUNTIME_UNKNOWN;
}

static bool reap_command(struct ianus_dns_runtime *state)
{
    if (!state->pending_child) return true;
    const pid_t child = (pid_t)state->pending_child;
    const pid_t result = waitpid(child, NULL, WNOHANG);
    if (result != child && !(result < 0 && errno == ECHILD)) return false;
    state->pending_child = 0;
    return true;
}

enum ianus_dns_runtime_result ianus_dns_runtime_restart(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (state == NULL || !valid_instance(instance) || ((permit == NULL) != (release == NULL))) {
        return IANUS_DNS_RUNTIME_REFUSED;
    }
    if (!reap_command(state) || state->unresolved_effect) {
        return IANUS_DNS_RUNTIME_UNKNOWN;
    }
    state->stage = IANUS_DNS_STAGE_POLICY;
    struct ianus_dns_runtime_roles roles;
    size_t size;
    if (!ianus_dns_runtime_render(policy, scratch, capacity, &size, &roles)) {
        return IANUS_DNS_RUNTIME_REFUSED;
    }
    if (now_ms() >= deadline) {
        return IANUS_DNS_RUNTIME_TIMEOUT;
    }
    const int parent = open(DNS_PARENT, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    const int directory = parent < 0 ? -1 : openat(parent, DNS_DIR_NAME, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    enum ianus_dns_runtime_result result = IANUS_DNS_RUNTIME_UNAVAILABLE;
    if (protected_directory(parent) && protected_directory(directory) && sole_fragment(directory, false)) {
        result = restart_checked(state, instance, scratch, size, parent, directory, deadline, permit, context, release);
    }
    if (directory >= 0) {
        (void)close(directory);
    }
    if (parent >= 0) {
        (void)close(parent);
    }
    return result;
}

enum ianus_dns_runtime_result ianus_dns_runtime_observe(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline)
{
    if (!state || !valid_instance(instance) || state->stage != IANUS_DNS_STAGE_COMPLETE ||
        !state->jail_start || !state->master_start) return IANUS_DNS_RUNTIME_REFUSED;
    if (!reap_command(state) || state->unresolved_effect) return IANUS_DNS_RUNTIME_UNKNOWN;
    struct ianus_dns_runtime_roles roles;
    size_t size;
    if (!ianus_dns_runtime_render(policy, scratch, capacity, &size, &roles)) return IANUS_DNS_RUNTIME_REFUSED;
    struct service_generation current = {
        .jail = {.directory = -1, .handle = -1}, .master = {.directory = -1, .handle = -1},
    };
    const bool valid = capture_generation(state, instance, &current, deadline, NULL) &&
        current.jail.pid == state->jail_pid && current.master.pid == state->master_pid &&
        current.jail.start == state->jail_start && current.master.start == state->master_start &&
        effective_configuration(&current, instance, scratch, size, true, deadline);
    close_generation(&current);
    if (now_ms() >= deadline) return IANUS_DNS_RUNTIME_TIMEOUT;
    return valid ? IANUS_DNS_RUNTIME_APPLIED : IANUS_DNS_RUNTIME_UNKNOWN;
}

enum ianus_dns_runtime_result ianus_dns_runtime_vnext_observe_boot(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline)
{
    if (!state || !valid_instance(instance) || state->stage != IANUS_DNS_STAGE_NONE ||
        state->jail_pid || state->master_pid || state->jail_start || state->master_start || !policy ||
        (policy->mode != IANUS_DNS_RUNTIME_DIRECT && policy->mode != IANUS_DNS_RUNTIME_NO_UPSTREAM))
        return IANUS_DNS_RUNTIME_REFUSED;
    if (!reap_command(state) || state->unresolved_effect) return IANUS_DNS_RUNTIME_UNKNOWN;
    struct ianus_dns_runtime_roles roles;
    size_t size;
    if (!ianus_dns_runtime_render(policy, scratch, capacity, &size, &roles)) return IANUS_DNS_RUNTIME_REFUSED;
    const uint64_t now = now_ms();
    if (now == 0u || now >= deadline) return IANUS_DNS_RUNTIME_TIMEOUT;
    struct service_generation current = {
        .jail = {.directory = -1, .handle = -1}, .master = {.directory = -1, .handle = -1},
    };
    bool waiting = false;
    const bool exact = capture_generation(state, instance, &current, deadline, &waiting) &&
        effective_configuration(&current, instance, scratch, size, true, deadline);
    const struct ianus_dns_runtime witness = {
        .stage = IANUS_DNS_STAGE_COMPLETE,
        .jail_pid = current.jail.pid, .master_pid = current.master.pid,
        .jail_start = current.jail.start, .master_start = current.master.start,
    };
    close_generation(&current);
    const uint64_t finished = now_ms();
    if (finished == 0u || finished >= deadline) return IANUS_DNS_RUNTIME_TIMEOUT;
    if (state->pending_child) return IANUS_DNS_RUNTIME_UNKNOWN;
    if (waiting) return IANUS_DNS_RUNTIME_WAITING;
    if (!exact || !witness.jail_start || !witness.master_start)
        return IANUS_DNS_RUNTIME_UNKNOWN;
    *state = witness;
    return IANUS_DNS_RUNTIME_APPLIED;
}

#else

enum ianus_dns_runtime_result ianus_dns_runtime_observe(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline)
{
    (void)state;
    (void)instance;
    (void)policy;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    return IANUS_DNS_RUNTIME_UNAVAILABLE;
}

enum ianus_dns_runtime_result ianus_dns_runtime_vnext_observe_boot(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline)
{
    (void)state;
    (void)instance;
    (void)policy;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    return IANUS_DNS_RUNTIME_UNAVAILABLE;
}

enum ianus_dns_runtime_result ianus_dns_runtime_restart(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)state;
    (void)instance;
    (void)policy;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    (void)permit;
    (void)context;
    (void)release;
    return IANUS_DNS_RUNTIME_UNAVAILABLE;
}

#endif
