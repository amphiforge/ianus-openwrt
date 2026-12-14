#define _GNU_SOURCE

#include "ianus_wan_observer_vnext.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define OUTPUT_LIMIT 16384u
#define CHILD_CLEANUP_MS UINT64_C(1000)

static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L ||
        (uint64_t)now.tv_sec > (UINT64_MAX - CHILD_CLEANUP_MS - 1000u) / 1000u) return 0u;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static pid_t child_result(pid_t child, int *status)
{
    for (unsigned int attempt = 0u; attempt < 16u; ++attempt) {
        const pid_t result = waitpid(child, status, WNOHANG);
        if (result >= 0 || errno != EINTR) return result;
    }
    return -1;
}

static bool wait_result(pid_t child, int *status, uint64_t deadline)
{
    uint64_t now;
    while ((now = monotonic_ms()) != 0u && now < deadline) {
        const pid_t result = child_result(child, status);
        if (result == child) return true;
        if (result < 0) return false;
        const struct timespec pause = { .tv_nsec = 10000000 };
        (void)nanosleep(&pause, NULL);
    }
    return false;
}

static void settle_child(struct ianus_wan_observer_vnext *reader, pid_t child)
{
    int status;
    const pid_t observed = child_result(child, &status);
    if (observed == child) return;
    if (observed < 0) {
        reader->pending_child = (int)child;
        return;
    }
    (void)kill(child, SIGKILL);
    const uint64_t now = monotonic_ms();
    if (now == 0u || !wait_result(child, &status, now + CHILD_CLEANUP_MS))
        reader->pending_child = (int)child;
}

static bool read_output(int fd, char *buffer, size_t *used, uint64_t deadline)
{
    uint64_t now;
    while ((now = monotonic_ms()) != 0u && now < deadline) {
        const uint64_t remaining = deadline - now;
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        const int ready = poll(&pfd, 1u, remaining > INT_MAX ? INT_MAX : (int)remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || (pfd.revents & (POLLIN | POLLHUP)) == 0) return false;
        char extra;
        const ssize_t n = *used == OUTPUT_LIMIT ? read(fd, &extra, 1u) :
                          read(fd, buffer + *used, OUTPUT_LIMIT - *used);
        if (n == 0) return *used != 0u;
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0 || *used == OUTPUT_LIMIT) return false;
        *used += (size_t)n;
    }
    return false;
}

static bool capture_command(struct ianus_wan_observer_vnext *reader, char *const argv[],
    char *buffer, uint64_t deadline, size_t *length, int *exit_code)
{
    if (reader->pending_child != 0) {
        int status;
        const pid_t pending = (pid_t)reader->pending_child;
        if (child_result(pending, &status) != pending) return false;
        reader->pending_child = 0;
    }
    const uint64_t now = monotonic_ms();
    if (now == 0u || now >= deadline) return false;
    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC) != 0) return false;
    int sink = open("/dev/null", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    const int flags = fcntl(pipe_fds[0], F_GETFL);
    pid_t child = -1;
    if (sink > STDERR_FILENO && pipe_fds[0] > STDERR_FILENO && pipe_fds[1] > STDERR_FILENO &&
        flags >= 0 && fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK) == 0) {
        const pid_t parent = getpid();
        child = fork();
        if (child == 0) {
            char *const env[] = {"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
            if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) == 0 &&
                getppid() == parent && dup2(sink, STDIN_FILENO) >= 0 &&
                dup2(pipe_fds[1], STDOUT_FILENO) >= 0 && dup2(sink, STDERR_FILENO) >= 0)
                execve(argv[0], argv, env);
            _exit(127);
        }
    }
    if (sink >= 0) (void)close(sink);
    (void)close(pipe_fds[1]);
    size_t used = 0u;
    const bool complete = child > 0 && read_output(pipe_fds[0], buffer, &used, deadline);
    (void)close(pipe_fds[0]);
    if (child <= 0) return false;
    int status;
    if (!complete || !wait_result(child, &status, deadline)) {
        settle_child(reader, child);
        return false;
    }
    const uint64_t finished = monotonic_ms();
    if (!WIFEXITED(status) || finished == 0u || finished >= deadline) return false;
    *length = used;
    *exit_code = WEXITSTATUS(status);
    return true;
}

static json_t *read_command(struct ianus_wan_observer_vnext *reader, char *const argv[],
    char *buffer, uint64_t deadline)
{
    size_t used = 0u;
    int exit_code;
    return capture_command(reader, argv, buffer, deadline, &used, &exit_code) && exit_code == 0 ?
        json_loadb(buffer, used, JSON_REJECT_DUPLICATES, NULL) : NULL;
}

static bool ipv4(const json_t *value, uint32_t *out)
{
    const char *text = json_string_value(value);
    struct in_addr native;
    if (!text || json_string_length(value) != strlen(text) || inet_pton(AF_INET, text, &native) != 1)
        return false;
    *out = ntohl(native.s_addr);
    return true;
}

static bool ipv6(const json_t *value)
{
    const char *text = json_string_value(value);
    struct in6_addr native;
    return text && json_string_length(value) == strlen(text) && inet_pton(AF_INET6, text, &native) == 1;
}

static bool device_name(const json_t *value, char out[static IANUS_WAN_DEVICE_BYTES])
{
    const char *text = json_string_value(value);
    const size_t length = json_string_length(value);
    if (!text || length == 0u || length >= IANUS_WAN_DEVICE_BYTES || length != strlen(text)) return false;
    for (size_t i = 0u; i < length; ++i) {
        const char c = text[i];
        if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
            c != '-' && c != '_' && c != '.') return false;
    }
    memcpy(out, text, length + 1u);
    return true;
}

static bool read_dns(const json_t *resolvers, struct ianus_wan_readback_vnext *out)
{
    if (!json_is_array(resolvers)) return false;
    for (size_t i = 0u; i < json_array_size(resolvers); ++i) {
        json_t *resolver = json_array_get(resolvers, i);
        uint32_t address;
        if (ipv6(resolver)) continue;
        if (!ipv4(resolver, &address) || address == 0u || (address >> 24u) == 127u ||
            (address >> 28u) >= 14u) return false;
        bool repeated = false;
        for (size_t rank = 0u; rank < out->dns_count; ++rank) repeated |= out->dns[rank] == address;
        if (repeated) continue;
        if (out->dns_count == IANUS_WAN_DNS_LIMIT) return false;
        out->dns[out->dns_count++] = address;
    }
    return true;
}

static bool uint_field(const json_t *value, uint32_t maximum, uint32_t *out)
{
    const json_int_t number = json_integer_value(value);
    if (!json_is_integer(value) || number < 0 || (uint64_t)number > maximum) return false;
    *out = (uint32_t)number;
    return true;
}

static bool primary_address(const json_t *netifd, struct ianus_wan_readback_vnext *out)
{
    const json_t *addresses = json_object_get(netifd, "ipv4-address");
    const json_t *primary = json_array_get(addresses, 0u);
    uint32_t prefix;
    if (json_array_size(addresses) != 1u ||
        !ipv4(json_object_get(primary, "address"), &out->source_address) || out->source_address == 0u ||
        !uint_field(json_object_get(primary, "mask"), 32u, &prefix))
        return false;
    out->source_prefix = (uint8_t)prefix;
    return true;
}

static bool kernel_address(struct ianus_wan_observer_vnext *reader, char *buffer, uint64_t deadline,
    struct ianus_wan_readback_vnext *readback)
{
    char *argv[] = {"/usr/libexec/ip-full", "-j", "-4", "addr", "show", NULL};
    json_t *addresses = read_command(reader, argv, buffer, deadline);
    bool valid = json_is_array(addresses);
    bool found = false;
    for (size_t i = 0u; valid && i < json_array_size(addresses); ++i) {
        const json_t *row = json_array_get(addresses, i);
        const char *name = json_string_value(json_object_get(row, "ifname"));
        const json_t *flags = json_object_get(row, "flags");
        const json_t *items = json_object_get(row, "addr_info");
        if (!name || !json_is_array(flags) || !json_is_array(items)) {
            valid = false;
            continue;
        }
        uint32_t index;
        const bool selected = strcmp(name, readback->device) == 0 &&
            uint_field(json_object_get(row, "ifindex"), UINT32_MAX, &index) && index != 0u;
        bool up = false;
        for (size_t flag = 0u; flag < json_array_size(flags); ++flag) {
            const char *value = json_string_value(json_array_get(flags, flag));
            up |= value && strcmp(value, "UP") == 0;
        }
        for (size_t offset = 0u; valid && offset < json_array_size(items); ++offset) {
            const json_t *item = json_array_get(items, offset);
            uint32_t address, prefix;
            if (!ipv4(json_object_get(item, "local"), &address) ||
                !uint_field(json_object_get(item, "prefixlen"), 32u, &prefix)) {
                valid = false;
                continue;
            }
            for (size_t d = 0u; d < readback->dns_count; ++d)
                if (address == readback->dns[d]) readback->dns_confirmed = false;
            if (selected && up && address == readback->source_address && prefix == readback->source_prefix) {
                if (found) valid = false;
                else {
                    found = true;
                    readback->ifindex = index;
                }
            }
        }
    }
    json_decref(addresses);
    return valid && found;
}

static bool kernel_default(json_t *routes, struct ianus_wan_readback_vnext *out)
{
    if (!json_is_array(routes)) return false;
    uint32_t best_metric = UINT32_MAX;
    size_t chosen = 0u;
    bool tied = false;
    for (size_t i = 0u; i < json_array_size(routes); ++i) {
        const json_t *route = json_array_get(routes, i);
        const char *destination = json_string_value(json_object_get(route, "dst"));
        if (!destination || strcmp(destination, "default") != 0 ||
            json_object_get(route, "multipath") || json_object_get(route, "nexthops")) return false;
        uint32_t metric = 0u;
        const json_t *field = json_object_get(route, "metric");
        if (field && !uint_field(field, UINT32_MAX, &metric)) return false;
        if (chosen == 0u || metric < best_metric) {
            chosen = i + 1u;
            best_metric = metric;
            tied = false;
        } else if (metric == best_metric) {
            tied = true;
        }
    }
    const json_t *preferred = chosen == 0u || tied ? NULL : json_array_get(routes, chosen - 1u);
    char device[IANUS_WAN_DEVICE_BYTES];
    if (!device_name(json_object_get(preferred, "dev"), device) || strcmp(device, out->device) != 0)
        return false;
    uint32_t source;
    const json_t *prefsrc = json_object_get(preferred, "prefsrc");
    if (prefsrc && (!ipv4(prefsrc, &source) || source != out->source_address)) return false;
    const json_t *gateway = json_object_get(preferred, "gateway");
    return gateway == NULL || ipv4(gateway, &out->gateway);
}

void ianus_wan_observer_vnext_read(struct ianus_wan_observer_vnext *reader, uint64_t deadline,
    struct ianus_wan_readback_vnext *out)
{
    if (!out) return;
    struct ianus_wan_readback_vnext result = {0};
    char *buffer = reader == NULL ? NULL : malloc(OUTPUT_LIMIT);
    if (buffer != NULL) {
        char *ubus[] = {"/bin/ubus", "-t", "1", "call", "network.interface.wan", "status", NULL};
        json_t *netifd = read_command(reader, ubus, buffer, deadline);
        const json_t *up = json_object_get(netifd, "up");
        if (json_is_false(up)) result.sample = IANUS_WAN_SAMPLE_DOWN;
        else if (json_is_true(up) && device_name(json_object_get(netifd, "l3_device"), result.device) &&
                 primary_address(netifd, &result)) {
            result.dns_confirmed = read_dns(json_object_get(netifd, "dns-server"), &result);
            char *ip[] = {"/usr/libexec/ip-full", "-j", "-4", "route", "show", "table", "main", "default", NULL};
            json_t *routes = read_command(reader, ip, buffer, deadline);
            if (kernel_default(routes, &result) && kernel_address(reader, buffer, deadline, &result)) {
                result.sample = IANUS_WAN_SAMPLE_UP;
                if (!result.dns_confirmed) {
                    result.dns_count = 0u;
                    memset(result.dns, 0, sizeof(result.dns));
                }
            }
            json_decref(routes);
        }
        json_decref(netifd);
        free(buffer);
    }
    result.observed_ms = monotonic_ms();
    if (result.sample == IANUS_WAN_SAMPLE_UNCONFIRMED || result.observed_ms == 0u || result.observed_ms >= deadline)
        result = (struct ianus_wan_readback_vnext){ .observed_ms = result.observed_ms };
    *out = result;
}

bool ianus_lan_observer_vnext_read(struct ianus_wan_observer_vnext *reader, uint64_t deadline,
    struct ianus_wan_readback_vnext *out)
{
    if (!reader || !out) return false;
    char *buffer = malloc(OUTPUT_LIMIT);
    if (!buffer) return false;
    char *ubus[] = {"/bin/ubus", "-t", "1", "call", "network.interface.lan", "status", NULL};
    json_t *netifd = read_command(reader, ubus, buffer, deadline);
    struct ianus_wan_readback_vnext result = {0};
    const bool verified = json_is_true(json_object_get(netifd, "up")) &&
        device_name(json_object_get(netifd, "l3_device"), result.device) &&
        primary_address(netifd, &result) && kernel_address(reader, buffer, deadline, &result);
    free(buffer);
    json_decref(netifd);
    result.observed_ms = monotonic_ms();
    if (!verified || result.observed_ms == 0u || result.observed_ms >= deadline) return false;
    result.sample = IANUS_WAN_SAMPLE_UP;
    *out = result;
    return true;
}

static bool safe_hostname(const char *hostname)
{
    if (!hostname) return false;
    const size_t length = strnlen(hostname, 254u);
    if (length == 0u || length >= 254u) return false;
    size_t label = 0u;
    for (size_t i = 0u; i < length; ++i) {
        const char c = hostname[i];
        if (c == '.') {
            if (label == 0u || hostname[i - 1u] == '-') return false;
            label = 0u;
        } else {
            const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            if ((!alnum && (c != '-' || label == 0u)) || ++label > 63u) return false;
        }
    }
    return label != 0u && hostname[length - 1u] != '-';
}

static bool resolve_ipv4(struct ianus_wan_observer_vnext *reader, const char *hostname,
    uint32_t expected_address, bool prefer, uint64_t deadline, uint32_t *address)
{
    if (!reader || !address || !safe_hostname(hostname)) return false;
    const struct in_addr native = { .s_addr = htonl(expected_address) };
    char expected[INET_ADDRSTRLEN];
    if (expected_address && !inet_ntop(AF_INET, &native, expected, sizeof(expected))) return false;
    char *buffer = malloc(OUTPUT_LIMIT);
    if (!buffer) return false;
    char host[254];
    memcpy(host, hostname, strlen(hostname) + 1u);
    char *argv[] = {"/proc/self/exe", prefer && expected_address ? "--resolve-ipv4-prefer" : "--resolve-ipv4",
        host, expected_address ? expected : NULL, NULL};
    json_t *response = read_command(reader, argv, buffer, deadline);
    free(buffer);
    uint32_t result;
    const bool verified = ipv4(json_object_get(response, "address"), &result) && result != 0u &&
        (prefer || !expected_address || expected_address == result) &&
        (result >> 24u) != 127u && (result >> 28u) < 14u;
    json_decref(response);
    if (!verified) return false;
    *address = result;
    return true;
}

bool ianus_native_resolve_ipv4(struct ianus_wan_observer_vnext *reader, const char *hostname,
    uint32_t required, uint64_t deadline, uint32_t *address)
{
    return resolve_ipv4(reader, hostname, required, false, deadline, address);
}

bool ianus_native_prefer_ipv4(struct ianus_wan_observer_vnext *reader, const char *hostname,
    uint32_t preferred, uint64_t deadline, uint32_t *address)
{
    return resolve_ipv4(reader, hostname, preferred, true, deadline, address);
}

static int resolver_entry(const char *hostname, const char *requested, bool prefer)
{
    if (!safe_hostname(hostname)) return 2;
    struct in_addr expected = {0};
    if (requested && (inet_pton(AF_INET, requested, &expected) != 1 || !expected.s_addr))
        return 2;
    char qualified[255];
    const size_t length = strlen(hostname);
    memcpy(qualified, hostname, length);
    qualified[length] = '.';
    qualified[length + 1u] = '\0';
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
    struct addrinfo *addresses = NULL;
    if (getaddrinfo(qualified, NULL, &hints, &addresses) != 0) return 1;
    struct in_addr selected = {0};
    for (const struct addrinfo *item = addresses; item; item = item->ai_next) {
        if (item->ai_family != AF_INET || item->ai_addrlen < sizeof(struct sockaddr_in)) continue;
        const struct sockaddr_in *native = (const struct sockaddr_in *)(const void *)item->ai_addr;
        const uint32_t address = ntohl(native->sin_addr.s_addr);
        if (address == 0u || (address >> 24u) == 127u || (address >> 28u) >= 14u) continue;
        if (native->sin_addr.s_addr == expected.s_addr || !requested) {
            selected = native->sin_addr;
            break;
        }
        if (prefer && !selected.s_addr) selected = native->sin_addr;
    }
    freeaddrinfo(addresses);
    char text[INET_ADDRSTRLEN];
    return selected.s_addr && inet_ntop(AF_INET, &selected, text, sizeof(text)) &&
        printf("{\"address\":\"%s\"}\n", text) > 0 && fflush(stdout) == 0 ? 0 : 1;
}

int ianus_native_resolver_entry(const char *hostname, const char *required)
{
    return resolver_entry(hostname, required, false);
}

int ianus_native_resolver_prefer_entry(const char *hostname, const char *preferred)
{
    return preferred ? resolver_entry(hostname, preferred, true) : 2;
}

static bool expected_reply(const char *actual, size_t length, const char *expected)
{
    return length == strlen(expected) && memcmp(actual, expected, length) == 0;
}

static enum ianus_ipv4_input_vnext ru_command(struct ianus_wan_observer_vnext *reader, uint64_t deadline,
    char *verb, const char *success)
{
    if (!reader) return IANUS_IPV4_INPUT_UNCONFIRMED;
    char *buffer = malloc(OUTPUT_LIMIT);
    if (!buffer) return IANUS_IPV4_INPUT_UNCONFIRMED;
    char *argv[] = {"/usr/libexec/ianus-vnext/ru-dataset", verb, NULL};
    size_t length;
    int exit_code;
    enum ianus_ipv4_input_vnext result = IANUS_IPV4_INPUT_UNCONFIRMED;
    if (capture_command(reader, argv, buffer, deadline, &length, &exit_code)) {
        if (exit_code == 0 && expected_reply(buffer, length, success))
            result = IANUS_IPV4_INPUT_CONFIRMED;
        else if (exit_code == 1 &&
            (expected_reply(buffer, length, "I_N5_RU unavailable manifest\n") ||
             expected_reply(buffer, length, "I_N5_RU unavailable dataset\n")))
            result = IANUS_IPV4_INPUT_REFUSED;
    }
    free(buffer);
    return result;
}

enum ianus_ipv4_input_vnext ianus_native_load_ru(struct ianus_wan_observer_vnext *reader, uint64_t deadline)
{
    return ru_command(reader, deadline, "load", "I_N5_RU ready\n");
}

enum ianus_ipv4_input_vnext ianus_native_verify_ru(struct ianus_wan_observer_vnext *reader, uint64_t deadline)
{
    return ru_command(reader, deadline, "verify", "I_N5_RU verified\n");
}
