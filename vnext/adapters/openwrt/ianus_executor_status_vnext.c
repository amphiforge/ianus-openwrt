#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "ianus_executor_status_vnext.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include <jansson.h>

static int remaining_ms(uint64_t deadline)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0) return 0;
    const uint64_t milliseconds = (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
    if (milliseconds >= deadline) return 0;
    const uint64_t remaining = deadline - milliseconds;
    return remaining > INT_MAX ? INT_MAX : (int)remaining;
}

static bool wait_ready(int fd, short events, uint64_t deadline)
{
    struct pollfd endpoint = { .fd = fd, .events = events };
    for (;;) {
        const int remaining = remaining_ms(deadline);
        if (remaining == 0) return false;
        const int result = poll(&endpoint, 1, remaining);
        if (result > 0) return (endpoint.revents & (events | POLLHUP)) != 0;
        if (result < 0 && errno != EINTR) return false;
    }
}

static ssize_t transfer(int fd, uint64_t deadline, const void *source, void *destination, size_t size)
{
    while (remaining_ms(deadline) != 0) {
        const ssize_t count = source ? send(fd, source, size, MSG_DONTWAIT | MSG_NOSIGNAL) :
            recv(fd, destination, size, MSG_DONTWAIT);
        if (count >= 0) return count;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) break;
        if (!wait_ready(fd, source ? POLLOUT : POLLIN, deadline)) break;
    }
    return -1;
}

bool ianus_executor_status_vnext_write(int fd, uint64_t deadline, const char *payload, size_t size)
{
    if (fd < 0 || !payload || size == 0 || size > IANUS_EXECUTOR_STATUS_VNEXT_LIMIT) return false;
    const unsigned char header[] = {
        (unsigned char)(size >> 24), (unsigned char)(size >> 16), (unsigned char)(size >> 8), (unsigned char)size,
    };
    for (size_t offset = 0; offset < sizeof(header);) {
        const ssize_t count = transfer(fd, deadline, header + offset, NULL, sizeof(header) - offset);
        if (count <= 0) return false;
        offset += (size_t)count;
    }
    for (size_t offset = 0; offset < size;) {
        const ssize_t count = transfer(fd, deadline, payload + offset, NULL, size - offset);
        if (count <= 0) return false;
        offset += (size_t)count;
    }
    return remaining_ms(deadline) != 0;
}

static bool read_exact(int fd, uint64_t deadline, void *buffer, size_t size)
{
    unsigned char *bytes = buffer;
    for (size_t offset = 0; offset < size;) {
        const ssize_t count = transfer(fd, deadline, NULL, bytes + offset, size - offset);
        if (count <= 0) return false;
        offset += (size_t)count;
    }
    return true;
}

bool ianus_executor_status_vnext_read(int fd, uint64_t deadline, char *payload, size_t capacity, size_t *size)
{
    unsigned char header[4];
    if (fd < 0 || !payload || !size || !read_exact(fd, deadline, header, sizeof(header))) return false;
    const size_t length = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) |
        ((uint32_t)header[2] << 8) | header[3];
    char extra;
    if (length == 0 || length > IANUS_EXECUTOR_STATUS_VNEXT_LIMIT || length > capacity ||
        !read_exact(fd, deadline, payload, length) || transfer(fd, deadline, NULL, &extra, 1u) != 0 ||
        remaining_ms(deadline) == 0) return false;
    *size = length;
    return true;
}

static bool decimal_revision(const json_t *value)
{
    const char *digits = json_string_value(value);
    const size_t length = json_string_length(value);
    if (!digits || length == 0 || length > 20u || (length > 1u && digits[0] == '0') ||
        (length == 20u && memcmp(digits, "18446744073709551615", 20u) > 0)) return false;
    for (size_t i = 0; i < length; ++i)
        if (digits[i] < '0' || digits[i] > '9') return false;
    return true;
}

static bool profile_id(const json_t *value)
{
    const char *id = json_string_value(value);
    if (!id || json_string_length(value) != 32u) return false;
    for (size_t i = 0; i < 32u; ++i)
        if ((id[i] < '0' || id[i] > '9') && (id[i] < 'a' || id[i] > 'f')) return false;
    return true;
}

static bool exact_string(const json_t *value, const char *expected)
{
    const char *string = json_string_value(value);
    const size_t length = strlen(expected);
    return string && json_string_length(value) == length && memcmp(string, expected, length) == 0;
}

static bool ntp_history(const json_t *value)
{
    const json_t *state = json_object_get(value, "state");
    if (json_object_size(value) == 1u) return exact_string(state, "unconfirmed");
    const json_t *seconds = json_object_get(value, "wall_seconds");
    const json_t *nanoseconds = json_object_get(value, "wall_nanoseconds");
    const json_t *source = json_object_get(value, "source");
    return json_object_size(value) == 4u && exact_string(state, "confirmed") &&
        json_is_integer(seconds) && json_is_integer(nanoseconds) &&
        json_integer_value(nanoseconds) >= 0 && json_integer_value(nanoseconds) < 1000000000 &&
        (exact_string(source, "step") || exact_string(source, "correction"));
}

static bool recovery(const json_t *value)
{
    if (json_is_null(value)) return true;
    const json_t *phase = json_object_get(value, "phase");
    const json_t *target = json_object_get(value, "target_profile");
    return json_object_size(value) == 6u &&
        (exact_string(phase, "retry") || exact_string(phase, "reserve") || exact_string(phase, "settled")) &&
        profile_id(json_object_get(value, "preferred_profile")) &&
        (json_is_null(target) || profile_id(target)) &&
        json_is_integer(json_object_get(value, "attempt")) &&
        json_is_integer(json_object_get(value, "limit")) &&
        json_is_string(json_object_get(value, "outcome"));
}

static bool direct_history(const json_t *value)
{
    if (json_is_null(value)) return true;
    const json_t *returned = json_object_get(value, "returned_ms");
    const json_t *profile = json_object_get(value, "profile");
    return json_object_size(value) == 3u && decimal_revision(json_object_get(value, "started_ms")) &&
        ((json_is_null(returned) && json_is_null(profile)) || (decimal_revision(returned) && profile_id(profile)));
}

static bool nullable_profile(const json_t *value)
{
    return json_is_null(value) || profile_id(value);
}

static bool nullable_revision(const json_t *value)
{
    return json_is_null(value) || decimal_revision(value);
}

static bool confirmed_or_null(const json_t *value)
{
    return json_is_null(value) || json_is_true(value);
}

static bool dns_mode(const json_t *value)
{
    return json_is_null(value) || exact_string(value, "direct") || exact_string(value, "guarded") ||
        exact_string(value, "no-upstream") || exact_string(value, "recovery");
}

static const struct {
    const char *key;
    bool (*valid)(const json_t *value);
} runtime_fields[] = {
    { "active_profile", nullable_profile },
    { "active_revision", nullable_revision },
    { "effective_generation", nullable_revision },
    { "connected", confirmed_or_null },
    { "ntp_history", ntp_history },
    { "wan", NULL },
    { "ru_dataset", NULL },
    { "wan_dns_confirmed", NULL },
    { "dns_application", NULL },
    { "dns_apply_stage", NULL },
    { "dns_mode", dns_mode },
    { "awg_application", NULL },
    { "awg_apply_stage", NULL },
    { "recovery", recovery },
    { "global_direct", NULL },
    { "global_direct_history", direct_history },
};

static bool runtime_valid(const json_t *snapshot)
{
    for (size_t i = 0; i < sizeof(runtime_fields) / sizeof(runtime_fields[0]); ++i) {
        const char *key = runtime_fields[i].key;
        const json_t *value = json_object_get(snapshot, key);
        if (runtime_fields[i].valid) {
            if (!runtime_fields[i].valid(value)) return false;
        } else if (strcmp(key, "wan_dns_confirmed") == 0 || strcmp(key, "global_direct") == 0) {
            if (!json_is_boolean(value)) return false;
        } else if (!json_is_string(value)) {
            return false;
        }
    }
    return true;
}

static bool matching_scope(const json_t *manager, const json_t *native)
{
    static const char *const revisions[] = {
        "desired_generation", "intent_revision", "dns_revision", "overrides_revision",
    };
    for (size_t i = 0; i < sizeof(revisions) / sizeof(revisions[0]); ++i) {
        const json_t *value = json_object_get(manager, revisions[i]);
        if (!decimal_revision(value) || !json_equal(value, json_object_get(native, revisions[i]))) return false;
    }
    const json_t *enabled = json_object_get(manager, "vpn_enabled");
    return json_is_boolean(enabled) && json_equal(enabled, json_object_get(native, "vpn_enabled")) &&
        json_is_true(json_object_get(manager, "registry_confirmed"));
}

static json_t *decode(const char *bytes, size_t size)
{
    if (!bytes || size == 0 || size > IANUS_EXECUTOR_STATUS_VNEXT_LIMIT) return NULL;
    json_t *value = json_loadb(bytes, size, JSON_REJECT_DUPLICATES, NULL);
    if (json_is_object(value)) return value;
    json_decref(value);
    return NULL;
}

static char *base_copy(const char *manager, size_t manager_size)
{
    char *copy = malloc(manager_size + 1u);
    if (copy) {
        memcpy(copy, manager, manager_size);
        copy[manager_size] = '\0';
    }
    return copy;
}

char *ianus_executor_status_vnext_compose(const char *manager, size_t manager_size,
    const char *native, size_t native_size)
{
    json_t *base = decode(manager, manager_size);
    if (!base) return NULL;
    json_t *projection = decode(native, native_size);
    char *composed = NULL;
    if (projection && matching_scope(base, projection) && runtime_valid(projection)) {
        bool merged = true;
        for (size_t i = 0; i < sizeof(runtime_fields) / sizeof(runtime_fields[0]); ++i) {
            const char *key = runtime_fields[i].key;
            if (json_object_set(base, key, json_object_get(projection, key)) != 0) {
                merged = false;
                break;
            }
        }
        json_t *reboot = json_object_get(projection, "executor_reboot_required");
        if (merged && reboot)
            merged = json_is_boolean(reboot) && json_object_set(base, "executor_reboot_required", reboot) == 0;
        json_t *public_fallback = json_object_get(projection, "direct_dns_public_fallback");
        if (merged && public_fallback)
            merged = json_is_boolean(public_fallback) &&
                json_object_set(base, "direct_dns_public_fallback", public_fallback) == 0;
        if (merged) composed = json_dumps(base, JSON_COMPACT | JSON_ENSURE_ASCII);
        if (composed && strlen(composed) > IANUS_EXECUTOR_STATUS_VNEXT_LIMIT) {
            free(composed);
            composed = NULL;
        }
    }
    json_decref(projection);
    json_decref(base);
    return composed ? composed : base_copy(manager, manager_size);
}
