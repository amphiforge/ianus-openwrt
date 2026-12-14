#define _POSIX_C_SOURCE 200809L

#include "../adapters/openwrt/ianus_executor_status_vnext.h"

#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <jansson.h>

static const char manager[] =
    "{\"desired_generation\":\"7\",\"intent_revision\":\"10\",\"dns_revision\":\"2\","
    "\"overrides_revision\":\"3\",\"vpn_enabled\":true,\"registry_confirmed\":true,"
    "\"connected\":null,\"operations\":[\"manager-result\"]}";

static const char native[] =
    "{\"desired_generation\":\"7\",\"intent_revision\":\"10\",\"dns_revision\":\"2\","
    "\"overrides_revision\":\"3\",\"vpn_enabled\":true,"
    "\"active_profile\":\"00000000000000000000000000000001\",\"active_revision\":\"4\","
    "\"effective_generation\":\"7\",\"connected\":true,\"ntp_history\":{\"state\":\"unconfirmed\"},"
    "\"wan\":\"up\",\"ru_dataset\":\"ready\",\"wan_dns_confirmed\":true,"
    "\"dns_application\":\"applied\",\"dns_apply_stage\":\"complete\",\"dns_mode\":\"guarded\","
    "\"awg_application\":\"applied\",\"awg_apply_stage\":\"complete\","
    "\"recovery\":null,\"global_direct\":false,\"global_direct_history\":null,\"direct_dns_public_fallback\":true,"
    "\"operations\":[\"native-result\"],\"unexpected\":42}";

static uint64_t after_ms(uint64_t delay)
{
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u + delay;
}

struct writer {
    int fd;
    const char *data;
    size_t size;
    uint64_t deadline;
};

static void *write_frame(void *context)
{
    const struct writer *writer = context;
    assert(ianus_executor_status_vnext_write(writer->fd, writer->deadline, writer->data, writer->size));
    assert(close(writer->fd) == 0);
    return NULL;
}

static void framing(void)
{
    int channel[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, channel) == 0);
    const int buffer = 1024;
    assert(setsockopt(channel[0], SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)) == 0);
    char *body = malloc(IANUS_EXECUTOR_STATUS_VNEXT_LIMIT);
    char *readback = malloc(IANUS_EXECUTOR_STATUS_VNEXT_LIMIT);
    assert(body && readback);
    memset(body, 'x', IANUS_EXECUTOR_STATUS_VNEXT_LIMIT);
    struct writer writer = { channel[0], body, IANUS_EXECUTOR_STATUS_VNEXT_LIMIT, after_ms(5000) };
    pthread_t sender;
    assert(pthread_create(&sender, NULL, write_frame, &writer) == 0);
    size_t size = 0;
    assert(ianus_executor_status_vnext_read(channel[1], writer.deadline, readback, writer.size, &size));
    assert(size == writer.size && memcmp(body, readback, size) == 0);
    assert(pthread_join(sender, NULL) == 0);
    assert(close(channel[1]) == 0);
    free(readback);
    free(body);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, channel) == 0);
    size = 9;
    char discarded;
    assert(!ianus_executor_status_vnext_read(channel[1], after_ms(30), &discarded, 1u, &size));
    assert(size == 9u);
    const char bad_frame[] = { 0, 0, 0, 1, 'x', 'y' };
    assert(write(channel[0], bad_frame, sizeof(bad_frame)) == (ssize_t)sizeof(bad_frame));
    assert(shutdown(channel[0], SHUT_WR) == 0);
    assert(!ianus_executor_status_vnext_read(channel[1], after_ms(500), &discarded, 1u, &size));
    assert(size == 9u);
    assert(close(channel[1]) == 0);
    assert(!ianus_executor_status_vnext_write(channel[0], after_ms(500), "x", 1u));
    assert(close(channel[0]) == 0);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, channel) == 0);
    assert(ianus_executor_status_vnext_write(channel[0], after_ms(500), "x", 1u));
    char frame[5];
    assert(recv(channel[1], frame, sizeof(frame), MSG_WAITALL) == (ssize_t)sizeof(frame));
    struct pollfd endpoint = {.fd = channel[1], .events = POLLIN};
    assert(poll(&endpoint, 1, 0) == 0);
    assert(close(channel[0]) == 0);
    assert(recv(channel[1], &discarded, 1u, 0) == 0);
    assert(close(channel[1]) == 0);
}

static void composition(void)
{
    char *merged = ianus_executor_status_vnext_compose(manager, strlen(manager), native, strlen(native));
    assert(merged);
    json_t *value = json_loads(merged, 0, NULL);
    assert(json_is_true(json_object_get(value, "connected")));
    assert(json_is_true(json_object_get(value, "direct_dns_public_fallback")));
    assert(strcmp(json_string_value(json_array_get(json_object_get(value, "operations"), 0)), "manager-result") == 0);
    assert(!json_object_get(value, "unexpected"));
    json_decref(value);
    free(merged);

    char stale[sizeof(native)];
    memcpy(stale, native, sizeof(stale));
    char *intent = strstr(stale, "\"10\"");
    assert(intent);
    intent[2] = '1';
    merged = ianus_executor_status_vnext_compose(manager, strlen(manager), stale, strlen(stale));
    assert(merged && strcmp(merged, manager) == 0);
    free(merged);

    const char duplicate[] = "{\"vpn_enabled\":true,\"vpn_enabled\":false}";
    merged = ianus_executor_status_vnext_compose(manager, strlen(manager), duplicate, strlen(duplicate));
    assert(merged && strcmp(merged, manager) == 0);
    free(merged);
    assert(!ianus_executor_status_vnext_compose(duplicate, strlen(duplicate), NULL, 0));
}

int main(void)
{
    framing();
    composition();
    return 0;
}
