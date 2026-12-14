#define _POSIX_C_SOURCE 200809L
#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "ianus_capture_vnext.h"
#include "ianus_registry_metadata_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define OWNER_SOCKET "/tmp/ianus-vnext/controller.sock"
#define READ_BUDGET_MS INT64_C(5000)
#define REPLY_BUDGET_MS INT64_C(10000)
#define IMPORT_REPLY_BUDGET_MS INT64_C(25000)
#define OUTPUT_BUDGET_MS INT64_C(750)
#define EVENTS_BUDGET_MS INT64_C(1500)
#define RESULT_CAP 131072U
#define EVENTS_RESULT_CAP 8192U
#define CONTROL_CAP 16384U

static int64_t monotonic_ms(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    return (int64_t)now.tv_sec * 1000 + (int64_t)now.tv_nsec / 1000000;
}

static bool set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);

    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool wait_io(int fd, short event, int64_t deadline)
{
    struct pollfd pfd = { .fd = fd, .events = event };

    for (;;) {
        int64_t now = monotonic_ms();
        if (now < 0 || now >= deadline)
            return false;

        int ready = poll(&pfd, 1, (int)(deadline - now));
        if (ready > 0)
            return (pfd.revents & (event | POLLHUP | POLLERR)) != 0;
        if (ready == 0 || errno != EINTR)
            return false;
    }
}

static ssize_t read_until(int fd, void *buffer, size_t length, int64_t deadline)
{
    while (wait_io(fd, POLLIN, deadline)) {
        ssize_t got = read(fd, buffer, length);
        if (got >= 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK))
            return got;
    }
    return -1;
}

static bool write_until(int fd, const void *data, size_t length, int64_t deadline)
{
    const char *bytes = data;

    while (length > 0 && wait_io(fd, POLLOUT, deadline)) {
        ssize_t sent = write(fd, bytes, length);
        if (sent > 0) {
            bytes += sent;
            length -= (size_t)sent;
        } else if (sent == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
            break;
        }
    }
    return length == 0;
}

static bool lower_hex_id(const char *text)
{
    if (strlen(text) != 32U)
        return false;
    return strspn(text, "0123456789abcdef") == 32U;
}

static bool events_verb(const char *verb)
{
    if (strcmp(verb, "EVENTS") == 0)
        return true;
    if (strncmp(verb, "EVENTS/", 7U) != 0)
        return false;
    const char *cursor = verb + 7;
    size_t digits = strspn(cursor, "0123456789");
    return digits > 0U && digits <= 20U && cursor[0] != '0' && cursor[digits] == '\0' &&
        (digits < 20U || strcmp(cursor, "18446744073709551615") <= 0);
}

static bool request_length(const char *verb, const char *text, bool events, size_t *length)
{
    const char *const controls[] = {
        "RENAME", "REORDER", "DELETE", "OFF", "ENABLE", "CONNECT",
    };
    size_t cap = 0;
    size_t value = 0;

    if (events || strcmp(verb, "STATUS") == 0 ||
        (strncmp(verb, "RESULT/", 7) == 0 && lower_hex_id(verb + 7))) {
        if (strcmp(text, "0") != 0)
            return false;
        *length = 0;
        return true;
    }
    const bool upload = strcmp(verb, "IMPORT") == 0;
    if (upload)
        cap = 2U + IANUS_METADATA_NAME_LIMIT + IANUS_CAPTURE_LIMIT;
    else if (strcmp(verb, "DNS") == 0)
        cap = 1048576U;
    else if (strcmp(verb, "OVERRIDES") == 0)
        cap = 131072U;
    else {
        for (size_t i = 0; i < sizeof(controls) / sizeof(controls[0]); i++) {
            if (strcmp(verb, controls[i]) == 0) {
                cap = CONTROL_CAP;
                break;
            }
        }
    }
    if (cap == 0 || text[0] < '1' || text[0] > '9')
        return false;
    for (const char *digit = text; *digit != '\0'; digit++) {
        if (*digit < '0' || *digit > '9' || value > (cap - (size_t)(*digit - '0')) / 10U)
            return false;
        value = value * 10U + (size_t)(*digit - '0');
    }
    if (upload && value < 4U)
        return false;
    *length = value;
    return true;
}

static int open_owner(int64_t deadline)
{
    const struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = OWNER_SOCKET };
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int error = 0;
    socklen_t error_length = (socklen_t)sizeof(error);

    if (fd < 0)
        return -1;
    if (!set_nonblocking(fd) || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
        goto failure;
    if (connect(fd, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) < 0 &&
        (errno != EINPROGRESS || !wait_io(fd, POLLOUT, deadline) ||
         getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_length) < 0 || error != 0))
        goto failure;
#if defined(__linux__)
    struct ucred peer;
    socklen_t peer_length = (socklen_t)sizeof(peer);

    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_length) < 0 ||
        peer_length != sizeof(peer) || peer.uid != 0)
        goto failure;
#endif
    return fd;

failure:
    close(fd);
    return -1;
}

static bool read_status(int fd, char status[4], int64_t deadline)
{
    size_t done = 0;

    while (done < 4U) {
        ssize_t got = read_until(fd, status + done, 4U - done, deadline);
        if (got <= 0)
            return false;
        done += (size_t)got;
    }
    return status[0] >= '1' && status[0] <= '5' &&
           status[1] >= '0' && status[1] <= '9' &&
           status[2] >= '0' && status[2] <= '9' && status[3] == '\n';
}

static bool forward_body(int owner, size_t length, int64_t deadline, bool upload)
{
    char buffer[4096];

    if (!set_nonblocking(STDIN_FILENO))
        return false;
    while (length > 0) {
        size_t chunk = length < sizeof(buffer) ? length : sizeof(buffer);
        ssize_t got = read_until(STDIN_FILENO, buffer, chunk, deadline);
        if (got <= 0 || !write_until(owner, buffer, (size_t)got, deadline))
            break;
        length -= (size_t)got;
    }
    if (upload) {
        volatile char *clear = buffer;
        for (size_t i = 0; i < sizeof(buffer); ++i)
            clear[i] = '\0';
    }
    return length == 0;
}

static size_t read_result(int owner, char *buffer, size_t cap, int64_t deadline)
{
    size_t length = 0;

    while (length < cap) {
        ssize_t got = read_until(owner, buffer + length, cap - length, deadline);
        if (got <= 0)
            return 0;
        const char *end = memchr(buffer + length, '\n', (size_t)got);
        length += (size_t)got;
        if (end != NULL) {
            if (end != buffer + length - 1U || length < 3U ||
                memchr(buffer, '\0', length) != NULL || memchr(buffer, '\r', length) != NULL ||
                buffer[0] != '{' || buffer[length - 2U] != '}')
                return 0;
            return length;
        }
    }
    return 0;
}

static int reply(const char status[4], const char *body, size_t length, int64_t overall_deadline)
{
    int64_t now = monotonic_ms();

    if (now < 0)
        return EXIT_FAILURE;
    int64_t deadline = now + OUTPUT_BUDGET_MS;
    if (overall_deadline != 0 && overall_deadline < deadline)
        deadline = overall_deadline;
    if (!write_until(STDOUT_FILENO, status, 4U, deadline) ||
        !write_until(STDOUT_FILENO, body, length, deadline))
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}

static int error_reply(const char status[4], const char *body, int64_t overall_deadline)
{
    return reply(status, body, strlen(body), overall_deadline);
}

int main(int argc, char **argv)
{
    char header[64];
    char status[4];
    char *result = NULL;
    size_t length;
    size_t result_length;
    int owner = -1;
    bool body_sent = false;
    int64_t now = monotonic_ms();

    if (now < 0 || !set_nonblocking(STDOUT_FILENO) || signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        return EXIT_FAILURE;
    if (argc != 3)
        return error_reply("400\n", "{\"error\":\"INVALID_REQUEST\"}\n", 0);

    const bool events = events_verb(argv[1]);
    const int64_t events_deadline = events ? now + EVENTS_BUDGET_MS : 0;
    if (!request_length(argv[1], argv[2], events, &length))
        return error_reply("400\n", "{\"error\":\"INVALID_REQUEST\"}\n", events_deadline);
    const bool upload = strcmp(argv[1], "IMPORT") == 0;
    int64_t deadline = events ? events_deadline : now + READ_BUDGET_MS;
    int header_length = snprintf(header, sizeof(header), "I3 %s %zu\n", argv[1], length);
    if (header_length <= 0 || (size_t)header_length >= sizeof(header))
        return EXIT_FAILURE;
    owner = open_owner(deadline);
    if (owner < 0)
        return error_reply("503\n", "{\"error\":\"UNAVAILABLE\"}\n", events_deadline);
    if (!write_until(owner, header, (size_t)header_length, deadline) ||
        !read_status(owner, status, deadline))
        goto unknown;
    if (memcmp(status, "100\n", 4U) == 0) {
        if (length == 0 || !forward_body(owner, length, deadline, upload)) {
            close(owner);
            return error_reply("400\n", "{\"error\":\"INCOMPLETE_BODY\"}\n", events_deadline);
        }
        body_sent = true;
        if (upload && shutdown(owner, SHUT_WR) < 0)
            goto unknown;
        now = monotonic_ms();
        if (now < 0)
            goto unknown;
        deadline = now + (upload ? IMPORT_REPLY_BUDGET_MS : REPLY_BUDGET_MS);
        if (!read_status(owner, status, deadline))
            goto unknown;
    }
    if (status[0] == '1')
        goto unknown;
    const size_t result_cap = events ? EVENTS_RESULT_CAP : RESULT_CAP + 1U;
    result = malloc(result_cap);
    if (result == NULL)
        goto unknown;
    result_length = read_result(owner, result, result_cap, deadline);
    if (result_length == 0)
        goto unknown;
    close(owner);
    int outcome = reply(status, result, result_length, events_deadline);
    free(result);
    return outcome;

unknown:
    close(owner);
    free(result);
    if (body_sent)
        return error_reply("504\n", "{\"error\":\"UNKNOWN\"}\n", events_deadline);
    return error_reply("503\n", "{\"error\":\"RESULT_UNAVAILABLE\"}\n", events_deadline);
}
