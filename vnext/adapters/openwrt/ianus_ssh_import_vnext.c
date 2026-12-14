#define _GNU_SOURCE

#include "ianus_capture_vnext.h"
#include "ianus_command_codec_vnext.h"
#include "ianus_command_service_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define SOCKET_NAME "controller.sock"
#define RESPONSE_LIMIT 131072u
#define CONNECT_MS 1500u
#define INPUT_MS 3000u
#define REPLY_MS 25000u
#define STAGE_MS 20000u
#define OUTPUT_MS 1500u

static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L || (uint64_t)now.tv_sec > (UINT64_MAX - 1000u) / 1000u) {
        return UINT64_MAX;
    }
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static uint64_t deadline_after(uint64_t interval_ms)
{
    const uint64_t now = monotonic_ms();
    return now <= UINT64_MAX - interval_ms ? now + interval_ms : 0u;
}

static bool wait_fd(int fd, short events, uint64_t deadline)
{
    for (uint64_t now = monotonic_ms(); now < deadline; now = monotonic_ms()) {
        struct pollfd descriptor = { .fd = fd, .events = events };
        const int ready = poll(&descriptor, 1, (int)(deadline - now));
        if (ready > 0) {
            return (descriptor.revents & (events | POLLHUP | POLLERR)) != 0;
        }
        if (ready == 0 || errno != EINTR) {
            return false;
        }
    }
    return false;
}

static bool transient_error(void)
{
    return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

static bool transfer(int fd, void *buffer, size_t size, bool output, uint64_t deadline)
{
    uint8_t *bytes = buffer;
    size_t used = 0u;
    while (used < size && wait_fd(fd, output ? POLLOUT : POLLIN, deadline)) {
        const ssize_t got = output ? write(fd, bytes + used, size - used) :
                                     read(fd, bytes + used, size - used);
        if (got > 0) {
            used += (size_t)got;
        } else if (got == 0 || !transient_error()) {
            return false;
        }
    }
    return used == size;
}

static bool stdin_eof(uint64_t deadline)
{
    uint8_t byte;
    while (wait_fd(STDIN_FILENO, POLLIN, deadline)) {
        const ssize_t got = read(STDIN_FILENO, &byte, sizeof(byte));
        if (got >= 0) {
            return got == 0;
        }
        if (!transient_error()) {
            return false;
        }
    }
    return false;
}

static bool nonblocking(int fd)
{
    const int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool size_argument(const char *text, size_t limit, size_t *length)
{
    size_t result = 0u;
    if (*text < '1' || *text > '9') {
        return false;
    }
    for (; *text != '\0'; ++text) {
        if (*text < '0' || *text > '9') {
            return false;
        }
        const size_t digit = (size_t)(*text - '0');
        if (result > (limit - digit) / 10u) {
            return false;
        }
        result = result * 10u + digit;
    }
    *length = result;
    return true;
}

static bool status_id(const char *text)
{
    const size_t length = strlen(text);
    if (length != IANUS_COMMAND_ID_LENGTH) {
        return false;
    }
    for (size_t i = 0u; i < length; ++i) {
        if ((text[i] < '0' || text[i] > '9') && (text[i] < 'a' || text[i] > 'f')) {
            return false;
        }
    }
    return true;
}

static int private_dir(int parent, const char *leaf)
{
    const int fd = openat(parent, leaf, DIR_FLAGS);
    struct stat info;
    if (fd >= 0 && (fstat(fd, &info) != 0 || info.st_uid != 0 ||
                   (info.st_mode & (mode_t)07777) != 0700)) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int run_directory(void)
{
    const int tmp = open("/tmp", DIR_FLAGS);
    if (tmp < 0) {
        return -1;
    }
    const int run = private_dir(tmp, "ianus-vnext");
    (void)close(tmp);
    return run;
}

static int controller_socket(int run, uint64_t deadline)
{
    struct stat info;
    if (fstatat(run, SOCKET_NAME, &info, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISSOCK(info.st_mode) ||
        info.st_uid != 0 || (info.st_mode & (mode_t)0077) != 0 || fchdir(run) != 0) {
        return -1;
    }
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return -1;
    }
    const struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = SOCKET_NAME };
    bool connected = connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0;
    if (!connected && errno == EINPROGRESS && wait_fd(fd, POLLOUT, deadline)) {
        int error;
        socklen_t length = sizeof(error);
        connected = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 &&
                    length == sizeof(error) && error == 0;
    }
    struct ucred peer;
    socklen_t length = sizeof(peer);
    if (!connected || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0 ||
        length != sizeof(peer) || peer.uid != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static bool read_reply_code(int fd, uint64_t deadline, unsigned *code)
{
    char text[4];
    if (!transfer(fd, text, sizeof(text), false, deadline) || text[3] != '\n' ||
        text[0] < '1' || text[0] > '5' || text[1] < '0' || text[1] > '9' ||
        text[2] < '0' || text[2] > '9') {
        return false;
    }
    *code = (unsigned)(text[0] - '0') * 100u + (unsigned)(text[1] - '0') * 10u +
            (unsigned)(text[2] - '0');
    return true;
}

static bool read_reply(int fd, char *body, size_t cap, uint64_t deadline, size_t *size)
{
    size_t length = 0u;
    while (length < cap && wait_fd(fd, POLLIN, deadline)) {
        const ssize_t got = read(fd, body + length, cap - length);
        if (got < 0 && transient_error()) {
            continue;
        }
        if (got <= 0) {
            return false;
        }
        const size_t current = (size_t)got;
        for (size_t i = length; i < length + current; ++i) {
            const uint8_t byte = (uint8_t)body[i];
            if (byte == '\n') {
                if (i + 1u != length + current || i < 2u || body[0] != '{' || body[i - 1u] != '}') {
                    return false;
                }
                *size = i + 1u;
                return true;
            }
            if (byte < 0x20u || byte == 0x7fu) {
                return false;
            }
        }
        length += current;
    }
    return false;
}

static int emit_local(const char *outcome, int code)
{
    char reply[96];
    const int count = snprintf(reply, sizeof(reply), "{\"outcome\":\"%s\"}\n", outcome);
    if (count <= 0 || (size_t)count >= sizeof(reply) ||
        !transfer(STDOUT_FILENO, reply, (size_t)count, true, deadline_after(OUTPUT_MS))) {
        return 75;
    }
    return code;
}

static int issue(int run, const char *verb, size_t body_size)
{
    char header[96];
    const int count = snprintf(header, sizeof(header), "I3 %s %zu\n", verb, body_size);
    const size_t cap = body_size == 0u ? RESPONSE_LIMIT + 1u : IANUS_COMMAND_RESULT_JSON_LIMIT + 1u;
    char *reply = malloc(cap);
    if (reply == NULL || count <= 0 || (size_t)count >= sizeof(header)) {
        free(reply);
        return emit_local("unavailable", 75);
    }
    const uint64_t connect_deadline = deadline_after(CONNECT_MS);
    const int fd = controller_socket(run, connect_deadline);
    unsigned code;
    bool submitted = false;
    const char *failure = "unavailable";
    bool received = fd >= 0 && transfer(fd, header, (size_t)count, true, connect_deadline) &&
                    read_reply_code(fd, connect_deadline, &code);
    uint64_t reply_deadline = connect_deadline;
    if (received && code == 100u && body_size != 0u) {
        const uint64_t input_deadline = deadline_after(INPUT_MS);
        uint8_t *body = malloc(body_size);
        if (body != NULL && transfer(STDIN_FILENO, body, body_size, false, input_deadline) &&
            stdin_eof(input_deadline)) {
            submitted = true;
            received = transfer(fd, body, body_size, true, input_deadline);
            reply_deadline = deadline_after(REPLY_MS);
            received = received && read_reply_code(fd, reply_deadline, &code);
        } else {
            failure = body == NULL ? "unavailable" : "input_incomplete";
            received = false;
        }
        free(body);
    }
    size_t response_size = 0u;
    received = received && code != 100u && read_reply(fd, reply, cap, reply_deadline, &response_size);
    if (fd >= 0) {
        (void)close(fd);
    }
    if (!received) {
        free(reply);
        return emit_local(submitted ? "unknown" : failure, 75);
    }
    const bool sent = transfer(STDOUT_FILENO, reply, response_size, true, deadline_after(OUTPUT_MS));
    free(reply);
    return sent && code == 200u ? 0 : 75;
}

static const char *publish_stage(int inbox, int scratch, const char *leaf, size_t count, uint64_t deadline)
{
    struct stat inode;
    if (fstat(scratch, &inode) != 0 || !S_ISREG(inode.st_mode) || inode.st_uid != 0 ||
        (inode.st_mode & (mode_t)07777) != 0600 || inode.st_nlink != 0 ||
        inode.st_size != (off_t)count || monotonic_ms() >= deadline) {
        return "unavailable";
    }
    if (linkat(scratch, "", inbox, leaf, AT_EMPTY_PATH) == 0) {
        return "staged";
    }
    return errno == EEXIST ? "source_exists" : "unknown";
}

static const char *stage_input(int inbox, const char *leaf, size_t size)
{
    struct stat named;
    if (fstatat(inbox, leaf, &named, AT_SYMLINK_NOFOLLOW) == 0) {
        return "source_exists";
    }
    if (errno != ENOENT) {
        return "unavailable";
    }
    const uint64_t deadline = deadline_after(STAGE_MS);
    const int scratch = openat(inbox, ".", O_WRONLY | O_TMPFILE | O_CLOEXEC, 0600);
    if (scratch < 0) {
        return "unavailable";
    }
    /* An unnamed inode keeps partial input beyond the selector namespace. */
    const char *outcome = "input_incomplete";
    size_t used = 0u;
    uint8_t bytes[4096];
    while (used < size) {
        const size_t remaining = size - used;
        const size_t count = remaining < sizeof(bytes) ? remaining : sizeof(bytes);
        if (!transfer(STDIN_FILENO, bytes, count, false, deadline)) {
            break;
        }
        if (!transfer(scratch, bytes, count, true, deadline)) {
            outcome = "unavailable";
            break;
        }
        used += count;
    }
    if (used == size && stdin_eof(deadline)) {
        outcome = publish_stage(inbox, scratch, leaf, size, deadline);
    }
    if (close(scratch) != 0) {
        return "unknown";
    }
    return outcome;
}

static int stage(int run, const char *leaf, size_t size)
{
    const int inbox = private_dir(run, "inbox");
    if (inbox < 0) {
        return emit_local("unavailable", 75);
    }
    const char *outcome = "unavailable";
    if (flock(inbox, LOCK_EX | LOCK_NB) == 0) {
        outcome = stage_input(inbox, leaf, size);
    } else if (errno == EWOULDBLOCK || errno == EAGAIN) {
        outcome = "busy";
    }
    (void)close(inbox);
    return emit_local(outcome, strcmp(outcome, "staged") == 0 ? 0 : 75);
}

int main(int argc, char **argv)
{
    const char *verb = NULL;
    char lookup[IANUS_COMMAND_ID_LENGTH + sizeof("RESULT/")];
    size_t size = 0u;
    bool staging = false;
    if (argc == 2 && strcmp(argv[1], "status") == 0) {
        verb = "STATUS";
    } else if (argc == 3 && strcmp(argv[1], "result") == 0 && status_id(argv[2])) {
        (void)snprintf(lookup, sizeof(lookup), "RESULT/%s", argv[2]);
        verb = lookup;
    } else if (argc == 3 && size_argument(argv[2], IANUS_COMMAND_CONTROL_LIMIT, &size)) {
        if (strcmp(argv[1], "add") == 0) {
            verb = "CAPTURE_ADD";
        } else if (strcmp(argv[1], "replace") == 0) {
            verb = "CAPTURE_REPLACE";
        }
    } else if (argc == 4 && strcmp(argv[1], "stage") == 0 && strlen(argv[2]) <= 64u &&
               ianus_capture_selector_valid(argv[2]) && size_argument(argv[3], IANUS_CAPTURE_LIMIT, &size)) {
        staging = true;
    }
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || !nonblocking(STDOUT_FILENO)) {
        return 75;
    }
    if (verb == NULL && !staging) {
        return emit_local("invalid", 64);
    }
    if (getuid() != 0 || geteuid() != 0 || (size != 0u &&
        (isatty(STDIN_FILENO) || !nonblocking(STDIN_FILENO)))) {
        return emit_local("denied", 77);
    }
    (void)umask(0077u);
    const int run = run_directory();
    if (run < 0) {
        return emit_local("unavailable", 75);
    }
    const int result = staging ? stage(run, argv[2], size) : issue(run, verb, size);
    (void)close(run);
    return result;
}
