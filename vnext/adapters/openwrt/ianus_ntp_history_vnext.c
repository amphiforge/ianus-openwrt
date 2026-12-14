#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ianus_ntp_history_vnext.h"

#include <string.h>

#if defined(__linux__) || defined(IANUS_NTP_HISTORY_UNIT_TEST)
#include <errno.h>
#include <stddef.h>
#include <time.h>

enum { REQUEST_BYTES = 16, REPLY_BYTES = 56, WAN_READY_ACK_BYTES = 16 };
#define NSEC_PER_SEC UINT32_C(1000000000)
#define EVENT_BRACKET_NS UINT32_C(250000000)
#define MAX_READ_MS UINT64_C(150)

struct history_event {
    struct ianus_ntp_history_vnext value;
    uint64_t sequence;
    uint64_t monotonic_seconds;
    uint32_t monotonic_nanoseconds;
};

enum wan_ready_state {
    WAN_READY_DISABLED = 0,
    WAN_READY_AVAILABLE,
    WAN_READY_PENDING,
    WAN_READY_CONSUMED
};

static uint32_t get32(const unsigned char *bytes)
{
    return (uint32_t)bytes[0] << 24u | (uint32_t)bytes[1] << 16u |
           (uint32_t)bytes[2] << 8u | (uint32_t)bytes[3];
}

static uint64_t get64(const unsigned char *bytes)
{
    return (uint64_t)get32(bytes) << 32u | get32(bytes + 4u);
}

static void put32(unsigned char *bytes, uint32_t value)
{
    bytes[0] = (unsigned char)(value >> 24u);
    bytes[1] = (unsigned char)(value >> 16u);
    bytes[2] = (unsigned char)(value >> 8u);
    bytes[3] = (unsigned char)value;
}

static void put64(unsigned char *bytes, uint64_t value)
{
    put32(bytes, (uint32_t)(value >> 32u));
    put32(bytes + 4u, (uint32_t)value);
}

static bool milliseconds(uint64_t seconds, uint32_t nanoseconds, uint64_t *out)
{
    if (nanoseconds >= NSEC_PER_SEC || seconds > (UINT64_MAX - 999u) / 1000u) {
        return false;
    }
    *out = seconds * 1000u + nanoseconds / 1000000u;
    return true;
}

static bool known_source(uint32_t source)
{
    return source == IANUS_NTP_HISTORY_STEP || source == IANUS_NTP_HISTORY_CORRECTION;
}

/* -1 is inconsistent evidence. 0 is a known ordinary non-event. */
static int classify(enum ianus_ntp_history_source source, int rc, int64_t status)
{
    if (source == IANUS_NTP_HISTORY_STEP) {
        return rc == 0 && status == 0 ? 1 : -1;
    }
    if (source != IANUS_NTP_HISTORY_CORRECTION || rc < -1 || rc > 5) {
        return -1;
    }
    if (rc == -1) {
        return 0;
    }
    if (status < 0 || (uint64_t)status > UINT32_MAX) {
        return -1;
    }
    return rc != 5 && ((uint32_t)status & UINT32_C(0x1040)) == 0u ? 1 : 0;
}

static bool timespec_nsec(const struct timespec *value)
{
    return value->tv_nsec >= 0 && (uint64_t)value->tv_nsec < NSEC_PER_SEC;
}

static bool monotonic_ms(uint64_t *out)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0 && now.tv_sec >= 0 &&
           timespec_nsec(&now) && milliseconds((uint64_t)now.tv_sec, (uint32_t)now.tv_nsec, out);
}

static bool await_reply(int fd, int peer_fd, uint64_t deadline)
{
    struct pollfd waiters[] = {
        { .fd = fd, .events = POLLIN },
        { .fd = peer_fd, .events = POLLIN }
    };
    uint64_t now;
    while (monotonic_ms(&now) && now < deadline) {
        const uint64_t remaining = deadline - now;
        const int ready = poll(waiters, 2u, (int)(remaining < MAX_READ_MS ? remaining : MAX_READ_MS));
        if (ready >= 0 || errno != EINTR) {
            return ready > 0 && (waiters[0].revents & POLLIN) != 0 &&
                   (waiters[0].revents & (POLLERR | POLLNVAL)) == 0 && waiters[1].revents == 0 &&
                   monotonic_ms(&now) && now < deadline;
        }
    }
    return false;
}

static bool record_event(struct history_event *event, enum ianus_ntp_history_source source,
                         const struct timespec *low, const struct timespec *wall,
                         const struct timespec *high)
{
    if (!timespec_nsec(low) || !timespec_nsec(wall) || !timespec_nsec(high) ||
        low->tv_sec < 0 || high->tv_sec < low->tv_sec ||
        high->tv_sec - low->tv_sec > 1 || event->sequence == UINT64_MAX) {
        return false;
    }
    const int64_t bracket = (int64_t)(high->tv_sec - low->tv_sec) * NSEC_PER_SEC
                            + high->tv_nsec - low->tv_nsec;
    if (bracket < 0 || bracket > EVENT_BRACKET_NS ||
        (event->sequence != 0u &&
         ((uint64_t)high->tv_sec < event->monotonic_seconds ||
          ((uint64_t)high->tv_sec == event->monotonic_seconds &&
           (uint32_t)high->tv_nsec < event->monotonic_nanoseconds)))) {
        return false;
    }
    ++event->sequence;
    event->value = (struct ianus_ntp_history_vnext){
        .wall_seconds = (int64_t)wall->tv_sec,
        .wall_nanoseconds = (uint32_t)wall->tv_nsec,
        .source = source
    };
    event->monotonic_seconds = (uint64_t)high->tv_sec;
    event->monotonic_nanoseconds = (uint32_t)high->tv_nsec;
    return true;
}

static void encode_reply(unsigned char raw[REPLY_BYTES], uint64_t request,
                         const struct history_event *event)
{
    memset(raw, 0, REPLY_BYTES);
    memcpy(raw, "IHR2", 4u);
    put64(raw + 8u, request);
    if (event != NULL && event->sequence != 0u) {
        put64(raw + 16u, event->sequence);
        put64(raw + 24u, (uint64_t)event->value.wall_seconds);
        put32(raw + 32u, event->value.wall_nanoseconds);
        put32(raw + 36u, (uint32_t)event->value.source);
        put64(raw + 40u, event->monotonic_seconds);
        put32(raw + 48u, event->monotonic_nanoseconds);
    }
}

static bool decode_reply(const unsigned char *raw, size_t size, uint64_t request,
                         uint64_t now, struct ianus_ntp_history_vnext *out)
{
    memset(out, 0, sizeof(*out));
    uint64_t event_ms;
    if (size != REPLY_BYTES || memcmp(raw, "IHR2", 4u) != 0 || get32(raw + 4u) != 0u ||
        request == 0u || get64(raw + 8u) != request || get64(raw + 16u) == 0u ||
        get32(raw + 52u) != 0u ||
        !milliseconds(get64(raw + 40u), get32(raw + 48u), &event_ms) || event_ms > now ||
        get32(raw + 32u) >= NSEC_PER_SEC || !known_source(get32(raw + 36u))) {
        return false;
    }
    const uint64_t seconds = get64(raw + 24u);
    out->wall_seconds = seconds <= INT64_MAX ? (int64_t)seconds : -1 - (int64_t)(UINT64_MAX - seconds);
    out->wall_nanoseconds = get32(raw + 32u);
    out->source = (enum ianus_ntp_history_source)get32(raw + 36u);
    out->observed_mono_ms = event_ms;
    return true;
}

static void encode_wan_ready_ack(unsigned char raw[WAN_READY_ACK_BYTES], uint64_t request)
{
    memset(raw, 0, WAN_READY_ACK_BYTES);
    memcpy(raw, "IHA2", 4u);
    put64(raw + 8u, request);
}

static bool decode_wan_ready_ack(const unsigned char *raw, size_t size, uint64_t request)
{
    return size == WAN_READY_ACK_BYTES && memcmp(raw, "IHA2", 4u) == 0 &&
           get32(raw + 4u) == 0u && request != 0u && get64(raw + 8u) == request;
}

static bool accept_wan_ready(enum wan_ready_state *state, bool faulty, bool synchronized)
{
    if (*state == WAN_READY_DISABLED || faulty) {
        return false;
    }
    if (*state == WAN_READY_AVAILABLE && !synchronized) {
        *state = WAN_READY_PENDING;
    }
    return true;
}

static bool take_wan_ready(enum wan_ready_state *state, bool faulty, bool synchronized)
{
    if (*state != WAN_READY_PENDING) {
        return false;
    }
    *state = WAN_READY_CONSUMED;
    return !faulty && !synchronized;
}
#endif

#if defined(__linux__)
#include <fcntl.h>
#include <pwd.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/* Linux 6.12 asm-generic/socket.h. Selected musl may not expose the name. */
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

#define HISTORY_DIR "/tmp/ianus-ntp"
#define HISTORY_FILE "history.sock"

static const struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = IANUS_NTP_HISTORY_SOCKET };
static struct {
    struct history_event last;
    uint64_t client_deadline_ms;
    enum wan_ready_state wan_ready;
    int listener;
    int lock;
    int client;
    bool served;
    bool faulty;
} provider = { .listener = -1, .lock = -1, .client = -1 };

static int checked_directory(struct stat *info)
{
    int directory = open(HISTORY_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory >= 0 && (fstat(directory, info) != 0 || (info->st_mode & 07777u) != 0700u)) {
        (void)close(directory);
        directory = -1;
    }
    return directory;
}

static bool checked_socket(int directory, uid_t owner)
{
    struct stat info;
    return fstatat(directory, HISTORY_FILE, &info, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISSOCK(info.st_mode) && info.st_uid == owner && (info.st_mode & 07777u) == 0600u;
}

static bool provider_user(uid_t owner)
{
    if (owner == 0u) return true; /* Stock non-jailed ntpd runs as root. */
    struct passwd account;
    struct passwd *found = NULL;
    char scratch[1024];
    return getpwnam_r("ntp", &account, scratch, sizeof(scratch), &found) == 0 &&
           found == &account && account.pw_uid == owner;
}

static bool peer_user(int fd, uid_t owner)
{
    struct ucred peer;
    socklen_t width = (socklen_t)sizeof(peer);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &width) == 0 &&
           width == sizeof(peer) && peer.uid == owner;
}

static ssize_t receive_one(int fd, unsigned char *raw, size_t size)
{
    struct iovec iov = { .iov_base = raw, .iov_len = size };
    struct msghdr message = { .msg_iov = &iov, .msg_iovlen = 1u };
    const ssize_t received = recvmsg(fd, &message, MSG_DONTWAIT);
    if (received >= 0 && (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        errno = EPROTO;
        return -1;
    }
    return received;
}

/* A null output selects the authenticated WAN readiness exchange. */
static bool exchange(uint64_t deadline_ms, struct ianus_ntp_history_vnext *out)
{
    uint64_t now = 0u;
    if (!monotonic_ms(&now) || now >= deadline_ms || geteuid() != 0u) {
        return false;
    }
    if (deadline_ms - now > MAX_READ_MS) {
        deadline_ms = now + MAX_READ_MS;
    }
    struct stat directory_info;
    const int directory = checked_directory(&directory_info);
    if (directory < 0) {
        return false;
    }
    const uid_t owner = directory_info.st_uid;
    const bool socket_known = provider_user(owner) && checked_socket(directory, owner);
    (void)close(directory);
    if (!socket_known) {
        return false;
    }
    const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }
    int peer_fd = -1;
    socklen_t width = (socklen_t)sizeof(peer_fd);
    uint64_t nonce = 0u;
    unsigned char request[REQUEST_BYTES] = {0};
    memcpy(request, out != NULL ? "IHQ2" : "IHW2", 4u);
    unsigned char reply[REPLY_BYTES];
    const size_t reply_size = out != NULL ? REPLY_BYTES : WAN_READY_ACK_BYTES;
    struct ianus_ntp_history_vnext value;
    bool confirmed = false;
    if (connect(fd, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) == 0 &&
        peer_user(fd, owner) && getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &peer_fd, &width) == 0 &&
        width == sizeof(peer_fd) && peer_fd >= 0 && fcntl(peer_fd, F_SETFD, FD_CLOEXEC) == 0 &&
        getrandom(&nonce, sizeof(nonce), GRND_NONBLOCK) == (ssize_t)sizeof(nonce) && nonce != 0u &&
        monotonic_ms(&now) && now < deadline_ms) {
        put64(request + 8u, nonce);
        if (send(fd, request, sizeof(request), MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)sizeof(request) &&
            await_reply(fd, peer_fd, deadline_ms) &&
            receive_one(fd, reply, reply_size) == (ssize_t)reply_size &&
            monotonic_ms(&now) && now < deadline_ms &&
            (out != NULL ? decode_reply(reply, reply_size, nonce, now, &value) :
                           decode_wan_ready_ack(reply, reply_size, nonce))) {
            struct pollfd alive = { .fd = peer_fd, .events = POLLIN };
            confirmed = poll(&alive, 1u, 0) == 0 && monotonic_ms(&now) && now < deadline_ms;
        }
    }
    if (peer_fd >= 0) {
        (void)close(peer_fd);
    }
    (void)close(fd);
    if (confirmed && out != NULL) {
        *out = value;
    }
    return confirmed;
}

bool ianus_ntp_history_vnext_read(uint64_t deadline_ms, struct ianus_ntp_history_vnext *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    return exchange(deadline_ms, out);
}

bool ianus_ntp_history_vnext_wan_ready(uint64_t deadline_ms)
{
    return exchange(deadline_ms, NULL);
}

void ianus_ntp_history_provider_start(void)
{
    const int saved = errno;
    int directory = -1;
    int lock = -1;
    int listener = -1;
    struct stat info;
    const uid_t owner = geteuid();
    if (owner == 0u && mkdir(HISTORY_DIR, 0700) != 0 && errno != EEXIST) goto done;
    directory = checked_directory(&info);
    if (directory < 0 || info.st_uid != owner) goto done;
    lock = openat(directory, "owner.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (lock < 0 || fstat(lock, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != owner ||
        info.st_nlink != 1u || (info.st_mode & 07777u) != 0600u || flock(lock, LOCK_EX | LOCK_NB) != 0) {
        goto done;
    }
    if (fstatat(directory, HISTORY_FILE, &info, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!checked_socket(directory, owner) || unlinkat(directory, HISTORY_FILE, 0) != 0) {
            goto done;
        }
    } else if (errno != ENOENT) {
        goto done;
    }
    listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener >= 0 && bind(listener, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) == 0) {
        if (fchmodat(directory, HISTORY_FILE, 0600, 0) != 0 || !checked_socket(directory, owner) ||
            listen(listener, 4) != 0) {
            (void)unlinkat(directory, HISTORY_FILE, 0);
            goto done;
        }
        provider.listener = listener;
        provider.lock = lock;
        provider.last = (struct history_event){0};
        provider.faulty = false;
        listener = -1;
        lock = -1;
    }
done:
    if (listener >= 0) (void)close(listener);
    if (lock >= 0) (void)close(lock);
    if (directory >= 0) (void)close(directory);
    errno = saved;
}

void ianus_ntp_history_provider_enable_wan_ready(void)
{
    if (provider.wan_ready == WAN_READY_DISABLED) {
        provider.wan_ready = WAN_READY_AVAILABLE;
    }
}

bool ianus_ntp_history_provider_take_wan_ready(void)
{
    return take_wan_ready(&provider.wan_ready, provider.faulty, provider.last.sequence != 0u);
}

void ianus_ntp_history_provider_note(enum ianus_ntp_history_source source, int rc, int64_t status)
{
    const int saved = errno;
    if (provider.listener >= 0 && !provider.faulty) {
        const int kind = classify(source, rc, status);
        struct timespec low;
        struct timespec wall;
        struct timespec high;
        if (kind < 0 || (kind > 0 &&
            (clock_gettime(CLOCK_MONOTONIC, &low) != 0 ||
             clock_gettime(CLOCK_REALTIME, &wall) != 0 ||
             clock_gettime(CLOCK_MONOTONIC, &high) != 0 ||
             !record_event(&provider.last, source, &low, &wall, &high)))) {
            provider.faulty = true;
        }
    }
    errno = saved;
}

void ianus_ntp_history_provider_begin_poll(void)
{
    provider.served = false;
}

static void close_client(void)
{
    const int fd = provider.client;
    provider.client = -1;
    if (fd >= 0) (void)close(fd);
}

static void service_client(void)
{
    unsigned char request[REQUEST_BYTES];
    unsigned char reply[REPLY_BYTES];
    ssize_t received;
    if (provider.client < 0) {
        uint64_t now;
        provider.client = accept4(provider.listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (provider.client < 0) {
            return;
        }
        if (!peer_user(provider.client, 0u) || !monotonic_ms(&now) || now > UINT64_MAX - MAX_READ_MS) {
            close_client();
            return;
        }
        provider.client_deadline_ms = now + MAX_READ_MS;
    }
    uint64_t now;
    if (!monotonic_ms(&now) || now >= provider.client_deadline_ms) {
        close_client();
        return;
    }
    received = receive_one(provider.client, request, sizeof(request));
    if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return;
    }
    if (received == (ssize_t)sizeof(request) && get32(request + 4u) == 0u && get64(request + 8u) != 0u) {
        const uint64_t nonce = get64(request + 8u);
        if (memcmp(request, "IHQ2", 4u) == 0) {
            encode_reply(reply, nonce, provider.faulty ? NULL : &provider.last);
            (void)send(provider.client, reply, sizeof(reply), MSG_DONTWAIT | MSG_NOSIGNAL);
        } else if (memcmp(request, "IHW2", 4u) == 0 &&
            accept_wan_ready(&provider.wan_ready, provider.faulty, provider.last.sequence != 0u)) {
            encode_wan_ready_ack(reply, nonce);
            (void)send(provider.client, reply, WAN_READY_ACK_BYTES, MSG_DONTWAIT | MSG_NOSIGNAL);
        }
    }
    close_client();
}

int ianus_ntp_history_provider_poll(struct pollfd *fds, nfds_t count, int timeout_ms)
{
    if (provider.listener < 0 || provider.served) {
        return poll(fds, count, timeout_ms);
    }
    int timeout = timeout_ms;
    uint64_t now = 0u;
    if (provider.client >= 0 && (!monotonic_ms(&now) || now >= provider.client_deadline_ms)) {
        close_client();
    }
    if (provider.client >= 0) {
        const int remaining = (int)(provider.client_deadline_ms - now);
        if (timeout < 0 || remaining < timeout) {
            timeout = remaining;
        }
    }
    fds[count] = (struct pollfd){ .fd = provider.client >= 0 ? provider.client : provider.listener,
                                  .events = POLLIN };
    int ready = poll(fds, count + 1u, timeout);
    const int saved = errno;
    if (ready > 0 && fds[count].revents != 0) {
        provider.served = true;
        service_client();
        --ready;
        if (ready == 0) ready = IANUS_NTP_HISTORY_CONTROL_ONLY;
    } else if (ready == 0 && timeout != timeout_ms) {
        close_client();
        ready = IANUS_NTP_HISTORY_CONTROL_ONLY;
    }
    errno = saved;
    return ready;
}

#else
bool ianus_ntp_history_vnext_read(uint64_t deadline_ms, struct ianus_ntp_history_vnext *out)
{
    (void)deadline_ms;
    if (out != NULL) memset(out, 0, sizeof(*out));
    return false;
}

bool ianus_ntp_history_vnext_wan_ready(uint64_t deadline_ms)
{
    (void)deadline_ms;
    return false;
}

void ianus_ntp_history_provider_start(void) {}
void ianus_ntp_history_provider_enable_wan_ready(void) {}
bool ianus_ntp_history_provider_take_wan_ready(void) { return false; }
void ianus_ntp_history_provider_note(enum ianus_ntp_history_source source, int rc, int64_t status)
{
    (void)source;
    (void)rc;
    (void)status;
}
void ianus_ntp_history_provider_begin_poll(void) {}
int ianus_ntp_history_provider_poll(struct pollfd *fds, nfds_t count, int timeout_ms)
{
    return poll(fds, count, timeout_ms);
}
#endif
