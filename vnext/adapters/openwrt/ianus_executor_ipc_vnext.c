#define _GNU_SOURCE
#include "ianus_executor_ipc_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum {
    CODE = 4, ATTEMPT, ACK_KIND, DISPOSITION, CONTRACT, APPLICATION,
    BOOT = 16, INCIDENT = 24, RUNTIME = 32, PERMIT = 40, ORDINAL = 48,
    STAMP = 56, GENERATION = 64, OPERATION = 72, RESPONSE_TO = 80, WIRE_SIZE = 88,
    ATTACHED_SHA = WIRE_SIZE, ATTACHED_WIRE_SIZE = ATTACHED_SHA + IANUS_EXECUTOR_IPC_SHA256_BYTES,
    OUTCOME = WIRE_SIZE, COMMAND_KIND, PRIOR_GENERATION = 96, CANDIDATE_GENERATION = 104,
    PRIOR_INTENT = 112, CANDIDATE_INTENT = 120, EXPIRY = 128, PRIOR_SHA = 136,
    CANDIDATE_SHA = PRIOR_SHA + IANUS_EXECUTOR_IPC_SHA256_BYTES,
    TARGET_HIGH = CANDIDATE_SHA + IANUS_EXECUTOR_IPC_SHA256_BYTES, TARGET_LOW = TARGET_HIGH + 8,
    TARGET_REVISION = TARGET_LOW + 8, COMMAND_SEQUENCE = TARGET_REVISION + 8,
    PUBLICATION_WIRE_SIZE = COMMAND_SEQUENCE + 8,
    CONTROL_FDS = 8,
};

static const unsigned char magic[] = {'I', 'E', 'P', '1'};

static void put_u64(unsigned char *wire, uint64_t value)
{
    for (size_t n = 8u; n > 0u; --n) {
        wire[n - 1u] = (unsigned char)value;
        value >>= 8u;
    }
}

static uint64_t get_u64(const unsigned char *wire)
{
    uint64_t value = 0u;
    for (size_t n = 0u; n < 8u; ++n) value = (value << 8u) | wire[n];
    return value;
}

static bool before_deadline(uint64_t deadline)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L || (uint64_t)now.tv_sec > (UINT64_MAX - 999u) / 1000u) return false;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u < deadline;
}

static bool close_on_exec(int fd)
{
    const int flags = fcntl(fd, F_GETFD);
    return flags >= 0 && ((flags & FD_CLOEXEC) != 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0);
}

static bool connected_unix(int fd, int type)
{
    int observed = 0;
    socklen_t size = sizeof(observed);
    if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_TYPE, &observed, &size) != 0 ||
        size != sizeof(observed) || observed != type) return false;
    struct sockaddr_un peer = {0};
    size = sizeof(peer);
    return getpeername(fd, (struct sockaddr *)&peer, &size) == 0 &&
        size >= offsetof(struct sockaddr_un, sun_path) && size <= sizeof(peer) && peer.sun_family == AF_UNIX;
}

static bool identity_valid(const ianus_respawn_permit_v1 *id)
{
    return id && id->contract_version == IANUS_SUPERVISOR_COORDINATOR_V1_VERSION &&
        id->boot_id != 0u && id->runtime_id != 0u && id->permit_id != 0u &&
        id->attempt <= IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS &&
        ((id->attempt == 0u) == (id->incident_id == 0u));
}

bool ianus_executor_ipc_vnext_init(struct ianus_executor_ipc_vnext *session, int channel,
    enum ianus_executor_ipc_role_vnext role, const ianus_respawn_permit_v1 *identity)
{
    if (!session || !identity_valid(identity) ||
        (role != IANUS_EXECUTOR_IPC_EXECUTOR && role != IANUS_EXECUTOR_IPC_MANAGER) ||
        !connected_unix(channel, SOCK_SEQPACKET) || !close_on_exec(channel)) return false;
    *session = (struct ianus_executor_ipc_vnext){.identity = *identity, .channel = channel, .role = role};
    return true;
}

static bool ids_present(const struct ianus_executor_ipc_message_vnext *message)
{
    return message->generation.value != 0u && message->operation.value != 0u;
}

static bool ids_absent(const struct ianus_executor_ipc_message_vnext *message)
{
    return message->generation.value == 0u && message->operation.value == 0u;
}

static bool descriptor_kind(enum ianus_executor_ipc_kind_vnext kind)
{
    return kind == IANUS_EXECUTOR_IPC_TAKE_CLIENT || kind == IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY;
}

static bool valid_disposition(const struct ianus_executor_ipc_message_vnext *message)
{
    switch (message->disposition) {
    case IANUS_RECOVERY_DISPOSITION_NORMAL_POLICY:
    case IANUS_RECOVERY_DISPOSITION_GLOBAL_DIRECT:
        return ids_present(message);
    case IANUS_RECOVERY_DISPOSITION_STABLE_DIRECT_SAFE:
        return ids_absent(message);
    default:
        return false;
    }
}

static bool publication_kind(enum ianus_executor_ipc_kind_vnext kind)
{
    return kind == IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE ||
        kind == IANUS_EXECUTOR_IPC_PUBLICATION_GRANT || kind == IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED ||
        kind == IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED || kind == IANUS_EXECUTOR_IPC_PUBLICATION_BUSY;
}

static size_t wire_size(enum ianus_executor_ipc_kind_vnext kind)
{
    if (publication_kind(kind)) return PUBLICATION_WIRE_SIZE;
    if (kind == IANUS_EXECUTOR_IPC_MANAGER_ATTACHED) return ATTACHED_WIRE_SIZE;
    return WIRE_SIZE;
}

static bool nonzero_sha(const uint8_t sha[IANUS_EXECUTOR_IPC_SHA256_BYTES])
{
    const uint8_t zero[IANUS_EXECUTOR_IPC_SHA256_BYTES] = {0};
    return memcmp(sha, zero, sizeof(zero)) != 0;
}

static bool successor(uint64_t before, uint64_t after)
{
    return before < UINT64_MAX && after == before + 1u;
}

static bool exact_transition(const struct ianus_executor_ipc_publication_vnext *actual,
    const struct ianus_executor_ipc_publication_vnext *wanted)
{
    return actual->command_sequence == wanted->command_sequence &&
        actual->command == wanted->command && actual->target.high == wanted->target.high &&
        actual->target.low == wanted->target.low && actual->target_revision == wanted->target_revision &&
        actual->prior_generation == wanted->prior_generation &&
        actual->candidate_generation == wanted->candidate_generation &&
        actual->prior_intent == wanted->prior_intent && actual->candidate_intent == wanted->candidate_intent &&
        actual->expires_ms == wanted->expires_ms &&
        memcmp(actual->prior_sha256, wanted->prior_sha256, sizeof(actual->prior_sha256)) == 0 &&
        memcmp(actual->candidate_sha256, wanted->candidate_sha256, sizeof(actual->candidate_sha256)) == 0;
}

static bool exact_reply(const struct ianus_executor_ipc_message_vnext *pending,
    const struct ianus_executor_ipc_message_vnext *reply)
{
    return pending->ordinal != 0u && reply->response_to == pending->ordinal &&
        reply->operation.value == pending->operation.value &&
        exact_transition(&reply->publication, &pending->publication);
}

static void record_publication(struct ianus_executor_ipc_vnext *session,
    const struct ianus_executor_ipc_message_vnext *message, uint64_t ordinal)
{
    switch (message->kind) {
    case IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE:
        session->last_prepare_operation = message->operation.value;
        session->pending_prepare = *message;
        session->pending_prepare.ordinal = ordinal;
        break;
    case IANUS_EXECUTOR_IPC_PUBLICATION_GRANT:
        session->pending_grant = *message;
        session->pending_grant.ordinal = ordinal;
        session->pending_prepare.ordinal = 0u;
        break;
    case IANUS_EXECUTOR_IPC_PUBLICATION_BUSY:
        session->pending_prepare.ordinal = 0u;
        break;
    case IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED:
        session->pending_grant.ordinal = 0u;
        session->observed_ordinal = ordinal;
        session->observed_operation = message->operation.value;
        session->observed_publication = message->publication;
        break;
    case IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED:
        session->observed_ordinal = 0u;
        break;
    default:
        break;
    }
}

static bool valid_publication(const struct ianus_executor_ipc_vnext *session,
    const struct ianus_executor_ipc_message_vnext *message, bool from_manager, bool sending)
{
    const struct ianus_executor_ipc_publication_vnext *publication = &message->publication;
    if (message->ack_kind != IANUS_CONTROLLER_ACK_SAFE_READY ||
        message->disposition != IANUS_RECOVERY_DISPOSITION_NONE ||
        message->stamp.value != 0u || message->generation.value != 0u || message->operation.value == 0u ||
        publication->prior_generation == 0u || publication->expires_ms == 0u || !publication->command_sequence ||
        !nonzero_sha(publication->prior_sha256) || !nonzero_sha(publication->candidate_sha256))
        return false;
    const bool next_intent = successor(publication->prior_intent, publication->candidate_intent);
    const bool same_sha = memcmp(publication->prior_sha256, publication->candidate_sha256,
        IANUS_EXECUTOR_IPC_SHA256_BYTES) == 0;
    const bool has_target = publication->target.high != 0u || publication->target.low != 0u;
    const bool targeted = publication->command == IANUS_COMMAND_CONNECT || publication->command == IANUS_COMMAND_DELETE ||
        publication->command == IANUS_COMMAND_CAPTURE_REPLACE;
    if ((unsigned int)publication->command > (unsigned int)IANUS_COMMAND_CAPTURE_REPLACE ||
        (targeted ? (!has_target || !publication->target_revision) : (has_target || publication->target_revision != 0u)) ||
        (publication->command == IANUS_COMMAND_CONNECT &&
            publication->prior_generation != publication->candidate_generation)) return false;
    if (publication->prior_generation == publication->candidate_generation) {
        if (!same_sha || !next_intent) return false;
    } else if (same_sha || !successor(publication->prior_generation, publication->candidate_generation) ||
        (!next_intent && publication->prior_intent != publication->candidate_intent)) {
        return false;
    }
    if (message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE)
        return from_manager && message->response_to == 0u &&
            message->operation.value > session->last_prepare_operation && !session->pending_prepare.ordinal && !session->pending_grant.ordinal && !session->observed_ordinal &&
            publication->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_NONE;
    if (message->response_to == 0u || message->response_to > (sending ? session->received : session->sent))
        return false;
    if (message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_GRANT ||
        message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_BUSY)
        return !from_manager && publication->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_NONE &&
            exact_reply(&session->pending_prepare, message);
    const bool terminal = publication->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED ||
        publication->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED;
    if (message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED)
        return !from_manager && terminal && session->observed_ordinal != 0u &&
            (publication->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED ||
             message->application == IANUS_APPLICATION_UNCHECKED) &&
            message->response_to == session->observed_ordinal && message->operation.value == session->observed_operation &&
            publication->outcome == session->observed_publication.outcome &&
            exact_transition(publication, &session->observed_publication);
    return from_manager && (terminal || publication->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_UNCERTAIN) &&
        exact_reply(&session->pending_grant, message);
}

static bool valid_message(const struct ianus_executor_ipc_vnext *session,
    const struct ianus_executor_ipc_message_vnext *message, bool sending)
{
    const bool from_manager = (session->role == IANUS_EXECUTOR_IPC_MANAGER) == sending;
    const bool empty_ack = message->ack_kind == IANUS_CONTROLLER_ACK_SAFE_READY;
    const bool no_disposition = message->disposition == IANUS_RECOVERY_DISPOSITION_NONE;
    if (!descriptor_kind(message->kind) && message->client != -1) return false;
    if ((unsigned int)message->application > (unsigned int)IANUS_APPLICATION_SUPERSEDED ||
        (message->kind != IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED &&
         message->kind != IANUS_EXECUTOR_IPC_NATIVE_APPLICATION &&
         message->application != IANUS_APPLICATION_UNCHECKED)) return false;
    if (publication_kind(message->kind)) return valid_publication(session, message, from_manager, sending);
    if (message->kind != IANUS_EXECUTOR_IPC_STATUS_RESULT && message->response_to != 0u) return false;
    switch (message->kind) {
    case IANUS_EXECUTOR_IPC_STATUS:
        return from_manager && empty_ack && no_disposition && message->stamp.value == 0u && ids_absent(message);
    case IANUS_EXECUTOR_IPC_TAKE_CLIENT:
        return !from_manager && empty_ack && no_disposition && message->stamp.value == 0u &&
            ids_absent(message) && connected_unix(message->client, SOCK_STREAM);
    case IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY:
        return from_manager && empty_ack && no_disposition && message->stamp.value != 0u &&
            ids_absent(message) && connected_unix(message->client, SOCK_STREAM);
    case IANUS_EXECUTOR_IPC_NATIVE_APPLICATION:
        return !from_manager && empty_ack && no_disposition && ids_present(message) &&
            message->application != IANUS_APPLICATION_UNCHECKED && message->application != IANUS_APPLICATION_PENDING;
    case IANUS_EXECUTOR_IPC_MANAGER_ACK:
        if (!from_manager || session->identity.attempt == 0u || message->stamp.value == 0u) return false;
        if (message->ack_kind == IANUS_CONTROLLER_ACK_SAFE_READY) return no_disposition && ids_absent(message);
        return message->ack_kind == IANUS_CONTROLLER_ACK_RECOVERY_COMPLETE && valid_disposition(message);
    case IANUS_EXECUTOR_IPC_NATIVE_ATTACHED:
        return !from_manager && empty_ack && no_disposition && message->stamp.value != 0u &&
            message->generation.value != 0u;
    case IANUS_EXECUTOR_IPC_MANAGER_ATTACHED:
        return from_manager && empty_ack && no_disposition && message->stamp.value != 0u &&
            message->generation.value != 0u && message->operation.value == 0u &&
            nonzero_sha(message->registry_sha256);
    case IANUS_EXECUTOR_IPC_STATUS_RESULT:
        return !from_manager && empty_ack && message->response_to != 0u &&
            message->stamp.value != 0u && ((no_disposition && ids_absent(message)) || valid_disposition(message));
    default:
        return false;
    }
}

static void encode(const struct ianus_executor_ipc_vnext *session,
    const struct ianus_executor_ipc_message_vnext *message, unsigned char wire[PUBLICATION_WIRE_SIZE])
{
    const ianus_respawn_permit_v1 *id = &session->identity;
    memset(wire, 0, PUBLICATION_WIRE_SIZE);
    memcpy(wire, magic, sizeof(magic));
    wire[CODE] = (unsigned char)message->kind;
    wire[ATTEMPT] = id->attempt;
    wire[ACK_KIND] = (unsigned char)message->ack_kind;
    wire[DISPOSITION] = (unsigned char)message->disposition;
    wire[CONTRACT] = (unsigned char)id->contract_version;
    wire[APPLICATION] = (unsigned char)message->application;
    put_u64(wire + BOOT, id->boot_id);
    put_u64(wire + INCIDENT, id->incident_id);
    put_u64(wire + RUNTIME, id->runtime_id);
    put_u64(wire + PERMIT, id->permit_id);
    put_u64(wire + ORDINAL, session->sent + 1u);
    put_u64(wire + STAMP, message->stamp.value);
    put_u64(wire + GENERATION, message->generation.value);
    put_u64(wire + OPERATION, message->operation.value);
    put_u64(wire + RESPONSE_TO, message->response_to);
    if (publication_kind(message->kind)) {
        const struct ianus_executor_ipc_publication_vnext *publication = &message->publication;
        wire[OUTCOME] = (unsigned char)publication->outcome;
        wire[COMMAND_KIND] = (unsigned char)publication->command;
        put_u64(wire + PRIOR_GENERATION, publication->prior_generation);
        put_u64(wire + CANDIDATE_GENERATION, publication->candidate_generation);
        put_u64(wire + PRIOR_INTENT, publication->prior_intent);
        put_u64(wire + CANDIDATE_INTENT, publication->candidate_intent);
        put_u64(wire + EXPIRY, publication->expires_ms);
        memcpy(wire + PRIOR_SHA, publication->prior_sha256, IANUS_EXECUTOR_IPC_SHA256_BYTES);
        memcpy(wire + CANDIDATE_SHA, publication->candidate_sha256, IANUS_EXECUTOR_IPC_SHA256_BYTES);
        put_u64(wire + TARGET_HIGH, publication->target.high);
        put_u64(wire + TARGET_LOW, publication->target.low);
        put_u64(wire + TARGET_REVISION, publication->target_revision);
        put_u64(wire + COMMAND_SEQUENCE, publication->command_sequence);
    } else if (message->kind == IANUS_EXECUTOR_IPC_MANAGER_ATTACHED) {
        memcpy(wire + ATTACHED_SHA, message->registry_sha256, IANUS_EXECUTOR_IPC_SHA256_BYTES);
    }
}

static bool decode_publication(struct ianus_executor_ipc_publication_vnext *publication,
    const unsigned char wire[PUBLICATION_WIRE_SIZE])
{
    for (size_t n = COMMAND_KIND + 1u; n < PRIOR_GENERATION; ++n)
        if (wire[n] != 0u) return false;
    publication->outcome = (enum ianus_executor_ipc_publication_outcome_vnext)wire[OUTCOME];
    publication->command = (enum ianus_command_kind)wire[COMMAND_KIND];
    publication->prior_generation = get_u64(wire + PRIOR_GENERATION);
    publication->candidate_generation = get_u64(wire + CANDIDATE_GENERATION);
    publication->prior_intent = get_u64(wire + PRIOR_INTENT);
    publication->candidate_intent = get_u64(wire + CANDIDATE_INTENT);
    publication->expires_ms = get_u64(wire + EXPIRY);
    memcpy(publication->prior_sha256, wire + PRIOR_SHA, IANUS_EXECUTOR_IPC_SHA256_BYTES);
    memcpy(publication->candidate_sha256, wire + CANDIDATE_SHA, IANUS_EXECUTOR_IPC_SHA256_BYTES);
    publication->target.high = get_u64(wire + TARGET_HIGH);
    publication->target.low = get_u64(wire + TARGET_LOW);
    publication->target_revision = get_u64(wire + TARGET_REVISION);
    publication->command_sequence = get_u64(wire + COMMAND_SEQUENCE);
    return true;
}

static bool matching_header(const struct ianus_executor_ipc_vnext *session, const unsigned char wire[WIRE_SIZE])
{
    const ianus_respawn_permit_v1 *id = &session->identity;
    for (size_t n = APPLICATION + 1u; n < BOOT; ++n)
        if (wire[n] != 0u) return false;
    return memcmp(wire, magic, sizeof(magic)) == 0 && wire[CONTRACT] == id->contract_version &&
        wire[ATTEMPT] == id->attempt && get_u64(wire + BOOT) == id->boot_id &&
        get_u64(wire + INCIDENT) == id->incident_id && get_u64(wire + RUNTIME) == id->runtime_id &&
        get_u64(wire + PERMIT) == id->permit_id && get_u64(wire + ORDINAL) == session->received + 1u;
}

static enum ianus_executor_ipc_result_vnext io_error(struct ianus_executor_ipc_vnext *session)
{
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return IANUS_EXECUTOR_IPC_AGAIN;
    session->failed = true;
    return errno == EPIPE || errno == ECONNRESET || errno == ENOTCONN ?
        IANUS_EXECUTOR_IPC_CLOSED : IANUS_EXECUTOR_IPC_SYSTEM;
}

enum ianus_executor_ipc_result_vnext ianus_executor_ipc_vnext_send(
    struct ianus_executor_ipc_vnext *session, const struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline)
{
    if (!session || !message || session->failed || session->sent == UINT64_MAX ||
        !valid_message(session, message, true)) return IANUS_EXECUTOR_IPC_REFUSED;
    unsigned char wire[PUBLICATION_WIRE_SIZE];
    encode(session, message, wire);
    const size_t size = wire_size(message->kind);
    struct iovec bytes = {.iov_base = wire, .iov_len = size};
    struct msghdr outgoing = {.msg_iov = &bytes, .msg_iovlen = 1};
    union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(int))]; } control = {0};
    if (descriptor_kind(message->kind)) {
        outgoing.msg_control = control.data;
        outgoing.msg_controllen = sizeof(control.data);
        struct cmsghdr *rights = CMSG_FIRSTHDR(&outgoing);
        rights->cmsg_level = SOL_SOCKET;
        rights->cmsg_type = SCM_RIGHTS;
        rights->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(rights), &message->client, sizeof(int));
    }
    if (!before_deadline(deadline)) return IANUS_EXECUTOR_IPC_EXPIRED;
    const ssize_t count = sendmsg(session->channel, &outgoing, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (count < 0) return io_error(session);
    if (count != (ssize_t)size) {
        session->failed = true;
        return IANUS_EXECUTOR_IPC_SYSTEM;
    }
    ++session->sent;
    record_publication(session, message, session->sent);
    return IANUS_EXECUTOR_IPC_OK;
}

static bool take_rights(const struct msghdr *incoming, int *client)
{
    bool valid = (incoming->msg_flags & MSG_CTRUNC) == 0;
    size_t count = 0u;
    const unsigned char *control = incoming->msg_control;
    size_t remaining = incoming->msg_controllen;
    while (remaining >= CMSG_LEN(0)) {
        const struct cmsghdr *header = (const struct cmsghdr *)(const void *)control;
        if (header->cmsg_len < CMSG_LEN(0) || header->cmsg_len > remaining) return false;
        const size_t length = header->cmsg_len - CMSG_LEN(0);
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) {
            valid = false;
        } else {
            if (length == 0u || length % sizeof(int) != 0u) valid = false;
            const unsigned char *data = control + CMSG_LEN(0);
            for (size_t n = 0u; n < length / sizeof(int); ++n) {
                int fd;
                memcpy(&fd, data + n * sizeof(fd), sizeof(fd));
                if (++count == 1u) *client = fd;
                else (void)close(fd);
            }
        }
        const size_t space = CMSG_SPACE(length);
        if (space > remaining) break; /* Final message may omit trailing padding. */
        control += space;
        remaining -= space;
    }
    return valid && count <= 1u;
}

enum ianus_executor_ipc_result_vnext ianus_executor_ipc_vnext_receive(
    struct ianus_executor_ipc_vnext *session, struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline)
{
    if (!session || !message || session->failed || session->received == UINT64_MAX)
        return IANUS_EXECUTOR_IPC_REFUSED;
    if (!before_deadline(deadline)) return IANUS_EXECUTOR_IPC_EXPIRED;
    unsigned char wire[PUBLICATION_WIRE_SIZE];
    struct iovec bytes = {.iov_base = wire, .iov_len = sizeof(wire)};
    union { struct cmsghdr align; unsigned char data[CMSG_SPACE(CONTROL_FDS * sizeof(int))]; } control = {0};
    struct msghdr incoming = {.msg_iov = &bytes, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    int flags = MSG_DONTWAIT;
#ifdef MSG_CMSG_CLOEXEC
    flags |= MSG_CMSG_CLOEXEC;
#endif
    const ssize_t count = recvmsg(session->channel, &incoming, flags);
    if (count < 0) return io_error(session);
    int client = -1;
    const bool rights = take_rights(&incoming, &client);
    enum ianus_executor_ipc_result_vnext rejection = IANUS_EXECUTOR_IPC_REFUSED;
    if (count == 0 && client < 0 && rights) rejection = IANUS_EXECUTOR_IPC_CLOSED;
    if (count >= WIRE_SIZE &&
        (incoming.msg_flags & MSG_TRUNC) == 0 && rights && matching_header(session, wire)) {
        struct ianus_executor_ipc_message_vnext decoded = {
            .kind = (enum ianus_executor_ipc_kind_vnext)wire[CODE], .client = client,
            .ack_kind = (ianus_controller_ack_kind_v1)wire[ACK_KIND],
            .disposition = (ianus_recovery_disposition_v1)wire[DISPOSITION],
            .application = (enum ianus_command_application)wire[APPLICATION],
            .stamp = {.value = get_u64(wire + STAMP)}, .generation = {.value = get_u64(wire + GENERATION)},
            .operation = {.value = get_u64(wire + OPERATION)}, .response_to = get_u64(wire + RESPONSE_TO),
            .ordinal = get_u64(wire + ORDINAL),
        };
        const bool publication = publication_kind(decoded.kind);
        if (decoded.kind == IANUS_EXECUTOR_IPC_MANAGER_ATTACHED && count == ATTACHED_WIRE_SIZE)
            memcpy(decoded.registry_sha256, wire + ATTACHED_SHA, IANUS_EXECUTOR_IPC_SHA256_BYTES);
        if ((size_t)count == wire_size(decoded.kind) &&
            (!publication || decode_publication(&decoded.publication, wire)) &&
            valid_message(session, &decoded, false) && (client < 0 || close_on_exec(client))) {
            if (before_deadline(deadline)) {
                *message = decoded;
                ++session->received;
                record_publication(session, &decoded, session->received);
                return IANUS_EXECUTOR_IPC_OK;
            }
            rejection = IANUS_EXECUTOR_IPC_EXPIRED;
        }
    }
    if (client >= 0) (void)close(client);
    session->failed = true;
    return rejection;
}
