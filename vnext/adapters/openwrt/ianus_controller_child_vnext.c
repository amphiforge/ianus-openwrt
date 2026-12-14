#define _POSIX_C_SOURCE 200809L
#include "ianus_controller_child_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define IDENTITY_PREFIX "--ianus-controller-v1="
enum { IDENTITY_HEX = 16u, IDENTITY_ARGS_MAX = 16u,
       IDENTITY_TOKEN_SIZE = sizeof(IDENTITY_PREFIX) + 4u * IDENTITY_HEX + 1u };

static bool valid_identity(const ianus_respawn_permit_v1 *identity)
{
    return identity && identity->contract_version == IANUS_SUPERVISOR_COORDINATOR_V1_VERSION &&
        identity->boot_id != 0u && identity->runtime_id != 0u && identity->permit_id != 0u &&
        identity->attempt <= IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS &&
        ((identity->attempt == 0u) == (identity->incident_id == 0u));
}

static bool parse_hex(const char *text, uint64_t *out)
{
    uint64_t value = 0u;
    for (size_t i = 0u; i < IDENTITY_HEX; ++i) {
        const char c = text[i];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a') + 10u;
        else return false;
        value = (value << 4u) | digit;
    }
    *out = value;
    return true;
}

bool ianus_controller_child_vnext_parse_identity_argument(const char *token, ianus_respawn_permit_v1 *identity)
{
    const size_t prefix = sizeof(IDENTITY_PREFIX) - 1u;
    if (!identity || !token || strnlen(token, IDENTITY_TOKEN_SIZE) != IDENTITY_TOKEN_SIZE - 1u ||
        memcmp(token, IDENTITY_PREFIX, prefix) != 0 || token[prefix] < '0' || token[prefix] > '3') return false;
    const char *fields = token + prefix + 1u;
    ianus_respawn_permit_v1 parsed = {.contract_version = IANUS_SUPERVISOR_COORDINATOR_V1_VERSION,
        .attempt = (uint8_t)(token[prefix] - '0')};
    if (!parse_hex(fields, &parsed.boot_id) || !parse_hex(fields + IDENTITY_HEX, &parsed.incident_id) ||
        !parse_hex(fields + 2u * IDENTITY_HEX, &parsed.runtime_id) ||
        !parse_hex(fields + 3u * IDENTITY_HEX, &parsed.permit_id) || !valid_identity(&parsed)) return false;
    *identity = parsed;
    return true;
}

static void close_channel(int *fd)
{
    if (*fd >= 0) (void)close(*fd);
    *fd = -1;
}

static bool make_channels(int *channel, int *child_channel)
{
    int pair[2];
#ifdef __linux__
    int type = SOCK_SEQPACKET;
#else
    /* Host-only spawn fixture on systems without AF_UNIX SOCK_SEQPACKET. */
    int type = SOCK_STREAM;
#endif
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    if (socketpair(AF_UNIX, type, 0, pair) != 0) return false;
    /* Both sources must be distinct from the child destination descriptor. */
    *channel = fcntl(pair[0], F_DUPFD_CLOEXEC, IANUS_CONTROLLER_CHILD_CHANNEL_FD + 1);
    *child_channel = fcntl(pair[1], F_DUPFD_CLOEXEC, IANUS_CONTROLLER_CHILD_CHANNEL_FD + 1);
    (void)close(pair[0]);
    (void)close(pair[1]);
    return *channel >= 0 && *child_channel >= 0 &&
        fcntl(*channel, F_SETFL, O_NONBLOCK) == 0 &&
        fcntl(*child_channel, F_SETFL, O_NONBLOCK) == 0;
}

static ianus_spawn_reserve_result_v1 reserve_child(struct ianus_controller_child_vnext *child,
    const ianus_respawn_permit_v1 *permit)
{
    if (!child || !valid_identity(permit) || child->reserved || child->pending || child->pid > 0 ||
        child->custody_lost || permit->boot_id != child->boot_id ||
        permit->runtime_id <= child->permit.runtime_id || permit->permit_id <= child->permit.permit_id)
        return IANUS_SPAWN_RESERVE_CAPACITY_FAILURE;
    if (make_channels(&child->channel, &child->child_channel)) {
        if (posix_spawn_file_actions_init(&child->actions) == 0) {
            const bool configured = posix_spawn_file_actions_adddup2(&child->actions,
                    child->child_channel, IANUS_CONTROLLER_CHILD_CHANNEL_FD) == 0 &&
                posix_spawn_file_actions_addclose(&child->actions, child->child_channel) == 0 &&
                posix_spawn_file_actions_addclose(&child->actions, child->channel) == 0;
            if (configured) {
                child->permit = *permit;
                child->reserved = true;
                return IANUS_SPAWN_RESERVE_OK;
            }
            (void)posix_spawn_file_actions_destroy(&child->actions);
        }
    }
    close_channel(&child->child_channel);
    close_channel(&child->channel);
    return IANUS_SPAWN_RESERVE_CAPACITY_FAILURE;
}

static ianus_spawn_reserve_result_v1 reserve(void *context, const ianus_respawn_permit_v1 *permit)
{
    return permit && permit->attempt != 0u ? reserve_child(context, permit) : IANUS_SPAWN_RESERVE_CAPACITY_FAILURE;
}

static void abort_reserved(void *context)
{
    struct ianus_controller_child_vnext *child = context;
    if (!child || !child->reserved) return;
    (void)posix_spawn_file_actions_destroy(&child->actions);
    close_channel(&child->child_channel);
    close_channel(&child->channel);
    child->reserved = false;
}

static int spawn_child(struct ianus_controller_child_vnext *child, pid_t *pid)
{
    if (child->identity_argv_count == 0u)
        return posix_spawn(pid, child->executable, &child->actions, NULL, child->argv, child->envp);
    const ianus_respawn_permit_v1 *identity = &child->permit;
    char token[IDENTITY_TOKEN_SIZE];
    const int size = snprintf(token, sizeof(token),
        IDENTITY_PREFIX "%u%016" PRIx64 "%016" PRIx64 "%016" PRIx64 "%016" PRIx64,
        (unsigned)identity->attempt, identity->boot_id, identity->incident_id, identity->runtime_id, identity->permit_id);
    if (size != (int)sizeof(token) - 1) return EINVAL;
    char *argv[IDENTITY_ARGS_MAX + 2u];
    memcpy(argv, child->argv, child->identity_argv_count * sizeof(argv[0]));
    argv[child->identity_argv_count] = token;
    argv[child->identity_argv_count + 1u] = NULL;
    return posix_spawn(pid, child->executable, &child->actions, NULL, argv, child->envp);
}

static void publish_reserved(void *context)
{
    struct ianus_controller_child_vnext *child = context;
    if (!child || !child->reserved) return;
    child->reserved = false;
    pid_t pid = 0;
    const int result = spawn_child(child, &pid);
    (void)posix_spawn_file_actions_destroy(&child->actions);
    close_channel(&child->child_channel);
    if (result == 0 && pid > 0) {
        child->pid = pid;
        child->pending_kind = IANUS_SPAWN_STARTED;
    } else {
        close_channel(&child->channel);
        if (result == 0) {
            child->custody_lost = true;
            return;
        }
        child->pending_kind = IANUS_SPAWN_FAILED;
    }
    child->pending = true;
}

bool ianus_controller_child_vnext_init(struct ianus_controller_child_vnext *child,
    uint64_t boot_id, const char *executable, char *const argv[], char *const envp[])
{
    if (!child || boot_id == 0u || !executable || executable[0] != '/' || !argv || !argv[0] || !envp)
        return false;
    *child = (struct ianus_controller_child_vnext){
        .boot_id = boot_id, .executable = executable, .argv = argv, .envp = envp,
        .channel = -1, .child_channel = -1,
    };
    return true;
}

bool ianus_controller_child_vnext_enable_identity_argument(struct ianus_controller_child_vnext *child)
{
    if (!child || !child->argv || child->permit.runtime_id != 0u || child->initial_requested) return false;
    size_t count = 0u;
    while (count <= IDENTITY_ARGS_MAX && child->argv[count] != NULL) ++count;
    if (count == 0u || count > IDENTITY_ARGS_MAX) return false;
    child->identity_argv_count = count;
    return true;
}

bool ianus_controller_child_vnext_start_initial(struct ianus_controller_child_vnext *child,
    uint64_t runtime_id, uint64_t permit_id)
{
    if (!child || child->boot_id == 0u || child->initial_requested || child->permit.runtime_id != 0u ||
        child->reserved || child->pending || child->pid != 0 || child->custody_lost ||
        runtime_id == 0u || permit_id == 0u) return false;
    const ianus_respawn_permit_v1 identity = {.contract_version = IANUS_SUPERVISOR_COORDINATOR_V1_VERSION,
        .boot_id = child->boot_id, .runtime_id = runtime_id, .permit_id = permit_id};
    child->initial_requested = true;
    if (reserve_child(child, &identity) == IANUS_SPAWN_RESERVE_OK) {
        publish_reserved(child);
    } else {
        child->permit = identity;
        child->pending_kind = IANUS_SPAWN_FAILED;
        child->pending = true;
    }
    return true;
}

ianus_supervisor_spawn_port_v1 ianus_controller_child_vnext_port(struct ianus_controller_child_vnext *child)
{
    return (ianus_supervisor_spawn_port_v1){
        .context = child, .reserve = reserve, .abort_reserved = abort_reserved,
        .publish_reserved = publish_reserved,
    };
}

enum ianus_controller_child_observation_vnext ianus_controller_child_vnext_observe(
    struct ianus_controller_child_vnext *child, ianus_monotonic_stamp now, ianus_normalized_spawn_fact_v1 *fact)
{
    if (!child || child->custody_lost) return IANUS_CONTROLLER_CHILD_CUSTODY_LOST;
    if (!fact || now.value == 0u) return IANUS_CONTROLLER_CHILD_NO_FACT;
    if (!child->pending) {
        if (child->pid <= 0) return IANUS_CONTROLLER_CHILD_NO_FACT;
        int status;
        const pid_t observed = waitpid(child->pid, &status, WNOHANG);
        if (observed == 0 || (observed < 0 && errno == EINTR)) return IANUS_CONTROLLER_CHILD_NO_FACT;
        if (observed == child->pid && !WIFEXITED(status) && !WIFSIGNALED(status))
            return IANUS_CONTROLLER_CHILD_NO_FACT;
        close_channel(&child->channel);
        if (observed != child->pid) {
            child->custody_lost = true;
            return IANUS_CONTROLLER_CHILD_CUSTODY_LOST;
        }
        child->pid = 0;
        child->pending_kind = IANUS_SPAWN_UNEXPECTED_STOP;
    }
    child->pending = false;
    const ianus_respawn_permit_v1 *permit = &child->permit;
    *fact = (ianus_normalized_spawn_fact_v1){
        .contract_version = permit->contract_version, .boot_id = permit->boot_id,
        .incident_id = permit->incident_id, .attempt = permit->attempt,
        .runtime_id = permit->runtime_id, .permit_id = permit->permit_id,
        .kind = child->pending_kind, .observation_stamp = now,
    };
    return IANUS_CONTROLLER_CHILD_FACT;
}

int ianus_controller_child_vnext_channel(const struct ianus_controller_child_vnext *child,
    const ianus_respawn_permit_v1 *permit)
{
    if (!child || !permit || child->pending || child->pid <= 0 || child->custody_lost) return -1;
    const ianus_respawn_permit_v1 *current = &child->permit;
    return permit->contract_version == current->contract_version && permit->boot_id == current->boot_id &&
        permit->incident_id == current->incident_id && permit->attempt == current->attempt &&
        permit->runtime_id == current->runtime_id && permit->permit_id == current->permit_id ?
        child->channel : -1;
}
