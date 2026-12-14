#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "ianus_awg_health_vnext.h"

#include <string.h>

static bool same_binding(const struct ianus_awg_health_binding *a,
    const struct ianus_awg_health_binding *b)
{
    const struct ianus_awg_attempt *x = &a->evidence.attempt;
    const struct ianus_awg_attempt *y = &b->evidence.attempt;
    const struct ianus_awg_instance *left = &a->owner;
    const struct ianus_awg_instance *right = &b->owner;
    return x->profile.id.high == y->profile.id.high && x->profile.id.low == y->profile.id.low &&
           x->profile.revision == y->profile.revision && x->intent_revision == y->intent_revision &&
           x->serial == y->serial && a->evidence.native_instance == b->evidence.native_instance &&
           left->namespace_device == right->namespace_device && left->namespace_inode == right->namespace_inode &&
           left->group == right->group && left->ifindex == right->ifindex &&
           memcmp(left->name, right->name, sizeof(left->name)) == 0 &&
           memcmp(left->public_peer, right->public_peer, sizeof(left->public_peer)) == 0;
}

static bool fresh_handshake(const struct ianus_awg_health *health, uint64_t now_ms)
{
    return health->handshake_observed && health->handshake_ms && now_ms >= health->handshake_ms &&
           now_ms - health->handshake_ms < IANUS_AWG_HEALTH_HANDSHAKE_MS;
}

static bool probe_failed(enum ianus_awg_health_probe probe)
{
    return probe == IANUS_AWG_PROBE_FAILED || probe == IANUS_AWG_PROBE_CERTIFICATE_FAILURE ||
           probe == IANUS_AWG_PROBE_TIMEOUT || probe == IANUS_AWG_PROBE_REFUSED;
}

bool ianus_awg_health_reset(struct ianus_awg_health *health,
    const struct ianus_awg_health_binding *binding, uint64_t now_ms, uint64_t baseline_marker)
{
    if (!health || !binding || !now_ms || !binding->owner.ifindex || !binding->owner.namespace_inode ||
        !binding->owner.group || !binding->owner.name[0] || !binding->owner.public_peer[0] ||
        !memchr(binding->owner.name, '\0', sizeof(binding->owner.name)) ||
        binding->owner.pending_child || !binding->evidence.native_instance || !binding->evidence.attempt.serial ||
        (!binding->evidence.attempt.profile.id.high && !binding->evidence.attempt.profile.id.low) ||
        !binding->evidence.attempt.profile.revision) return false;
    *health = (struct ianus_awg_health){
        .current.binding = *binding, .next_ms = now_ms, .handshake_marker = baseline_marker,
        .last_marker_sample_ms = now_ms, .initialized = true,
    };
    return true;
}

bool ianus_awg_health_begin(struct ianus_awg_health *health, uint64_t now_ms,
    uint64_t expires_ms, struct ianus_awg_health_ticket *ticket)
{
    if (!health || !ticket || !health->initialized || health->pending || now_ms < health->next_ms ||
        now_ms < health->last_finish_ms || now_ms >= expires_ms ||
        now_ms > UINT64_MAX - IANUS_AWG_HEALTH_CADENCE_MS) return false;
    if (now_ms - health->next_ms >= IANUS_AWG_HEALTH_TIMEOUT_MS) health->failure_since_ms = 0u;
    uint64_t cutoff = now_ms + IANUS_AWG_HEALTH_TIMEOUT_MS;
    health->current.started_ms = now_ms;
    health->current.deadline_ms = cutoff < expires_ms ? cutoff : expires_ms;
    health->next_ms = now_ms + IANUS_AWG_HEALTH_CADENCE_MS;
    health->pending = true;
    *ticket = health->current;
    return true;
}

bool ianus_awg_health_complete(struct ianus_awg_health *health, const struct ianus_awg_health_round *round)
{
    if (!health || !round || !health->pending || round->ticket.started_ms != health->current.started_ms ||
        round->ticket.deadline_ms != health->current.deadline_ms ||
        !same_binding(&health->current.binding, &round->ticket.binding) ||
        round->finished_ms < round->ticket.started_ms) return false;
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS + 1u; ++i) {
        if (round->pending_child[i]) return false;
    }
    health->pending = false;
    health->authenticated = false;
    health->last_finish_ms = round->finished_ms;
    const uint64_t observation_ms = round->finished_ms < round->ticket.deadline_ms ?
        round->finished_ms : round->ticket.deadline_ms;
    const bool bounded_settlement = round->finished_ms - observation_ms <= IANUS_AWG_HEALTH_CLEANUP_MS;
    health->handshake_observed = bounded_settlement && round->handshake_sample_ms >= round->ticket.started_ms &&
        round->handshake_sample_ms <= observation_ms && round->handshake_sample_ms >= health->last_marker_sample_ms;
    if (health->handshake_observed && round->handshake_marker != health->handshake_marker) {
        /* An update occurred after the previous sample. Age against that
         * earliest monotonic bound, so sparse reads never refresh old proof. */
        health->handshake_ms = round->handshake_marker ? health->last_marker_sample_ms : 0u;
        health->handshake_marker = round->handshake_marker;
    }
    if (health->handshake_observed) health->last_marker_sample_ms = round->handshake_sample_ms;
    if (!fresh_handshake(health, observation_ms)) {
        health->failure_since_ms = 0u;
        health->working = false;
        return true;
    }
    if (bounded_settlement && round->authenticated_ms >= round->ticket.started_ms &&
        round->authenticated_ms <= round->finished_ms && round->authenticated_ms < round->ticket.deadline_ms &&
        (round->endpoint[0] == IANUS_AWG_PROBE_AUTHENTICATED || round->endpoint[1] == IANUS_AWG_PROBE_AUTHENTICATED)) {
        health->working = true;
        health->authenticated = true;
        health->unusable = false;
        health->failure_since_ms = 0u;
        return true;
    }
    if (!probe_failed(round->endpoint[0]) || !probe_failed(round->endpoint[1]) ||
        (round->finished_ms > round->ticket.deadline_ms &&
         round->endpoint[0] != IANUS_AWG_PROBE_TIMEOUT && round->endpoint[1] != IANUS_AWG_PROBE_TIMEOUT)) {
        health->failure_since_ms = 0u;
        return true;
    }
    if (!health->failure_since_ms) health->failure_since_ms = observation_ms;
    if (observation_ms - health->failure_since_ms >= IANUS_AWG_HEALTH_FAILURE_MS) {
        health->unusable = true;
        health->working = false;
    }
    return true;
}

void ianus_awg_health_forget_round(struct ianus_awg_health *health)
{
    health->pending = false;
    health->failure_since_ms = 0u;
    health->authenticated = false;
    health->working = false;
}

struct ianus_awg_health_status ianus_awg_health_status(const struct ianus_awg_health *health,
    uint64_t now_ms)
{
    if (!health || !health->initialized || now_ms < health->last_finish_ms ||
        (now_ms >= health->next_ms && now_ms - health->next_ms >= IANUS_AWG_HEALTH_TIMEOUT_MS))
        return (struct ianus_awg_health_status){0};
    const bool fresh = fresh_handshake(health, now_ms);
    return (struct ianus_awg_health_status){ .handshake_fresh = fresh, .working = fresh && health->working,
        .probe_degraded = fresh && health->failure_since_ms != 0u, .unusable = health->unusable,
        .authenticated = fresh && health->authenticated };
}

#if defined(__linux__)

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CURL_TOOL "/usr/bin/curl"

struct curl_target {
    char url[368];
    char resolve[280];
};

struct curl_child {
    pid_t pid;
    enum ianus_awg_health_probe result;
    uint64_t authenticated_ms;
    bool timeout;
};

static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L || (uint64_t)now.tv_sec > (UINT64_MAX - 1000u) / 1000u) return 0u;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static bool address_label(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

static bool prepare_target(const struct ianus_awg_health_endpoint *endpoint, struct curl_target *target)
{
    if (!endpoint->port || !endpoint->hostname || !endpoint->path) return false;
    const size_t name_size = strnlen(endpoint->hostname, 254u);
    const size_t path_size = strnlen(endpoint->path, 100u);
    if (!name_size || name_size >= 254u || !address_label(endpoint->hostname[0]) ||
        !address_label(endpoint->hostname[name_size - 1u]) || !path_size || path_size >= 100u ||
        endpoint->path[0] != '/') return false;
    for (size_t i = 0u; i < name_size; ++i) {
        const char c = endpoint->hostname[i];
        if (!address_label(c) && c != '.' && c != '-') return false;
    }
    for (size_t i = 0u; i < path_size; ++i) {
        const unsigned char c = (unsigned char)endpoint->path[i];
        if (c <= 0x20u || c >= 0x7fu || c == '#' || c == '\\') return false;
    }
    const uint32_t a = endpoint->address;
    /* Keep an unresolved service unevaluated. Never let curl resolve it on
     * another path. Its independent sibling may still authenticate. */
    if (a == 0u) return true;
    int size = snprintf(target->url, sizeof(target->url), "https://%s:%u%s",
        endpoint->hostname, (unsigned int)endpoint->port, endpoint->path);
    if (size <= 0 || (size_t)size >= sizeof(target->url)) return false;
    size = snprintf(target->resolve, sizeof(target->resolve), "%s:%u:%u.%u.%u.%u",
        endpoint->hostname, (unsigned int)endpoint->port, (unsigned int)(a >> 24u),
        (unsigned int)((a >> 16u) & 255u), (unsigned int)((a >> 8u) & 255u), (unsigned int)(a & 255u));
    return size > 0 && (size_t)size < sizeof(target->resolve);
}

static pid_t start_probe(char *interface, struct curl_target *target, int sink)
{
    char *const argv[] = { CURL_TOOL, "--disable", "--globoff", "--ipv4", "--interface", interface, "--resolve", target->resolve,
        "--silent", "--head", "--http1.1", "--fail", "--proxy", "", "--noproxy", "*",
        "--proto", "=https", "--max-time", "5", "--output", "/dev/null", "--user-agent", "",
        "--", target->url, NULL };
    char *const environment[] = { "LC_ALL=C", NULL };
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child != 0) return child;
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0ul, 0ul, 0ul) || getppid() != parent ||
        dup2(sink, STDIN_FILENO) < 0 || dup2(sink, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0 ||
        syscall(SYS_close_range, 3u, UINT_MAX, 0u) != 0) _exit(126);
    execve(CURL_TOOL, argv, environment);
    _exit(127);
}

static enum ianus_awg_health_probe curl_exit(int status)
{
    if (!WIFEXITED(status)) return IANUS_AWG_PROBE_UNKNOWN;
    switch (WEXITSTATUS(status)) {
    case 0: return IANUS_AWG_PROBE_AUTHENTICATED;
    case 7:
    case 22: return IANUS_AWG_PROBE_REFUSED;
    case 28: return IANUS_AWG_PROBE_TIMEOUT;
    case 35:
    case 52:
    case 55:
    case 56: return IANUS_AWG_PROBE_FAILED;
    case 60: return IANUS_AWG_PROBE_CERTIFICATE_FAILURE;
    default: return IANUS_AWG_PROBE_UNKNOWN;
    }
}

static void inspect_child(struct curl_child *child, uint64_t cutoff)
{
    if (child->pid <= 0) return;
    int status = 0;
    const pid_t observed = waitpid(child->pid, &status, WNOHANG);
    if (observed == child->pid) {
        const uint64_t now = monotonic_ms();
        child->pid = 0;
        if (now == 0u) return;
        const enum ianus_awg_health_probe terminal = curl_exit(status);
        if (now < cutoff) {
            child->result = terminal;
            if (terminal == IANUS_AWG_PROBE_AUTHENTICATED) child->authenticated_ms = now;
        }
        else if (terminal != IANUS_AWG_PROBE_UNKNOWN ||
            (child->timeout && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL))
            child->result = IANUS_AWG_PROBE_TIMEOUT;
    } else if (observed < 0 && errno == ECHILD) child->pid = 0;
}

static void collect_children(struct curl_child children[IANUS_AWG_HEALTH_ENDPOINTS],
    uint64_t expires, uint64_t cutoff, bool stop_on_success)
{
    uint64_t now = monotonic_ms();
    while (now != 0u && now < expires) {
        inspect_child(&children[0], cutoff);
        inspect_child(&children[1], cutoff);
        if (!children[0].pid && !children[1].pid) return;
        if (stop_on_success && (children[0].authenticated_ms || children[1].authenticated_ms)) return;
        const uint64_t ms = expires - now;
        const struct timespec delay = { .tv_nsec = (long)(ms < 10u ? ms : 10u) * 1000000L };
        (void)nanosleep(&delay, NULL);
        now = monotonic_ms();
    }
}

static void run_children(char *interface, struct curl_target targets[IANUS_AWG_HEALTH_ENDPOINTS],
    uint64_t cutoff, struct ianus_awg_instance *owner, struct ianus_awg_health_round *round,
    bool (*claim)(void *), void *context, void (*release)(void *))
{
    int sink = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (sink >= 0 && sink < 3) {
        const int moved = fcntl(sink, F_DUPFD_CLOEXEC, 3);
        (void)close(sink);
        sink = moved;
    }
    if (sink < 0) return;
    struct curl_child children[IANUS_AWG_HEALTH_ENDPOINTS] = {0};
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        if (!targets[i].url[0] || (claim && !claim(context))) continue;
        const uint64_t now = monotonic_ms();
        if (now != 0u && now < cutoff) children[i].pid = start_probe(interface, &targets[i], sink);
        if (release) release(context);
        if (children[i].pid < 0) children[i].pid = 0;
    }
    (void)close(sink);
    collect_children(children, cutoff, cutoff, true);
    if ((children[0].pid || children[1].pid) &&
        (children[0].authenticated_ms || children[1].authenticated_ms)) {
        /* A silent sibling can consume the rest of the round. Capture the
         * handshake induced by the successful request while it is timely. */
        uint64_t marker = 0u;
        if (ianus_awg_runtime_handshake(owner, cutoff, &marker) == IANUS_AWG_RUNTIME_APPLIED) {
            const uint64_t observed = monotonic_ms();
            if (observed >= round->ticket.started_ms && observed < cutoff) {
                round->handshake_sample_ms = observed;
                round->handshake_marker = marker;
            }
        }
        collect_children(children, cutoff, cutoff, false);
    }
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        inspect_child(&children[i], cutoff);
        if (children[i].pid > 0) {
            const uint64_t now = monotonic_ms();
            children[i].timeout = kill(children[i].pid, SIGKILL) == 0 && now >= cutoff;
        }
    }
    collect_children(children, cutoff + IANUS_AWG_HEALTH_CLEANUP_MS, cutoff, false);
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        round->endpoint[i] = children[i].result;
        if (children[i].authenticated_ms != 0u &&
            (!round->authenticated_ms || children[i].authenticated_ms < round->authenticated_ms))
            round->authenticated_ms = children[i].authenticated_ms;
        round->pending_child[i] = children[i].pid;
    }
}

bool ianus_awg_health_run_guarded(const struct ianus_awg_health_ticket *ticket,
    const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_awg_health_round *round, bool (*claim)(void *), void *context, void (*release)(void *))
{
    if (!ticket || !endpoints || !round || (claim == NULL) != (release == NULL) ||
        !ticket->started_ms || ticket->deadline_ms <= ticket->started_ms ||
        ticket->deadline_ms - ticket->started_ms > IANUS_AWG_HEALTH_TIMEOUT_MS ||
        ticket->deadline_ms > UINT64_MAX - IANUS_AWG_HEALTH_CLEANUP_MS ||
        !memchr(ticket->binding.owner.name, '\0', sizeof(ticket->binding.owner.name))) return false;
    *round = (struct ianus_awg_health_round){ .ticket = *ticket };
    struct curl_target targets[IANUS_AWG_HEALTH_ENDPOINTS] = {0};
    const uint64_t start = monotonic_ms();
    const uint64_t cutoff = ticket->deadline_ms;
    if (start >= ticket->started_ms && start < cutoff && prepare_target(&endpoints[0], &targets[0]) &&
        prepare_target(&endpoints[1], &targets[1]) && strcasecmp(endpoints[0].hostname, endpoints[1].hostname) != 0) {
        struct ianus_awg_instance owned = ticket->binding.owner;
        uint64_t previous = 0u;
        if (ianus_awg_runtime_handshake(&owned, cutoff, &previous) == IANUS_AWG_RUNTIME_APPLIED) {
            const uint64_t sample = monotonic_ms();
            char interface[sizeof(owned.name) + 3u];
            const int size = snprintf(interface, sizeof(interface), "if!%s", owned.name);
            if (sample >= start && sample < cutoff && size > 0 && (size_t)size < sizeof(interface)) {
                run_children(interface, targets, cutoff, &owned, round, claim, context, release);
                const uint64_t now = monotonic_ms();
                const bool settled = round->pending_child[0] == 0 && round->pending_child[1] == 0;
                const uint64_t latest = cutoff + IANUS_AWG_HEALTH_CLEANUP_MS;
                uint64_t marker = 0u;
                bool identity_confirmed = false;
                if (settled && !owned.pending_child && now >= sample && now < latest &&
                    ianus_awg_runtime_handshake(&owned, now < cutoff ? cutoff : latest, &marker) ==
                        IANUS_AWG_RUNTIME_APPLIED) {
                    const uint64_t end = monotonic_ms();
                    if (end >= now && end < latest) {
                        identity_confirmed = true;
                        if (end < cutoff || !round->handshake_sample_ms) {
                            round->handshake_sample_ms = end < cutoff ? end : sample;
                            round->handshake_marker = end < cutoff ? marker : previous;
                        }
                    }
                }
                if (!identity_confirmed) round->handshake_sample_ms = 0u;
            }
        }
        round->pending_child[IANUS_AWG_HEALTH_ENDPOINTS] = owned.pending_child;
    }
    round->finished_ms = monotonic_ms();
    if (!round->handshake_sample_ms) {
        round->endpoint[0] = IANUS_AWG_PROBE_UNKNOWN;
        round->endpoint[1] = IANUS_AWG_PROBE_UNKNOWN;
    }
    return round->finished_ms >= ticket->started_ms;
}

bool ianus_awg_health_reap(struct ianus_awg_health_round *round)
{
    if (!round) return false;
    bool settled = true;
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS + 1u; ++i) {
        const pid_t pid = round->pending_child[i];
        if (pid <= 0) continue;
        const pid_t result = waitpid(pid, NULL, WNOHANG);
        if (result == pid || (result < 0 && errno == ECHILD)) round->pending_child[i] = 0;
        else {
            if (result == 0) (void)kill(pid, SIGKILL);
            settled = false;
        }
    }
    return settled;
}

#else

bool ianus_awg_health_run_guarded(const struct ianus_awg_health_ticket *ticket,
    const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_awg_health_round *round, bool (*claim)(void *), void *context, void (*release)(void *))
{
    (void)ticket;
    (void)endpoints;
    (void)round;
    (void)claim;
    (void)context;
    (void)release;
    return false;
}

bool ianus_awg_health_reap(struct ianus_awg_health_round *round)
{
    (void)round;
    return false;
}

#endif

bool ianus_awg_health_run(const struct ianus_awg_health_ticket *ticket,
    const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_awg_health_round *round)
{
    return ianus_awg_health_run_guarded(ticket, endpoints, round, NULL, NULL, NULL);
}
