#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "ianus_ipv4_effect_vnext.h"

#include <string.h>

#if defined(__linux__)

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define IP_TOOL "/usr/libexec/ip-full"
#define NFT_TOOL "/usr/sbin/nft"
#define CLEANUP_MS UINT64_C(750)

enum provider_outcome {
    PROVIDER_COMPLETE,
    PROVIDER_REFUSED,
    PROVIDER_REVOKED,
    PROVIDER_UNAVAILABLE,
    PROVIDER_TIMEOUT,
    PROVIDER_UNKNOWN,
};

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 ||
        ts.tv_nsec >= 1000000000L || (uint64_t)ts.tv_sec > (UINT64_MAX - 1000u) / 1000u) return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static bool current(uint64_t deadline)
{
    const uint64_t now = monotonic_ms();
    return now != 0u && now < deadline;
}

static int own_descriptor(int fd)
{
    if (fd < 0 || fd >= 3) return fd;
    const int held = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    (void)close(fd);
    return held;
}

static int sealed_input(const char *bytes, size_t size, uint64_t deadline)
{
    int fd = own_descriptor(memfd_create("ianus-ipv4-plan", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (fd < 0) return -1;
    size_t sent = 0u;
    while (sent < size && current(deadline)) {
        const ssize_t n = write(fd, bytes + sent, size - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sent += (size_t)n;
    }
    const int seals = F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK;
    if (sent == size && fcntl(fd, F_ADD_SEALS, seals) == 0 && fcntl(fd, F_GET_SEALS) == seals &&
        lseek(fd, 0, SEEK_SET) == 0 && current(deadline)) return fd;
    (void)close(fd);
    return -1;
}

static pid_t start_provider(const char *program, char *const argv[], int input, int sink)
{
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child != 0) return child;
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0ul, 0ul, 0ul) != 0 || getppid() != parent ||
        dup2(input, STDIN_FILENO) < 0 || dup2(sink, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0 ||
        syscall(SYS_close_range, 3u, UINT_MAX, 0u) != 0) _exit(126);
    char *const environment[] = { "LC_ALL=C", NULL };
    execve(program, argv, environment);
    _exit(127);
}

static bool observe_child(struct ianus_ipv4_effect *effect, int *status, bool *known)
{
    const pid_t child = effect->pending_child;
    const pid_t result = waitpid(child, status, WNOHANG);
    if (result == child) {
        effect->pending_child = 0;
        if (effect->health_dispatched && !effect->ip_retire_dispatched) effect->health_child_reaped = true;
        *known = true;
    } else if (result < 0 && errno == ECHILD) effect->pending_child = 0;
    return effect->pending_child == 0;
}

static bool wait_provider(struct ianus_ipv4_effect *effect, int *status, bool *known, uint64_t deadline)
{
    while (current(deadline)) {
        if (observe_child(effect, status, known)) return current(deadline);
        const struct timespec delay = { .tv_nsec = 5000000L };
        (void)nanosleep(&delay, NULL);
    }
    return false;
}

static enum provider_outcome run_provider(struct ianus_ipv4_effect *effect, const char *program,
    char *const argv[], int input, uint64_t deadline, bool *dispatched,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!current(deadline)) return PROVIDER_TIMEOUT;
    if (lseek(input, 0, SEEK_SET) != 0) return PROVIDER_UNAVAILABLE;
    const int sink = own_descriptor(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    if (sink < 0) return PROVIDER_UNAVAILABLE;
    if (permit && !permit(context)) {
        (void)close(sink);
        return PROVIDER_REVOKED;
    }
    const pid_t child = current(deadline) ? start_provider(program, argv, input, sink) : -1;
    if (child > 0) {
        effect->pending_child = child;
        if (dispatched) *dispatched = true;
    }
    if (permit) release(context);
    (void)close(sink);
    if (child <= 0) return current(deadline) ? PROVIDER_UNAVAILABLE : PROVIDER_TIMEOUT;

    int status = 0;
    bool known = false;
    if (wait_provider(effect, &status, &known, deadline)) {
        if (!known || !WIFEXITED(status)) return PROVIDER_UNKNOWN;
        if (WEXITSTATUS(status) == 0) return PROVIDER_COMPLETE;
        if (WEXITSTATUS(status) == 126 || WEXITSTATUS(status) == 127) return PROVIDER_UNAVAILABLE;
        return PROVIDER_REFUSED;
    }
    if (effect->pending_child && !observe_child(effect, &status, &known)) {
        if (effect->pending_child > 0) (void)kill(effect->pending_child, SIGKILL);
        (void)wait_provider(effect, &status, &known, deadline + CLEANUP_MS);
    }
    return effect->pending_child == 0 ? PROVIDER_TIMEOUT : PROVIDER_UNKNOWN;
}

static enum ianus_ipv4_effect_result failure(const struct ianus_ipv4_effect *effect,
    enum provider_outcome result, bool dispatched)
{
    if (effect->pending_child || result == PROVIDER_UNKNOWN || (dispatched && result != PROVIDER_TIMEOUT))
        return IANUS_IPV4_EFFECT_UNKNOWN;
    switch (result) {
    case PROVIDER_TIMEOUT: return IANUS_IPV4_EFFECT_TIMEOUT;
    case PROVIDER_UNAVAILABLE: return IANUS_IPV4_EFFECT_UNAVAILABLE;
    default: return IANUS_IPV4_EFFECT_REFUSED;
    }
}

static enum ianus_ipv4_effect_result census_error(enum ianus_ipv4_runtime_census_result value, uint64_t deadline)
{
    if (!current(deadline)) return IANUS_IPV4_EFFECT_TIMEOUT;
    return value == IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN ?
        IANUS_IPV4_EFFECT_UNKNOWN : IANUS_IPV4_EFFECT_REFUSED;
}

static enum ianus_ipv4_effect_result install_ip_stage(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *expected, bool *dispatched, bool *confirmed,
    const char *scratch, size_t size, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    const int sealed = sealed_input(scratch, size, deadline);
    if (sealed < 0) return current(deadline) ? IANUS_IPV4_EFFECT_UNAVAILABLE : IANUS_IPV4_EFFECT_TIMEOUT;
    char *argv[] = { IP_TOOL, "-4", "-batch", "-", NULL };
    const enum provider_outcome result = run_provider(effect, IP_TOOL, argv, sealed, deadline,
        dispatched, permit, context, release);
    (void)close(sealed);
    if (result != PROVIDER_COMPLETE) {
        effect->unresolved = *dispatched || effect->pending_child != 0;
        return failure(effect, result, *dispatched);
    }
    *confirmed = ianus_ipv4_runtime_observe_ip(expected, deadline) == IANUS_IPV4_RUNTIME_CENSUS_EXACT;
    effect->unresolved = !*confirmed;
    return *confirmed ? IANUS_IPV4_EFFECT_IP_PREPARED : IANUS_IPV4_EFFECT_UNKNOWN;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_settle_wan_dns(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !successor || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved || effect->wan_dns_dispatched) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (!effect->ip_dispatched || !effect->ip_confirmed || !effect->nft_acknowledged ||
        effect->ip_retire_dispatched || effect->ip_retired) return IANUS_IPV4_EFFECT_REFUSED;
    size_t size;
    if (!ianus_ipv4_runtime_render_wan_dns_ip(&effect->plan, successor, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (ianus_ipv4_runtime_observe_ip(&effect->plan, deadline) != IANUS_IPV4_RUNTIME_CENSUS_EXACT) {
        effect->unresolved = true;
        effect->ip_confirmed = false;
        return IANUS_IPV4_EFFECT_UNKNOWN;
    }
    effect->pending_dns_roles = successor->request.dns;
    bool confirmed = false;
    const enum ianus_ipv4_effect_result result = install_ip_stage(effect, successor, &effect->wan_dns_dispatched, &confirmed,
        scratch, size, deadline, permit, context, release);
    if (confirmed) effect->plan = *successor;
    if (effect->wan_dns_dispatched && !confirmed) {
        effect->ip_confirmed = false;
        return IANUS_IPV4_EFFECT_UNKNOWN;
    }
    effect->wan_dns_dispatched = false;
    effect->pending_dns_roles = (struct ianus_dns_runtime_roles){0};
    return result;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_settle_health(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !successor || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved || effect->wan_dns_dispatched || effect->health_dispatched)
        return IANUS_IPV4_EFFECT_UNKNOWN;
    if (!effect->ip_dispatched || !effect->ip_confirmed || !effect->nft_acknowledged ||
        effect->ip_retire_dispatched || effect->ip_retired) return IANUS_IPV4_EFFECT_REFUSED;
    size_t size;
    if (!ianus_ipv4_runtime_render_health_ip(&effect->plan, successor, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (ianus_awg_runtime_inspect(&effect->plan.request.awg, deadline) != IANUS_AWG_RUNTIME_APPLIED ||
        ianus_ipv4_runtime_observe_ip(&effect->plan, deadline) != IANUS_IPV4_RUNTIME_CENSUS_EXACT) {
        effect->unresolved = true;
        effect->ip_confirmed = false;
        return IANUS_IPV4_EFFECT_UNKNOWN;
    }
    effect->pending_health_count = successor->request.health_count;
    memcpy(effect->pending_health, successor->request.health,
        effect->pending_health_count * sizeof(effect->pending_health[0]));
    bool confirmed = false;
    const enum ianus_ipv4_effect_result result = install_ip_stage(effect, successor, &effect->health_dispatched,
        &confirmed, scratch, size, deadline, permit, context, release);
    if (effect->health_dispatched &&
        (!confirmed || ianus_awg_runtime_inspect(&successor->request.awg, deadline) != IANUS_AWG_RUNTIME_APPLIED)) {
        effect->unresolved = true;
        effect->ip_confirmed = false;
        return IANUS_IPV4_EFFECT_UNKNOWN;
    }
    if (confirmed) {
        effect->plan = *successor;
        effect->plan.request.overrides = NULL;
    }
    effect->health_dispatched = false;
    effect->health_child_reaped = false;
    effect->pending_health_count = 0u;
    memset(effect->pending_health, 0, sizeof(effect->pending_health));
    return result;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_prepare_ip(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !plan || plan->request.mode != IANUS_IPV4_MODE_SPLIT || !permit || !release ||
        deadline > UINT64_MAX - CLEANUP_MS) return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (effect->outer_dispatched || effect->ip_dispatched || effect->nft_dispatched) return IANUS_IPV4_EFFECT_REFUSED;
    size_t size = 0u;
    if (!ianus_ipv4_runtime_render_ip(plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    const enum ianus_ipv4_runtime_census_result census = ianus_ipv4_runtime_observe_ip(plan, deadline);
    if (census != IANUS_IPV4_RUNTIME_CENSUS_EMPTY) return census_error(census, deadline);
    effect->plan = *plan;
    return install_ip_stage(effect, &effect->plan, &effect->ip_dispatched, &effect->ip_confirmed,
        scratch, size, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_prepare_outer(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !plan || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (effect->outer_dispatched || effect->ip_dispatched || effect->nft_dispatched) return IANUS_IPV4_EFFECT_REFUSED;
    struct ianus_ipv4_runtime_plan outer;
    size_t size = 0u;
    if (!ianus_ipv4_runtime_outer_plan(plan, &outer) ||
        !ianus_ipv4_runtime_render_outer(plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    const enum ianus_ipv4_runtime_census_result census = ianus_ipv4_runtime_observe_ip(plan, deadline);
    if (census != IANUS_IPV4_RUNTIME_CENSUS_EMPTY) return census_error(census, deadline);
    effect->plan = *plan;
    const enum ianus_ipv4_effect_result result = install_ip_stage(effect, &outer, &effect->outer_dispatched,
        &effect->outer_confirmed, scratch, size, deadline, permit, context, release);
    return result == IANUS_IPV4_EFFECT_IP_PREPARED ? IANUS_IPV4_EFFECT_OUTER_PREPARED : result;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_complete_ip(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS) return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (!effect->outer_dispatched || !effect->outer_confirmed || effect->ip_dispatched || effect->nft_dispatched)
        return IANUS_IPV4_EFFECT_REFUSED;
    struct ianus_ipv4_runtime_plan outer;
    size_t size = 0u;
    if (!ianus_ipv4_runtime_outer_plan(&effect->plan, &outer) ||
        !ianus_ipv4_runtime_render_after_outer(&effect->plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    const enum ianus_ipv4_runtime_census_result census = ianus_ipv4_runtime_observe_ip(&outer, deadline);
    if (census != IANUS_IPV4_RUNTIME_CENSUS_EXACT) {
        effect->outer_confirmed = false;
        effect->unresolved = true;
        return census_error(census, deadline);
    }
    return install_ip_stage(effect, &effect->plan, &effect->ip_dispatched, &effect->ip_confirmed,
        scratch, size, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_restore_wan_default(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved || effect->wan_dns_dispatched || effect->health_dispatched)
        return IANUS_IPV4_EFFECT_UNKNOWN;
    if (!effect->outer_dispatched || !effect->outer_confirmed || !effect->ip_dispatched || !effect->ip_confirmed ||
        !effect->nft_dispatched || !effect->nft_acknowledged || effect->ip_retire_dispatched || effect->ip_retired)
        return IANUS_IPV4_EFFECT_REFUSED;
    size_t size = 0u;
    if (!ianus_ipv4_runtime_render_wan_default_add(&effect->plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (ianus_awg_runtime_inspect(&effect->plan.request.awg, deadline) != IANUS_AWG_RUNTIME_APPLIED)
        return census_error(IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN, deadline);
    const enum ianus_ipv4_runtime_census_result census = ianus_ipv4_runtime_observe_wan_default(&effect->plan, deadline);
    if (census != IANUS_IPV4_RUNTIME_CENSUS_PARTIAL) return census_error(census, deadline);
    bool dispatched = false;
    bool confirmed = false;
    const enum ianus_ipv4_effect_result result = install_ip_stage(effect, &effect->plan, &dispatched, &confirmed,
        scratch, size, deadline, permit, context, release);
    if (confirmed && ianus_awg_runtime_inspect(&effect->plan.request.awg, deadline) != IANUS_AWG_RUNTIME_APPLIED) {
        effect->unresolved = true;
        return IANUS_IPV4_EFFECT_UNKNOWN;
    }
    return result;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_commit_nft(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS) return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (!effect->ip_dispatched || !effect->ip_confirmed || effect->nft_dispatched ||
        effect->ip_retire_dispatched || effect->ip_retired) return IANUS_IPV4_EFFECT_REFUSED;
    size_t size = 0u;
    if (!ianus_ipv4_runtime_render_nft(&effect->plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    const int sealed = sealed_input(scratch, size, deadline);
    if (sealed < 0) return current(deadline) ? IANUS_IPV4_EFFECT_UNAVAILABLE : IANUS_IPV4_EFFECT_TIMEOUT;
    char *check[] = { NFT_TOOL, "-c", "-f", "-", NULL };
    enum provider_outcome result = run_provider(effect, NFT_TOOL, check, sealed, deadline, NULL, NULL, NULL, NULL);
    if (result != PROVIDER_COMPLETE) {
        (void)close(sealed);
        effect->unresolved = effect->pending_child != 0;
        return failure(effect, result, false);
    }
    const enum ianus_ipv4_runtime_census_result census = ianus_ipv4_runtime_observe_ip(&effect->plan, deadline);
    if (census != IANUS_IPV4_RUNTIME_CENSUS_EXACT) {
        (void)close(sealed);
        effect->unresolved = true;
        return census_error(census, deadline);
    }
    char *apply[] = { NFT_TOOL, "-f", "-", NULL };
    result = run_provider(effect, NFT_TOOL, apply, sealed, deadline,
        &effect->nft_dispatched, permit, context, release);
    (void)close(sealed);
    if (result != PROVIDER_COMPLETE) {
        effect->unresolved = effect->nft_dispatched || effect->pending_child != 0;
        return failure(effect, result, effect->nft_dispatched);
    }
    effect->nft_acknowledged = true;
    effect->ip_confirmed = ianus_ipv4_runtime_observe_ip(&effect->plan, deadline) == IANUS_IPV4_RUNTIME_CENSUS_EXACT;
    effect->unresolved = !effect->ip_confirmed;
    return effect->ip_confirmed ? IANUS_IPV4_EFFECT_NFT_ACKNOWLEDGED : IANUS_IPV4_EFFECT_UNKNOWN;
}

static enum ianus_ipv4_effect_result finish_ip_retirement(struct ianus_ipv4_effect *effect,
    enum ianus_ipv4_runtime_census_result census)
{
    effect->ip_retired = census == IANUS_IPV4_RUNTIME_CENSUS_EMPTY;
    effect->outer_confirmed = false;
    effect->ip_confirmed = false;
    effect->unresolved = !effect->ip_retired;
    return effect->ip_retired ? IANUS_IPV4_EFFECT_IP_RETIRED : IANUS_IPV4_EFFECT_UNKNOWN;
}

static enum ianus_ipv4_effect_result dispatch_ip_retirement(struct ianus_ipv4_effect *effect,
    int sealed, uint64_t deadline, bool outage,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    char *argv[] = { IP_TOOL, "-4", "-batch", "-", NULL };
    const enum provider_outcome result = run_provider(effect, IP_TOOL, argv, sealed, deadline,
        &effect->ip_retire_dispatched, permit, context, release);
    (void)close(sealed);
    /* REFUSED means waitpid reaped our child with a known nonzero exit.
     * During outage a route may disappear before its delete reaches the kernel. */
    const bool outage_reaped = outage && result == PROVIDER_REFUSED &&
        effect->ip_retire_dispatched && effect->pending_child == 0;
    if (result != PROVIDER_COMPLETE && !outage_reaped) {
        effect->unresolved = effect->ip_retire_dispatched || effect->pending_child != 0;
        return failure(effect, result, effect->ip_retire_dispatched);
    }
    const enum ianus_ipv4_runtime_census_result census = outage ?
        ianus_ipv4_runtime_observe_outage_ip(&effect->plan, deadline) :
        ianus_ipv4_runtime_observe_ip(&effect->plan, deadline);
    return finish_ip_retirement(effect, census);
}

static enum ianus_ipv4_effect_result retire_ip_stage(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *expected, const char *scratch, size_t size, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    const int sealed = sealed_input(scratch, size, deadline);
    if (sealed < 0) return current(deadline) ? IANUS_IPV4_EFFECT_UNAVAILABLE : IANUS_IPV4_EFFECT_TIMEOUT;
    const enum ianus_ipv4_runtime_census_result census = ianus_ipv4_runtime_observe_ip(expected, deadline);
    if (census != IANUS_IPV4_RUNTIME_CENSUS_EXACT) {
        (void)close(sealed);
        effect->unresolved = true;
        return census_error(census, deadline);
    }
    return dispatch_ip_retirement(effect, sealed, deadline, false, permit, context, release);
}

enum ip_retirement_mode {
    IP_RETIRE_EXACT,
    IP_RETIRE_OFF,
    IP_RETIRE_OUTAGE,
};

static enum ianus_ipv4_effect_result retire_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline, enum ip_retirement_mode mode,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (!effect->ip_dispatched || !effect->ip_confirmed || effect->ip_retire_dispatched || effect->ip_retired ||
        (effect->nft_dispatched && !classifier_detached)) return IANUS_IPV4_EFFECT_REFUSED;
    if (mode == IP_RETIRE_OFF && (!effect->nft_dispatched || !effect->nft_acknowledged || !classifier_detached))
        return IANUS_IPV4_EFFECT_REFUSED;

    size_t size = 0u;
    if (mode != IP_RETIRE_EXACT) {
        const bool outage = mode == IP_RETIRE_OUTAGE;
        const enum ianus_ipv4_runtime_census_result census = outage ?
            ianus_ipv4_runtime_render_outage_retirement(&effect->plan, deadline, scratch, capacity, &size) :
            ianus_ipv4_runtime_render_off_retirement(&effect->plan, deadline, scratch, capacity, &size);
        if (outage && census == IANUS_IPV4_RUNTIME_CENSUS_EMPTY) return finish_ip_retirement(effect, census);
        if ((census != IANUS_IPV4_RUNTIME_CENSUS_EXACT && census != IANUS_IPV4_RUNTIME_CENSUS_PARTIAL) || !size) {
            effect->unresolved = true;
            return census_error(census, deadline);
        }
        const int sealed = sealed_input(scratch, size, deadline);
        if (sealed < 0) return current(deadline) ? IANUS_IPV4_EFFECT_UNAVAILABLE : IANUS_IPV4_EFFECT_TIMEOUT;
        return dispatch_ip_retirement(effect, sealed, deadline, outage, permit, context, release);
    }
    if (!ianus_ipv4_runtime_render_ip_retirement(&effect->plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    return retire_ip_stage(effect, &effect->plan, scratch, size, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return retire_ip(effect, classifier_detached, scratch, capacity, deadline, IP_RETIRE_EXACT, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_off_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return retire_ip(effect, classifier_detached, scratch, capacity, deadline, IP_RETIRE_OFF, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_outage_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return retire_ip(effect, classifier_detached, scratch, capacity, deadline, IP_RETIRE_OUTAGE, permit, context, release);
}

static enum ianus_ipv4_runtime_census_result observe_health_retirement(const struct ianus_ipv4_effect *effect,
    bool outage, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    if (!effect || !effect->unresolved || !effect->health_dispatched || !effect->health_child_reaped ||
        effect->pending_child || effect->wan_dns_dispatched || !effect->outer_dispatched ||
        !effect->outer_confirmed || !effect->ip_dispatched || effect->ip_confirmed ||
        !effect->nft_dispatched || !effect->nft_acknowledged || effect->ip_retire_dispatched || effect->ip_retired ||
        !effect->pending_health_count || effect->pending_health_count > 2u)
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    const struct ianus_ipv4_runtime_plan *current = &effect->plan;
    struct ianus_ipv4_runtime_request request = current->request;
    request.overrides = &current->overrides;
    request.health_count = effect->pending_health_count;
    memcpy(request.health, effect->pending_health, request.health_count * sizeof(request.health[0]));
    struct ianus_ipv4_runtime_plan successor;
    if (!ianus_ipv4_runtime_plan(&request, &successor) ||
        ianus_awg_runtime_inspect(&request.awg, deadline) != IANUS_AWG_RUNTIME_APPLIED)
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    return ianus_ipv4_runtime_observe_health_remainder(current, &successor, outage,
        deadline, scratch, capacity, size);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_effect_observe_health_retirement(
    const struct ianus_ipv4_effect *effect, bool outage, uint64_t deadline)
{
    return observe_health_retirement(effect, outage, deadline, NULL, 0u, NULL);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_health_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, bool outage, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !classifier_detached || !scratch || !capacity || !permit || !release ||
        deadline > UINT64_MAX - CLEANUP_MS) return IANUS_IPV4_EFFECT_REFUSED;
    size_t size = 0u;
    const enum ianus_ipv4_runtime_census_result census =
        observe_health_retirement(effect, outage, deadline, scratch, capacity, &size);
    if ((census != IANUS_IPV4_RUNTIME_CENSUS_EXACT && census != IANUS_IPV4_RUNTIME_CENSUS_PARTIAL) || !size)
        return census_error(census, deadline);
    const int sealed = sealed_input(scratch, size, deadline);
    if (sealed < 0) return current(deadline) ? IANUS_IPV4_EFFECT_UNAVAILABLE : IANUS_IPV4_EFFECT_TIMEOUT;
    const enum ianus_ipv4_effect_result result =
        dispatch_ip_retirement(effect, sealed, deadline, outage, permit, context, release);
    if (result != IANUS_IPV4_EFFECT_IP_RETIRED) {
        effect->unresolved = true;
        return result;
    }
    effect->health_dispatched = false;
    effect->health_child_reaped = false;
    effect->pending_health_count = 0u;
    memset(effect->pending_health, 0, sizeof(effect->pending_health));
    return result;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_abandon_ip(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!effect || !permit || !release || deadline > UINT64_MAX - CLEANUP_MS)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->pending_child || effect->unresolved) return IANUS_IPV4_EFFECT_UNKNOWN;
    if (effect->nft_dispatched || effect->ip_retire_dispatched || effect->ip_retired)
        return IANUS_IPV4_EFFECT_REFUSED;
    if (effect->ip_dispatched)
        return ianus_ipv4_effect_retire_ip(effect, false, scratch, capacity, deadline, permit, context, release);
    if (!effect->outer_dispatched || !effect->outer_confirmed || effect->ip_confirmed) return IANUS_IPV4_EFFECT_REFUSED;

    struct ianus_ipv4_runtime_plan outer;
    size_t size = 0u;
    if (!ianus_ipv4_runtime_outer_plan(&effect->plan, &outer) ||
        !ianus_ipv4_runtime_render_outer_retirement(&effect->plan, scratch, capacity, &size) || !size)
        return IANUS_IPV4_EFFECT_REFUSED;
    return retire_ip_stage(effect, &outer, scratch, size, deadline, permit, context, release);
}

bool ianus_ipv4_effect_reap(struct ianus_ipv4_effect *effect)
{
    if (!effect) return false;
    if (!effect->pending_child) return true;
    int status = 0;
    bool known = false;
    return observe_child(effect, &status, &known) && known;
}

#else

enum ianus_ipv4_runtime_census_result ianus_ipv4_effect_observe_health_retirement(
    const struct ianus_ipv4_effect *effect, bool outage, uint64_t deadline)
{
    (void)effect;
    (void)outage;
    (void)deadline;
    return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_health_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, bool outage, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)outage;
    return ianus_ipv4_effect_retire_ip(effect, classifier_detached, scratch, capacity, deadline,
        permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_settle_health(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_prepare_ip(effect, successor, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_settle_wan_dns(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_prepare_ip(effect, successor, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_prepare_ip(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)effect;
    (void)plan;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    (void)permit;
    (void)context;
    (void)release;
    return IANUS_IPV4_EFFECT_UNAVAILABLE;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_prepare_outer(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_prepare_ip(effect, plan, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_complete_ip(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_prepare_ip(effect, NULL, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_restore_wan_default(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_prepare_ip(effect, NULL, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_commit_nft(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)effect;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    (void)permit;
    (void)context;
    (void)release;
    return IANUS_IPV4_EFFECT_UNAVAILABLE;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    (void)effect;
    (void)classifier_detached;
    (void)scratch;
    (void)capacity;
    (void)deadline;
    (void)permit;
    (void)context;
    (void)release;
    return IANUS_IPV4_EFFECT_UNAVAILABLE;
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_outage_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_retire_ip(effect, classifier_detached, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_off_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline,
    bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_retire_ip(effect, classifier_detached, scratch, capacity, deadline, permit, context, release);
}

enum ianus_ipv4_effect_result ianus_ipv4_effect_abandon_ip(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    return ianus_ipv4_effect_retire_ip(effect, false, scratch, capacity, deadline, permit, context, release);
}

bool ianus_ipv4_effect_reap(struct ianus_ipv4_effect *effect)
{
    (void)effect;
    return false;
}

#endif
