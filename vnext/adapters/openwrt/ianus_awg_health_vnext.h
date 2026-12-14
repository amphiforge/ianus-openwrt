#ifndef IANUS_AWG_HEALTH_VNEXT_H
#define IANUS_AWG_HEALTH_VNEXT_H

#include "ianus_awg_runtime_vnext.h"
#include "ianus_awg_selection_vnext.h"

#define IANUS_AWG_HEALTH_ENDPOINTS 2u
#define IANUS_AWG_HEALTH_CADENCE_MS UINT64_C(10000)
#define IANUS_AWG_HEALTH_TIMEOUT_MS UINT64_C(5000)
#define IANUS_AWG_HEALTH_FAILURE_MS UINT64_C(30000)
#define IANUS_AWG_HEALTH_HANDSHAKE_MS UINT64_C(180000)
#define IANUS_AWG_HEALTH_CLEANUP_MS UINT64_C(750)

enum ianus_awg_health_probe {
    IANUS_AWG_PROBE_UNKNOWN,
    IANUS_AWG_PROBE_FAILED,
    IANUS_AWG_PROBE_AUTHENTICATED,
    IANUS_AWG_PROBE_CERTIFICATE_FAILURE,
    IANUS_AWG_PROBE_TIMEOUT,
    IANUS_AWG_PROBE_REFUSED,
};

struct ianus_awg_health_binding {
    struct ianus_awg_evidence evidence;
    struct ianus_awg_instance owner;
};

struct ianus_awg_health_ticket {
    struct ianus_awg_health_binding binding;
    uint64_t started_ms;
    uint64_t deadline_ms;
};

struct ianus_awg_health_round {
    struct ianus_awg_health_ticket ticket;
    uint64_t finished_ms;
    /* Provider marker is opaque. No age or elapsed time is computed from it. */
    uint64_t handshake_marker;
    uint64_t handshake_sample_ms;
    enum ianus_awg_health_probe endpoint[IANUS_AWG_HEALTH_ENDPOINTS];
    /* First authenticated child completion observed on this ticket. */
    uint64_t authenticated_ms;
    /* Process-local custody. Retain and reap these before native retry/reset. */
    int pending_child[IANUS_AWG_HEALTH_ENDPOINTS + 1u];
};

struct ianus_awg_health {
    struct ianus_awg_health_ticket current;
    uint64_t next_ms;
    uint64_t last_finish_ms;
    uint64_t handshake_marker;
    uint64_t last_marker_sample_ms;
    uint64_t handshake_ms;
    uint64_t failure_since_ms;
    bool initialized;
    bool pending;
    bool handshake_observed;
    bool working;
    bool unusable;
    bool authenticated;
};

struct ianus_awg_health_status {
    bool handshake_fresh;
    bool working;
    bool probe_degraded;
    bool unusable;
    bool authenticated;
};

struct ianus_awg_health_endpoint {
    const char *hostname;
    const char *path;
    uint16_t port;
    /* IPv4 in numeric order (192.0.2.1 = 0xc0000201). */
    uint32_t address;
};

/* reset binds a distinct current attempt. baseline_marker is observed on that
 * exact owner before the first round. A new down interface has marker zero.
 * A held old interface can provide its observed baseline instead. */
bool ianus_awg_health_reset(struct ianus_awg_health *health,
    const struct ianus_awg_health_binding *binding, uint64_t now_ms, uint64_t baseline_marker);

/* At most one pending round. expires_ms may shorten the five-second window. */
bool ianus_awg_health_begin(struct ianus_awg_health *health, uint64_t now_ms,
    uint64_t expires_ms, struct ianus_awg_health_ticket *ticket);

/* Require the exact outstanding ticket. An incomplete or missed round breaks
 * consecutive failure evidence. A late success cannot become working. */
bool ianus_awg_health_complete(struct ianus_awg_health *health,
    const struct ianus_awg_health_round *round);

/* Discard an unconfirmed round once all of its children have been reaped.
 * Keep the cadence and marker history, but break the chain of failures. */
void ianus_awg_health_forget_round(struct ianus_awg_health *health);

struct ianus_awg_health_status ianus_awg_health_status(const struct ianus_awg_health *health,
    uint64_t now_ms);

/* Use current AWG-bound DNS results and the system CA store.
 * An executed round can return UNKNOWN results. A false return means there is
 * no reliable monotonic receipt and the caller retains its authority ticket. */
bool ianus_awg_health_run(const struct ianus_awg_health_ticket *ticket,
    const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_awg_health_round *round);
/* If supplied, hold current authority across each provider fork. Reaping
 * remains independent of publication authority. */
bool ianus_awg_health_run_guarded(const struct ianus_awg_health_ticket *ticket,
    const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_awg_health_round *round, bool (*claim)(void *), void *context, void (*release)(void *));

/* Nonblocking observation after a prior cleanup request. Never promote it. */
bool ianus_awg_health_reap(struct ianus_awg_health_round *round);

#endif
