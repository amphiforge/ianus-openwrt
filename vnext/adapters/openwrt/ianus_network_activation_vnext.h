#ifndef IANUS_NETWORK_ACTIVATION_VNEXT_H
#define IANUS_NETWORK_ACTIVATION_VNEXT_H

#include "ianus_awg_health_vnext.h"
#include "ianus_ipv4_nft_owner_vnext.h"

enum ianus_network_activation_result {
    IANUS_NETWORK_ACTIVATION_IDLE,
    IANUS_NETWORK_ACTIVATION_ACTIVE,
    IANUS_NETWORK_ACTIVATION_IP_RETIRED,
    IANUS_NETWORK_ACTIVATION_REFUSED,
    IANUS_NETWORK_ACTIVATION_UNAVAILABLE,
    IANUS_NETWORK_ACTIVATION_TIMEOUT,
    IANUS_NETWORK_ACTIVATION_HEALTH_UNCONFIRMED,
    IANUS_NETWORK_ACTIVATION_UNKNOWN,
    IANUS_NETWORK_ACTIVATION_IP_ABANDONED,
};

enum ianus_network_activation_stage {
    IANUS_NETWORK_STAGE_NONE,
    IANUS_NETWORK_STAGE_PREPARE_OUTER,
    IANUS_NETWORK_STAGE_RAISE_AWG,
    IANUS_NETWORK_STAGE_PREPARE_IP,
    IANUS_NETWORK_STAGE_HEALTH,
    IANUS_NETWORK_STAGE_GUARDED_DNS,
    IANUS_NETWORK_STAGE_COMMIT_NFT,
    IANUS_NETWORK_STAGE_ACQUIRE_NFT,
    IANUS_NETWORK_STAGE_ACTIVE,
    IANUS_NETWORK_STAGE_OFF_DNS,
    IANUS_NETWORK_STAGE_RETIRE_NFT,
    IANUS_NETWORK_STAGE_RETIRE_IP,
    IANUS_NETWORK_STAGE_IP_RETIRED,
};

typedef enum ianus_awg_runtime_result (*ianus_network_raise_awg)(struct ianus_awg_instance *,
    uint64_t, bool (*)(void *), void *, void (*)(void *));

struct ianus_network_activation_request {
    const struct ianus_ipv4_runtime_plan *plan;
    struct ianus_awg_health_binding binding;
    uint64_t baseline_marker;
    struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS];
    const char *dns_instance;
    const struct ianus_dns_runtime_policy *guarded_dns;
    ianus_network_raise_awg raise_awg;
    bool direct_confirmed;
    bool recovery_confirmed;
    bool require_known_failure;
    bool firewall_confirmed;
};

/* Start at zero and retain the process-local ledger across every outcome.
 * Child custody and native receipts remain available for scoped observation.
 * A failed or late attempt grants no replay or active policy authority. */
struct ianus_network_activation {
    struct ianus_ipv4_effect ip;
    struct ianus_ipv4_nft_owner nft;
    struct ianus_ipv4_runtime_plan *staged_nft_plan; /* Owned by the executor while DNS roles diverge. */
    struct ianus_dns_runtime dns;
    struct ianus_awg_instance awg;
    struct ianus_awg_health health;
    struct ianus_awg_health_round round;
    char dns_instance[64];
    uint32_t dns_listener;
    enum ianus_network_activation_stage stage;
    enum ianus_network_activation_result result;
    enum ianus_network_activation_result abandon_result;
    bool started;
    bool off_started;
    bool abandon_started;
};

/* Installation requires a confirmed Direct or protected recovery baseline
 * and a fresh, complete readback of
 * the native firewall, excluded offload, the installed RU dataset, LAN/WAN, and
 * the absence of a previous Ianus policy. The caller keeps the exclusive
 * native writer and exact tentative AWG owner throughout. It prepares the
 * down link with no connected main-table route before calling. raise_awg
 * enables it after the outer transport lane is verified. Remaining routes
 * and selectors are then created.
 *
 * permit validates the same still-current intent and dependencies, retaining
 * the caller's locks until release. The request, trust settings and scratch
 * are exclusively borrowed for the synchronous call. The deadline is an
 * absolute CLOCK_MONOTONIC millisecond value. ACTIVE is the bounded native
 * receipt. The controller must still prove end-to-end behavior and publish
 * only after rechecking its current intent and dependency epochs. */
enum ianus_network_activation_result ianus_network_activation_start(struct ianus_network_activation *state,
    const struct ianus_network_activation_request *request, char *scratch, size_t capacity,
    uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* One explicit cleanup for a first attempt that failed before DNS or nft.
 * Use its exact retained owner, the same exclusive native writer, a fresh
 * cleanup deadline and a permit that guards retirement of this attempt only.
 * Preserve the original activation result/stage. IP_ABANDONED proves exact
 * IP absence. Retire the still-owned AWG link before admitting another
 * attempt. An unknown or partial effect keeps its custody without replay. */
enum ianus_network_activation_result ianus_network_activation_abandon(struct ianus_network_activation *state,
    char *scratch, size_t capacity, uint64_t deadline_ms, bool (*permit)(void *), void *context,
    void (*release)(void *));

/* Withdraw the same successfully activated owner, under a fresh
 * current-intent gate and exclusive writer. Keep the AWG link and addresses
 * until IP_RETIRED, then the caller retires AWG and verifies/publishes Off.
 * The caller supplies Direct for explicit Off, or limited RECOVERY after
 * verifying a separately held client guard before retiring the split.
 * If the current WAN snapshot differs from the activation snapshot, a
 * separate reconciliation is required before changing managed effects. */
enum ianus_network_activation_result ianus_network_activation_off(struct ianus_network_activation *state,
    const char *dns_instance, const struct ianus_dns_runtime_policy *dns_policy, char *scratch, size_t capacity,
    uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* After a confirmed WAN outage, withdraw only the held activation. The WAN
 * address/default and their managed routes may have disappeared already. */
enum ianus_network_activation_result ianus_network_activation_outage(struct ianus_network_activation *state,
    const char *dns_instance, char *scratch, size_t capacity, uint64_t deadline_ms, bool (*permit)(void *),
    void *context, void (*release)(void *));

#endif
