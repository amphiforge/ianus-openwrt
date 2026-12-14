#ifndef IANUS_IPV4_EFFECT_VNEXT_H
#define IANUS_IPV4_EFFECT_VNEXT_H

#include "ianus_ipv4_runtime_vnext.h"

enum ianus_ipv4_effect_result {
    IANUS_IPV4_EFFECT_IP_PREPARED,
    IANUS_IPV4_EFFECT_NFT_ACKNOWLEDGED,
    IANUS_IPV4_EFFECT_REFUSED,
    IANUS_IPV4_EFFECT_UNAVAILABLE,
    IANUS_IPV4_EFFECT_TIMEOUT,
    IANUS_IPV4_EFFECT_UNKNOWN,
    IANUS_IPV4_EFFECT_IP_RETIRED,
    IANUS_IPV4_EFFECT_OUTER_PREPARED,
};

struct ianus_ipv4_effect {
    struct ianus_ipv4_runtime_plan plan;
    int pending_child;
    bool outer_dispatched;
    bool outer_confirmed;
    bool ip_dispatched;
    bool ip_confirmed;
    bool nft_dispatched;
    bool nft_acknowledged;
    bool unresolved;
    bool ip_retire_dispatched;
    bool ip_retired;
    bool wan_dns_dispatched; /* Retained after uncertain selector dispatch. */
    struct ianus_dns_runtime_roles pending_dns_roles;
    bool health_dispatched;
    bool health_child_reaped; /* An exact waitpid receipt, never inferred from ECHILD. */
    size_t pending_health_count;
    struct ianus_ipv4_runtime_target pending_health[2];
};

/* First installation only. No previous product plan may be live. The caller
 * proves the native fw4/flow-offload and nft collision prerequisites, then
 * keeps one exclusive native owner through both phases and readback.
 * Permit holds short caller locks until release, immediately after fork.
 * The deadline is absolute CLOCK_MONOTONIC milliseconds. A late or ambiguous
 * child retains its process/partial-effect custody and cannot be replayed. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_prepare_ip(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Staged first install for an owned down link with prepared IPv4 addresses.
 * Prepare only the outer transport lane from EMPTY, then raise the AWG link
 * with no firewall cutover. Complete requires the exact live outer subset.
 * No ordinary DNS, health or client rules are installed by prepare_outer.
 * Both calls retain ambiguous effects and prohibit replay. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_prepare_outer(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));
enum ianus_ipv4_effect_result ianus_ipv4_effect_complete_ip(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* Restore only a proved missing managed WAN unicast default for an already
 * confirmed effect. Requires the current active owner and a create-only add.
 * IP_PREPARED requires full EXACT readback with the same AWG instance. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_restore_wan_default(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* Called only after authenticated eligibility and applicable DNS/guard
 * prerequisites. Uses the exact plan retained by prepare_ip. NFT_ACKNOWLEDGED
 * is a kernel/provider receipt, not policy authority. The caller must read
 * back exact nft chain semantics, RU data, native firewall and current intent
 * before publishing Applied. No existing chain is updated or removed. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_commit_nft(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline_ms, bool (*permit)(void *),
    void *context, void (*release)(void *));

/* Change only the optional WAN DNS selector tail of an exact held plan.
 * On add, the caller first confirms successor OUTPUT and has yet to dispatch
 * DNS. On removal, the caller proves old DNS workers retired and holds old
 * OUTPUT until this settles. IP_PREPARED advances effect->plan immediately.
 * A dispatched but unproved result retains the old plan and pending roles. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_settle_wan_dns(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* The caller keeps the exact OUTPUT guard for both address sets effective at
 * dispatch and through settlement. On UNKNOWN keep that guard, the old plan
 * and any pending targets/child. IP_PREPARED advances the exact RPDB plan. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_settle_health(struct ianus_ipv4_effect *effect,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Retire only the exact live creator plan held by this effect. The caller
 * must keep the owned AWG link/address until after retirement and prove the
 * classifier detached if any nft dispatch occurred. Keep the sole writer
 * reservation through exact census, scoped deletion and final EMPTY.
 * No flush or recovery-by-name. Partial/ambiguous work is retained and bars
 * replay. A positive result closes IP custody for this generation only. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Active normal Off only. With the original healthy WAN, the sole missing
 * managed WAN unicast default is allowed. Final readback must be EMPTY. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_off_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Same custody as ordinary retirement, after confirmed WAN outage only.
 * An exact surviving subset can be deleted without the old WAN default or
 * address. A positive result still requires an EMPTY reservation. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_outage_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Call only with the exact staged nft state verified and the same native
 * owner held. Observe before detaching the classifier. Recheck the legal
 * health-batch prefix again before dispatching retirement. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_effect_observe_health_retirement(
    const struct ianus_ipv4_effect *effect, bool outage, uint64_t deadline_ms);
enum ianus_ipv4_effect_result ianus_ipv4_effect_retire_health_ip(struct ianus_ipv4_effect *effect,
    bool classifier_detached, bool outage, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Abandon an exact full or outer-only preparation before classifier dispatch.
 * The same creator/namespace and exclusive writer must remain held. Supply a
 * fresh cleanup deadline and current own-attempt permit. Keep the AWG link
 * until successful EMPTY readback. No partial or unknown rows are deleted. */
enum ianus_ipv4_effect_result ianus_ipv4_effect_abandon_ip(struct ianus_ipv4_effect *effect,
    char *scratch, size_t capacity, uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* Nonblocking observation after cleanup request. Does not settle IP/nft
 * effects or grant another attempt. The caller keeps the exact plan ledger. */
bool ianus_ipv4_effect_reap(struct ianus_ipv4_effect *effect);

#endif
