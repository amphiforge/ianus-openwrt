#ifndef IANUS_IPV4_NFT_OWNER_VNEXT_H
#define IANUS_IPV4_NFT_OWNER_VNEXT_H

#include "ianus_ipv4_effect_vnext.h"

#define IANUS_IPV4_NFT_CHAIN_LIMIT 3u
#define IANUS_IPV4_NFT_RULE_LIMIT (IANUS_REGISTRY_RULE_LIMIT + 64u)
#define IANUS_IPV4_NFT_DIGEST_BYTES 32u

enum ianus_ipv4_nft_lane {
    IANUS_IPV4_NFT_CLASSIFY,
    IANUS_IPV4_NFT_FORWARD,
    IANUS_IPV4_NFT_OUTPUT,
    IANUS_IPV4_NFT_RECOVERY_CLASSIFY,
    IANUS_IPV4_NFT_RECOVERY_FORWARD,
};

struct ianus_ipv4_nft_chain_receipt {
    uint64_t handle;
    size_t rule_count;
    uint64_t rule_handles[IANUS_IPV4_NFT_RULE_LIMIT];
    uint8_t semantics[IANUS_IPV4_NFT_DIGEST_BYTES];
};

struct ianus_ipv4_nft_health_guard {
    size_t count;
    uint32_t addresses[IANUS_IPV4_HEALTH_GUARD_LIMIT];
    uint8_t base_sha[IANUS_IPV4_NFT_DIGEST_BYTES];
    uint8_t successor_sha[IANUS_IPV4_NFT_DIGEST_BYTES];
};

struct ianus_ipv4_nft_owner {
    uint64_t namespace_device;
    uint64_t namespace_inode;
    uint64_t generation;
    uint64_t table_handle;
    uint8_t plan_sha[IANUS_IPV4_NFT_DIGEST_BYTES];
    struct ianus_ipv4_nft_chain_receipt chains[IANUS_IPV4_NFT_CHAIN_LIMIT];
    struct ianus_ipv4_nft_health_guard health_guard;
    int pending_child;
    bool recovery;
    bool insert_dispatched;
    bool acquired;
    bool delete_dispatched;
    bool retired;
    bool replace_dispatched; /* Unresolved replacement blocks reuse and retirement. */
};

enum ianus_ipv4_nft_owner_result {
    IANUS_IPV4_NFT_ACQUIRED,
    IANUS_IPV4_NFT_RETIRED,
    IANUS_IPV4_NFT_REFUSED,
    IANUS_IPV4_NFT_UNAVAILABLE,
    IANUS_IPV4_NFT_TIMEOUT,
    IANUS_IPV4_NFT_UNKNOWN,
};

struct json_t;

/* Validate a complete native 'list tables ip' reply. A successful zero
 * handle means the RU table is absent. Failure leaves the output unchanged. */
bool ianus_ipv4_nft_table_readback(const struct json_t *document, uint64_t *table_handle);

/* Evaluate one bounded native JSON list-chain result against its expected
 * lane and rule count. Capture ordered semantic digests and native handles. */
bool ianus_ipv4_nft_chain_readback(const struct json_t *document, enum ianus_ipv4_nft_lane lane,
    uint64_t table_handle, size_t expected_rules, struct ianus_ipv4_nft_chain_receipt *out);

/* Build one batch containing only the exact recorded rule and chain
 * deletions. The caller always revalidates the live receipt before dispatch. */
bool ianus_ipv4_nft_render_retirement(const struct ianus_ipv4_nft_owner *owner,
    char *scratch, size_t capacity, size_t *size);

/* A fresh in-process owner follows exact create-only ACK of the retained
 * plan. The caller holds the same exclusive native writer/namespace across
 * ACK, readback and acquisition. Never adopt a preexisting or restarted
 * receipt merely because names or rule counts happen to match. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_acquire(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_effect *effect, char *scratch, size_t capacity, uint64_t deadline_ms);

/* Read-only comparison with an acquired receipt. A mismatch conveys no
 * ownership or permission to retire a successor's objects. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_observe(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline_ms);

/* Replace the rules of the currently held classifier in one nft transaction.
 * The two plans have the same native generation and dependencies. The caller
 * keeps the exclusive native writer and verifies current IP/FW4/RU/AWG paths.
 * ACQUIRED transfers custody to the successor even if its desired operation
 * became obsolete after submission. Before submission the current receipt
 * stays intact. After ambiguous submission the current receipt is retained
 * with replace_dispatched set, and grants no further mutation authority. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_replace_classifier(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Same custody rules as classifier replacement, limited to the DNS OUTPUT
 * lane. For removal, caller first proves old DNS workers retired, then
 * confirms WAN selector retirement before withdrawing the old OUTPUT guard. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_replace_wan_dns(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Keep the original plan until this two-stage change finishes or retires.
 * After staging, the receipt covers the deduplicated old and new TCP/443
 * guards and can be observed or retired against the original plan. Finish
 * requires exact successor RPDB readback, then narrows OUTPUT to the pinned
 * successor. ACQUIRED updates custody even if intent changes after dispatch.
 * Ambiguous submission retains the last receipt and blocks further writes. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_stage_health(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_finish_health(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Run only under the exclusive native writer. The current complete object
 * set must match the stored identity and semantics in the same namespace.
 * Permit holds short current-intent locks until release just after dispatch.
 * Do not detach IP selectors until this returns RETIRED with successful
 * complete absence readback. An ambiguous dispatch retains the receipt. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_owner_retire(struct ianus_ipv4_nft_owner *owner,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

bool ianus_ipv4_nft_owner_reap(struct ianus_ipv4_nft_owner *owner);

/* A separate receipt retains the old LAN classification while the singleton
 * AWG path is replaced. Keep the exclusive writer and independently verify
 * the RU dataset and unchanged LAN attachment. Caller must prove the selected
 * replacement or authorized fallback before allowing retirement. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_install(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *current_plan, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_observe(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *current_plan, char *scratch, size_t capacity, uint64_t deadline_ms);
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_retire(struct ianus_ipv4_nft_owner *guard,
    const struct ianus_ipv4_runtime_plan *current_plan, char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Startup check with a separate zero-initialized receipt. RETIRED proves
 * either the RU table itself or both reserved recovery chains absent. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_recovery_absence(struct ianus_ipv4_nft_owner *guard,
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline_ms);

/* Same startup census for the three active split-policy chain names. */
enum ianus_ipv4_nft_owner_result ianus_ipv4_nft_active_absence(struct ianus_ipv4_nft_owner *probe,
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline_ms);

#endif
