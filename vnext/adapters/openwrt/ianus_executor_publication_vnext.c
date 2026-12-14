#include "ianus_executor_publication_vnext.h"

#include <string.h>

_Static_assert(IANUS_EXECUTOR_IPC_SHA256_BYTES == IANUS_METADATA_DIGEST_BYTES,
    "Publication wire and registry fingerprints must have the same size.");

static bool valid_launch(const ianus_respawn_permit_v1 *id)
{
    return id && id->contract_version == IANUS_SUPERVISOR_COORDINATOR_V1_VERSION &&
        id->boot_id != 0u && id->runtime_id != 0u && id->permit_id != 0u &&
        id->attempt <= IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS &&
        ((id->attempt == 0u) == (id->incident_id == 0u));
}

static bool same_launch(const struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *id)
{
    return barrier && barrier->live && valid_launch(id) &&
        id->boot_id == barrier->launch.boot_id && id->incident_id == barrier->launch.incident_id &&
        id->attempt == barrier->launch.attempt && id->runtime_id == barrier->launch.runtime_id &&
        id->permit_id == barrier->launch.permit_id;
}

static bool matches(enum ianus_store_read_result result, uint64_t generation,
    const struct ianus_writer_fingerprint *fingerprint, uint64_t expected_generation, const uint8_t *expected_sha)
{
    return result == IANUS_STORE_READ_OK && generation == expected_generation && fingerprint &&
        fingerprint->present && memcmp(fingerprint->sha256, expected_sha, sizeof(fingerprint->sha256)) == 0;
}

static bool next_revision(uint64_t prior, uint64_t successor)
{
    return prior < UINT64_MAX && successor == prior + 1u;
}

static bool valid_transition(const struct ianus_executor_ipc_publication_vnext *tx)
{
    if (!tx || tx->outcome != IANUS_EXECUTOR_IPC_PUBLICATION_NONE) return false;
    const bool same_hash = memcmp(tx->prior_sha256, tx->candidate_sha256, sizeof(tx->prior_sha256)) == 0;
    if (tx->candidate_generation == tx->prior_generation)
        return same_hash && next_revision(tx->prior_intent, tx->candidate_intent);
    return !same_hash && next_revision(tx->prior_generation, tx->candidate_generation) &&
        (tx->candidate_intent == tx->prior_intent || next_revision(tx->prior_intent, tx->candidate_intent));
}

static bool same_transition(const struct ianus_executor_ipc_publication_vnext *a,
    const struct ianus_executor_ipc_publication_vnext *b)
{
    return a && b && a->command_sequence == b->command_sequence &&
        a->command == b->command && a->target.high == b->target.high && a->target.low == b->target.low &&
        a->target_revision == b->target_revision && a->prior_generation == b->prior_generation &&
        a->candidate_generation == b->candidate_generation && a->prior_intent == b->prior_intent &&
        a->candidate_intent == b->candidate_intent && a->expires_ms == b->expires_ms &&
        memcmp(a->prior_sha256, b->prior_sha256, sizeof(a->prior_sha256)) == 0 &&
        memcmp(a->candidate_sha256, b->candidate_sha256, sizeof(a->candidate_sha256)) == 0;
}

static void clear_pending(struct ianus_executor_publication_vnext *barrier)
{
    barrier->operation = 0u;
    barrier->grant_ordinal = 0u;
    barrier->started_ms = 0u;
    barrier->granted_ms = 0u;
    barrier->transition = (struct ianus_executor_ipc_publication_vnext){0};
}

bool ianus_executor_publication_vnext_init(struct ianus_executor_publication_vnext *barrier,
    const ianus_respawn_permit_v1 *launch, uint64_t generation, uint64_t intent,
    const struct ianus_writer_fingerprint *fingerprint)
{
    if (!barrier || !valid_launch(launch) || generation == 0u || !fingerprint || !fingerprint->present) return false;
    *barrier = (struct ianus_executor_publication_vnext){
        .launch = *launch, .fingerprint = *fingerprint, .generation = generation, .intent = intent,
        .authority = 1u, .live = true,
    };
    return true;
}

uint64_t ianus_executor_publication_vnext_authority(const struct ianus_executor_publication_vnext *barrier,
    const ianus_respawn_permit_v1 *launch)
{
    return same_launch(barrier, launch) && barrier->operation == 0u ? barrier->authority : 0u;
}

enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_begin(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t prepare_ordinal, const struct ianus_executor_ipc_publication_vnext *transition,
    uint64_t now)
{
    if (!same_launch(barrier, launch) || operation == 0u || !valid_transition(transition) ||
        now == 0u || now >= transition->expires_ms || prepare_ordinal <= barrier->last_prepare_ordinal ||
        barrier->authority == UINT64_MAX || transition->prior_intent != barrier->intent ||
        !matches(IANUS_STORE_READ_OK, barrier->generation, &barrier->fingerprint, transition->prior_generation,
            transition->prior_sha256)) return IANUS_EXECUTOR_PUBLICATION_REFUSED;
    if (barrier->operation) return IANUS_EXECUTOR_PUBLICATION_BUSY;
    ++barrier->authority;
    barrier->last_prepare_ordinal = prepare_ordinal;
    barrier->operation = operation;
    barrier->started_ms = now;
    barrier->transition = *transition;
    return IANUS_EXECUTOR_PUBLICATION_HELD;
}

enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_grant(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t prepare_ordinal, uint64_t grant_ordinal, bool preceding_effects_settled,
    uint64_t now)
{
    if (!same_launch(barrier, launch) || !operation || operation != barrier->operation ||
        prepare_ordinal != barrier->last_prepare_ordinal || !grant_ordinal || barrier->grant_ordinal ||
        now < barrier->started_ms || now >= barrier->transition.expires_ms)
        return IANUS_EXECUTOR_PUBLICATION_REFUSED;
    if (!preceding_effects_settled) return IANUS_EXECUTOR_PUBLICATION_HELD;
    barrier->grant_ordinal = grant_ordinal;
    barrier->granted_ms = now;
    return IANUS_EXECUTOR_PUBLICATION_GRANTED;
}

enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_abort_ungranted(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t prepare_ordinal, enum ianus_store_read_result read_result,
    uint64_t generation, const struct ianus_writer_fingerprint *fingerprint,
    bool durable_verified, bool preceding_effects_settled)
{
    if (!same_launch(barrier, launch) || !operation || operation != barrier->operation ||
        prepare_ordinal != barrier->last_prepare_ordinal || barrier->grant_ordinal)
        return IANUS_EXECUTOR_PUBLICATION_REFUSED;
    if (!durable_verified || !preceding_effects_settled ||
        !matches(read_result, generation, fingerprint, barrier->generation, barrier->fingerprint.sha256))
        return IANUS_EXECUTOR_PUBLICATION_HELD;
    clear_pending(barrier);
    return IANUS_EXECUTOR_PUBLICATION_ABORTED;
}

enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_resolve(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t grant_ordinal, const struct ianus_executor_ipc_publication_vnext *observed,
    enum ianus_store_read_result read_result, uint64_t generation, const struct ianus_writer_fingerprint *fingerprint,
    bool durable_verified, uint64_t now)
{
    if (!same_launch(barrier, launch) || !operation || operation != barrier->operation ||
        !grant_ordinal || grant_ordinal != barrier->grant_ordinal || !same_transition(&barrier->transition, observed) ||
        now < barrier->granted_ms)
        return IANUS_EXECUTOR_PUBLICATION_REFUSED;
    if (observed->outcome != IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED &&
        observed->outcome != IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED &&
        observed->outcome != IANUS_EXECUTOR_IPC_PUBLICATION_UNCERTAIN) return IANUS_EXECUTOR_PUBLICATION_REFUSED;
    if (!durable_verified || observed->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_UNCERTAIN)
        return IANUS_EXECUTOR_PUBLICATION_HELD;

    const struct ianus_executor_ipc_publication_vnext *tx = &barrier->transition;
    const bool committed = observed->outcome == IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED;
    if (!matches(read_result, generation, fingerprint, committed ? tx->candidate_generation : tx->prior_generation,
            committed ? tx->candidate_sha256 : tx->prior_sha256)) return IANUS_EXECUTOR_PUBLICATION_HELD;
    barrier->fingerprint = *fingerprint;
    barrier->generation = generation;
    barrier->intent = committed ? tx->candidate_intent : tx->prior_intent;
    clear_pending(barrier);
    return committed ? IANUS_EXECUTOR_PUBLICATION_COMMITTED : IANUS_EXECUTOR_PUBLICATION_ABORTED;
}

bool ianus_executor_publication_vnext_reap(struct ianus_executor_publication_vnext *barrier,
    const ianus_respawn_permit_v1 *launch)
{
    if (!same_launch(barrier, launch)) return false;
    barrier->live = false;
    return true;
}

enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_recover(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *successor,
    uint64_t fresh_intent, enum ianus_store_read_result read_result, uint64_t generation,
    const struct ianus_writer_fingerprint *fingerprint, bool verified_new_writer_attach, bool preceding_effects_settled)
{
    if (!barrier || barrier->live || !valid_launch(successor) || !successor->attempt ||
        successor->boot_id != barrier->launch.boot_id || successor->runtime_id <= barrier->launch.runtime_id ||
        successor->permit_id <= barrier->launch.permit_id || !barrier->authority || barrier->authority == UINT64_MAX)
        return IANUS_EXECUTOR_PUBLICATION_REFUSED;
    if (!verified_new_writer_attach || !preceding_effects_settled)
        return IANUS_EXECUTOR_PUBLICATION_HELD;

    const bool prior = matches(read_result, generation, fingerprint, barrier->generation, barrier->fingerprint.sha256);
    const bool candidate = barrier->operation && barrier->grant_ordinal &&
        matches(read_result, generation, fingerprint, barrier->transition.candidate_generation,
            barrier->transition.candidate_sha256);
    if (!prior && !candidate) return IANUS_EXECUTOR_PUBLICATION_HELD;
    barrier->launch = *successor;
    barrier->fingerprint = *fingerprint;
    barrier->generation = generation;
    barrier->intent = fresh_intent;
    ++barrier->authority;
    barrier->last_prepare_ordinal = 0u;
    clear_pending(barrier);
    barrier->live = true;
    return IANUS_EXECUTOR_PUBLICATION_RECOVERED;
}
