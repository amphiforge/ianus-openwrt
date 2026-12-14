#ifndef IANUS_EXECUTOR_PUBLICATION_VNEXT_H
#define IANUS_EXECUTOR_PUBLICATION_VNEXT_H

#include "ianus_executor_ipc_vnext.h"
#include "ianus_registry_store_vnext.h"

enum ianus_executor_publication_result_vnext {
    IANUS_EXECUTOR_PUBLICATION_REFUSED,
    IANUS_EXECUTOR_PUBLICATION_BUSY,
    IANUS_EXECUTOR_PUBLICATION_HELD,
    IANUS_EXECUTOR_PUBLICATION_GRANTED,
    IANUS_EXECUTOR_PUBLICATION_COMMITTED,
    IANUS_EXECUTOR_PUBLICATION_ABORTED,
    IANUS_EXECUTOR_PUBLICATION_RECOVERED,
};

struct ianus_executor_publication_vnext {
    ianus_respawn_permit_v1 launch;
    struct ianus_writer_fingerprint fingerprint;
    uint64_t generation;
    uint64_t intent;
    uint64_t authority;
    uint64_t last_prepare_ordinal;
    uint64_t operation;
    uint64_t grant_ordinal;
    uint64_t started_ms;
    uint64_t granted_ms;
    struct ianus_executor_ipc_publication_vnext transition;
    bool live;
};

/* The executor serializes this state with native dispatch and publication.
 * Use init only for a fresh executor and positively attached published state.
 * An ordinary-work permit captures the returned authority and rechecks it
 * and the launch identity at dispatch and publication. Zero is fenced.
 * Recovery cleanup of owned effects has separate executor authority. */
bool ianus_executor_publication_vnext_init(struct ianus_executor_publication_vnext *barrier,
    const ianus_respawn_permit_v1 *launch, uint64_t generation, uint64_t intent,
    const struct ianus_writer_fingerprint *fingerprint);
uint64_t ianus_executor_publication_vnext_authority(const struct ianus_executor_publication_vnext *barrier,
    const ianus_respawn_permit_v1 *launch);

/* Begin fences old work immediately. Grant only after previously dispatched
 * effects are settled. Use exact request/response IPC ordinals, including the
 * anticipated outgoing grant ordinal before first submission. A submitted
 * grant is never replayed. Elapsed deadlines do not release the fence. */
enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_begin(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t prepare_ordinal, const struct ianus_executor_ipc_publication_vnext *transition,
    uint64_t now_ms);
enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_grant(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t prepare_ordinal, uint64_t grant_ordinal, bool preceding_effects_settled,
    uint64_t now_ms);

/* Explicit cancellation before any grant ordinal is reserved. An expired
 * preparation stays fenced until this exact previous-state proof or reap. */
enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_abort_ungranted(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t prepare_ordinal, enum ianus_store_read_result read_result,
    uint64_t generation, const struct ianus_writer_fingerprint *fingerprint,
    bool durable_verified, bool preceding_effects_settled);

/* Bind OBSERVED to the exact issued grant. Pass the result, generation and
 * fingerprint from the executor's independent read_published_at. Writer
 * evidence must confirm the terminal outcome and durability while the fence
 * is held. A child message or registry visibility alone grants no authority.
 * With equal old/new fingerprints, the operation changes only live intent. */
/* Observation transport has its own deadline. An exact durable result may
 * become visible after the grant's write cutoff. */
enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_resolve(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *launch,
    uint64_t operation, uint64_t grant_ordinal, const struct ianus_executor_ipc_publication_vnext *observed,
    enum ianus_store_read_result read_result, uint64_t generation, const struct ianus_writer_fingerprint *fingerprint,
    bool durable_verified, uint64_t now_ms);

/* Reap requires supervisor-side exact wait evidence, not channel EOF. Recover
 * requires an independently verified published generation and successful
 * attach/fsync by the sole successor writer under the same fence. Authorize
 * its fresh intent only after old native custody has settled. Never recover a
 * volatile intent or historical command result from the predecessor. */
bool ianus_executor_publication_vnext_reap(struct ianus_executor_publication_vnext *barrier,
    const ianus_respawn_permit_v1 *launch);
enum ianus_executor_publication_result_vnext ianus_executor_publication_vnext_recover(
    struct ianus_executor_publication_vnext *barrier, const ianus_respawn_permit_v1 *successor,
    uint64_t fresh_intent, enum ianus_store_read_result read_result, uint64_t generation,
    const struct ianus_writer_fingerprint *fingerprint, bool verified_new_writer_attach, bool preceding_effects_settled);

#endif
