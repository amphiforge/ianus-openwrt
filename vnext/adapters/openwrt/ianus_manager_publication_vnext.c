#define _POSIX_C_SOURCE 200809L
#include "ianus_manager_publication_vnext.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        (uint64_t)now.tv_sec > (UINT64_MAX - 999u) / 1000u) return 0u;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static bool next(uint64_t prior, uint64_t after)
{
    return prior < UINT64_MAX && after == prior + 1u;
}

static bool equal_hash(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, IANUS_EXECUTOR_IPC_SHA256_BYTES) == 0;
}

static bool overlaps(const void *a, size_t a_size, const void *b, size_t b_size)
{
    if (!a_size || !b_size) return false;
    const uintptr_t left = (uintptr_t)a, right = (uintptr_t)b;
    return left <= right ? right - left < a_size : left - right < b_size;
}

static bool exact_prior(struct ianus_registry_store *store, const struct ianus_registry_writer *writer,
    const struct ianus_manager_publication_request_vnext *request,
    const struct ianus_writer_fingerprint *canonical)
{
    if (equal_hash(canonical->sha256, writer->registry.previous.sha256)) return true;

    /* An attached legacy envelope can encode the same validated state with
     * different bytes. Compare decoded states but send its exact raw digest. */
    struct ianus_registry_state *observed = malloc(sizeof(*observed));
    if (!observed) return false;
    struct ianus_store_readback readback;
    struct ianus_writer_fingerprint observed_canonical;
    size_t size;
    const bool exact = ianus_registry_store_load(store, observed, &readback) == IANUS_STORE_READ_OK &&
        observed->metadata.generation == writer->generation && readback.registry.present &&
        equal_hash(readback.registry.sha256, writer->registry.previous.sha256) &&
        ianus_registry_store_prepare_candidate(observed, request->encoded, request->capacity,
            &size, &observed_canonical) == IANUS_REGISTRY_CODEC_OK &&
        equal_hash(canonical->sha256, observed_canonical.sha256);
    free(observed);
    return exact;
}

static bool prepare_transition(struct ianus_registry_store *store, const struct ianus_registry_writer *writer,
    const struct ianus_manager_publication_request_vnext *request, struct ianus_executor_ipc_publication_vnext *tx)
{
    if (!store || !store->workspace || !writer || writer->context != store ||
        writer->ops != ianus_registry_store_io() || writer->running ||
        writer->registry.uncertain || !writer->registry.previous.present ||
        !request->current || !writer->generation || writer->generation != request->current->metadata.generation ||
        !request->encoded || !request->capacity || request->observation_deadline_ms < request->expires_ms)
        return false;
    const bool advances_intent = next(request->prior_intent, request->candidate_intent);
    if (request->candidate) {
        if ((!advances_intent && request->candidate_intent != request->prior_intent) ||
            !next(writer->generation, request->candidate->metadata.generation) ||
            (request->original.size != 0u && !request->original.data)) return false;
    } else if (!advances_intent || request->original.size || request->original.data) {
        return false;
    }
    /* Do not let preflight serialization overwrite the private capture. */
    if (overlaps(request->encoded, request->capacity, request->original.data, request->original.size) ||
        overlaps(request->encoded, request->capacity, request->current, sizeof(*request->current)) ||
        (request->candidate &&
            overlaps(request->encoded, request->capacity, request->candidate, sizeof(*request->candidate))) ||
        overlaps(request->encoded, request->capacity, store->workspace, sizeof(*store->workspace)))
        return false;

    struct ianus_writer_fingerprint current, candidate;
    size_t size;
    if (ianus_registry_store_prepare_candidate(request->current, request->encoded, request->capacity,
            &size, &current) != IANUS_REGISTRY_CODEC_OK || !exact_prior(store, writer, request, &current)) return false;
    candidate = writer->registry.previous;
    if (request->candidate &&
        (ianus_registry_store_prepare_candidate(request->candidate, request->encoded, request->capacity,
            &size, &candidate) != IANUS_REGISTRY_CODEC_OK ||
            equal_hash(candidate.sha256, writer->registry.previous.sha256))) return false;
    *tx = (struct ianus_executor_ipc_publication_vnext){
        .command = request->command, .target = request->target, .target_revision = request->target_revision,
        .command_sequence = request->command_sequence ? request->command_sequence : request->operation,
        .prior_generation = writer->generation,
        .candidate_generation = request->candidate ? request->candidate->metadata.generation : writer->generation,
        .prior_intent = request->prior_intent,
        .candidate_intent = request->candidate_intent,
        .expires_ms = request->expires_ms,
    };
    memcpy(tx->prior_sha256, writer->registry.previous.sha256, sizeof(tx->prior_sha256));
    memcpy(tx->candidate_sha256, candidate.sha256, sizeof(tx->candidate_sha256));
    return true;
}

static bool same_transition(const struct ianus_executor_ipc_publication_vnext *a,
    const struct ianus_executor_ipc_publication_vnext *b)
{
    return a->command_sequence == b->command_sequence &&
        a->command == b->command && a->target.high == b->target.high && a->target.low == b->target.low &&
        a->target_revision == b->target_revision &&
        a->prior_generation == b->prior_generation && a->candidate_generation == b->candidate_generation &&
        a->prior_intent == b->prior_intent && a->candidate_intent == b->candidate_intent &&
        a->expires_ms == b->expires_ms && a->outcome == b->outcome &&
        equal_hash(a->prior_sha256, b->prior_sha256) && equal_hash(a->candidate_sha256, b->candidate_sha256);
}

static bool exact_response(const struct ianus_manager_publication_vnext *publication,
    const struct ianus_executor_ipc_message_vnext *prepare, const struct ianus_executor_ipc_message_vnext *grant)
{
    return publication->prepare &&
        grant->client == -1 && grant->ack_kind == IANUS_CONTROLLER_ACK_SAFE_READY &&
        grant->disposition == IANUS_RECOVERY_DISPOSITION_NONE &&
        !grant->stamp.value && !grant->generation.value &&
        grant->operation.value == prepare->operation.value && grant->response_to == publication->prepare &&
        grant->ordinal > publication->last_grant && same_transition(&prepare->publication, &grant->publication);
}

static enum ianus_executor_ipc_publication_outcome_vnext writer_observation(
    const struct ianus_registry_writer *writer, enum ianus_writer_outcome outcome,
    const struct ianus_executor_ipc_publication_vnext *tx)
{
    if (outcome == IANUS_WRITER_SAVED && !writer->registry.uncertain &&
        writer->generation == tx->candidate_generation && writer->registry.previous.present &&
        equal_hash(writer->registry.previous.sha256, tx->candidate_sha256))
        return IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED;
    if ((outcome == IANUS_WRITER_INVALID || outcome == IANUS_WRITER_STALE || outcome == IANUS_WRITER_EXHAUSTED ||
            outcome == IANUS_WRITER_BUSY || outcome == IANUS_WRITER_NOT_SAVED) &&
        !writer->registry.uncertain && writer->generation == tx->prior_generation &&
        writer->registry.previous.present && equal_hash(writer->registry.previous.sha256, tx->prior_sha256))
        return IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED;
    return IANUS_EXECUTOR_IPC_PUBLICATION_UNCERTAIN;
}

struct ianus_manager_publication_result_vnext ianus_manager_publication_vnext_run(
    struct ianus_manager_publication_vnext *publication, struct ianus_registry_store *store,
    struct ianus_registry_writer *writer, const struct ianus_manager_publication_request_vnext *request,
    const struct ianus_manager_publication_port_vnext *port)
{
    struct ianus_manager_publication_result_vnext result = {0};
    if (!publication || publication->pending || publication->running || !request || !port ||
        !port->claim || !port->observe || !request->operation || request->operation <= publication->operation)
        return result;
    struct ianus_executor_ipc_message_vnext prepare = {
        .kind = IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE, .client = -1, .operation = {request->operation},
    };
    const uint64_t start = monotonic_ms();
    if (!start || start >= request->expires_ms || !prepare_transition(store, writer, request, &prepare.publication))
        return result;

    publication->operation = request->operation;
    publication->prepare = 0u;
    publication->grant = 0u;
    publication->outcome = IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED;
    publication->pending = true;
    publication->running = true;
    struct ianus_executor_ipc_message_vnext grant = {0};
    uint64_t ordinal = 0u;
    const enum ianus_executor_ipc_result_vnext claim = port->claim(port->context, &prepare, &ordinal, &grant);
    result.intent_only = request->candidate == NULL;
    result.outcome = IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED;
    if (!ordinal && claim != IANUS_EXECUTOR_IPC_OK) {
        publication->pending = false;
        goto done;
    }
    if (ordinal <= publication->last_prepare) goto done;
    publication->prepare = ordinal;
    publication->last_prepare = ordinal;
    if (claim != IANUS_EXECUTOR_IPC_OK || !exact_response(publication, &prepare, &grant)) goto done;
    if (grant.kind == IANUS_EXECUTOR_IPC_PUBLICATION_BUSY) {
        publication->last_grant = grant.ordinal; /* Both replies share the executor ordinal stream. */
        publication->pending = false;
        result.denied_busy = true;
        goto done;
    }
    if (grant.kind != IANUS_EXECUTOR_IPC_PUBLICATION_GRANT) goto done;
    publication->grant = grant.ordinal;
    publication->last_grant = grant.ordinal;
    struct ianus_executor_ipc_publication_vnext current;
    const uint64_t before_write = monotonic_ms();
    if (before_write >= start && before_write < request->expires_ms &&
        prepare_transition(store, writer, request, &current) && same_transition(&prepare.publication, &current)) {
        const uint64_t dispatch = monotonic_ms();
        if (dispatch >= before_write && dispatch < request->expires_ms) {
            if (result.intent_only) {
                result.outcome = IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED;
            } else {
                result.writer_called = true;
                result.writer_outcome = ianus_registry_store_publish(store, writer, request->current,
                    request->candidate, request->original, request->encoded, request->capacity);
                result.outcome = writer_observation(writer, result.writer_outcome, &prepare.publication);
            }
        }
    }
    struct ianus_executor_ipc_message_vnext observed = prepare;
    observed.kind = IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED;
    observed.response_to = grant.ordinal;
    observed.publication.outcome = result.outcome;
    publication->outcome = result.outcome;
    result.observation_submitted = port->observe(port->context, &observed, request->observation_deadline_ms) ==
        IANUS_EXECUTOR_IPC_OK;
done:
    publication->running = false;
    result.prepare_ordinal = publication->prepare;
    result.grant_ordinal = publication->grant;
    return result;
}

bool ianus_manager_publication_vnext_confirm(struct ianus_manager_publication_vnext *publication,
    uint64_t operation, uint64_t prepare, uint64_t grant, enum ianus_executor_ipc_publication_outcome_vnext outcome)
{
    if (!publication || publication->running || !publication->pending || !operation || !prepare ||
        publication->operation != operation || publication->prepare != prepare || publication->grant != grant ||
        publication->outcome != outcome || (outcome != IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED &&
            (outcome != IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED || grant == 0u))) return false;
    publication->pending = false;
    return true;
}
