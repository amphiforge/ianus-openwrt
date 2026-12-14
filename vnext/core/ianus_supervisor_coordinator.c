#include "ianus_supervisor_coordinator.h"

#include <stdio.h>
#include <string.h>

struct ianus_supervisor_coordinator_v1 {
    ianus_allocator allocator;
    ianus_supervisor_recovery_v1 *recovery;
    ianus_supervisor_spawn_port_v1 spawn_port;
    ianus_id_issuer runtime_ids;
    ianus_id_issuer permit_ids;
    ianus_supervisor_coordinator_phase_v1 phase;
    ianus_crash_safety_ticket_v1 ticket;
    ianus_respawn_permit_v1 tuple;
    ianus_monotonic_stamp safe_ready_stamp;
    ianus_monotonic_stamp consumed_stop_stamp;
    ianus_recovery_disposition_v1 disposition;
    ianus_generation_id generation;
    ianus_operation_id operation;
    uint64_t ticket_ids[IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS];
    uint8_t ticket_id_count;
    ianus_spawn_fact_kind_v1 consumed_stop_kind;
    bool ticket_present;
    bool ticket_consumed;
    bool tuple_present;
    bool active_present;
    bool spawn_started_consumed;
    bool stop_consumed;
    bool safe_ready_consumed;
    bool recovery_complete_consumed;
    bool mutating;
};

static bool allocator_valid(const ianus_allocator *allocator)
{
    return (allocator != NULL) && (allocator->allocate != NULL) &&
           (allocator->deallocate != NULL);
}

static bool spawn_port_valid(const ianus_supervisor_spawn_port_v1 *port)
{
    return (port != NULL) && (port->reserve != NULL) &&
           (port->abort_reserved != NULL) &&
           (port->publish_reserved != NULL);
}

static bool ticket_valid(const ianus_crash_safety_ticket_v1 *ticket)
{
    return (ticket != NULL) &&
           (ticket->contract_version ==
            IANUS_SUPERVISOR_COORDINATOR_V1_VERSION) &&
           (ticket->boot_id != 0U) && (ticket->incident_id != 0U) &&
           (ticket->crash_stamp.value != 0U) &&
           (ticket->ticket_id != 0U) &&
           (ticket->target_contract_id != 0U) &&
           (ticket->direct_safe_confirmation_stamp.value != 0U) &&
           (ticket->direct_safe_confirmation_stamp.value >=
            ticket->crash_stamp.value);
}

static bool ticket_equal(const ianus_crash_safety_ticket_v1 *left,
                         const ianus_crash_safety_ticket_v1 *right)
{
    return (left->contract_version == right->contract_version) &&
           (left->boot_id == right->boot_id) &&
           (left->incident_id == right->incident_id) &&
           (left->crash_stamp.value == right->crash_stamp.value) &&
           (left->ticket_id == right->ticket_id) &&
           (left->target_contract_id == right->target_contract_id) &&
           (left->direct_safe_confirmation_stamp.value ==
           right->direct_safe_confirmation_stamp.value);
}

static bool ticket_id_seen(
    const ianus_supervisor_coordinator_v1 *coordinator,
    uint64_t ticket_id)
{
    uint8_t index;
    for (index = 0U; index < coordinator->ticket_id_count; ++index) {
        if (coordinator->ticket_ids[index] == ticket_id) {
            return true;
        }
    }
    return false;
}

static bool tuple_shape_valid(uint32_t version, uint64_t boot_id,
                              uint64_t incident_id, uint8_t attempt,
                              uint64_t runtime_id, uint64_t permit_id)
{
    return (version == IANUS_SUPERVISOR_COORDINATOR_V1_VERSION) &&
           (boot_id != 0U) && (incident_id != 0U) && (attempt != 0U) &&
           (attempt <= IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) &&
           (runtime_id != 0U) && (permit_id != 0U);
}

static bool tuple_equal(const ianus_respawn_permit_v1 *tuple,
                        uint32_t version, uint64_t boot_id,
                        uint64_t incident_id, uint8_t attempt,
                        uint64_t runtime_id, uint64_t permit_id)
{
    return (tuple->contract_version == version) &&
           (tuple->boot_id == boot_id) &&
           (tuple->incident_id == incident_id) &&
           (tuple->attempt == attempt) &&
           (tuple->runtime_id == runtime_id) &&
           (tuple->permit_id == permit_id);
}

static ianus_supervisor_coordinator_result_v1 begin_mutation(
    ianus_supervisor_coordinator_v1 *coordinator)
{
    if (coordinator == NULL) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (coordinator->mutating) {
        return IANUS_SUPERVISOR_COORDINATOR_REENTRANT;
    }
    coordinator->mutating = true;
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}

static ianus_supervisor_coordinator_result_v1 finish_mutation(
    ianus_supervisor_coordinator_v1 *coordinator,
    ianus_supervisor_coordinator_result_v1 result)
{
    coordinator->mutating = false;
    return result;
}

static ianus_supervisor_coordinator_result_v1 map_store_result(
    ianus_supervisor_recovery_result_v1 result)
{
    switch (result) {
    case IANUS_SUPERVISOR_RECOVERY_OK:
        return IANUS_SUPERVISOR_COORDINATOR_OK;
    case IANUS_SUPERVISOR_RECOVERY_STORE_FAILURE:
        return IANUS_SUPERVISOR_COORDINATOR_STORE_FAILURE;
    case IANUS_SUPERVISOR_RECOVERY_STORE_UNCERTAIN:
        return IANUS_SUPERVISOR_COORDINATOR_STORE_UNCERTAIN;
    case IANUS_SUPERVISOR_RECOVERY_ATTEMPTS_EXHAUSTED:
        return IANUS_SUPERVISOR_COORDINATOR_ATTEMPTS_EXHAUSTED;
    case IANUS_SUPERVISOR_RECOVERY_REENTRANT:
        return IANUS_SUPERVISOR_COORDINATOR_REENTRANT;
    case IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE:
        return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
    case IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT:
    case IANUS_SUPERVISOR_RECOVERY_LIMIT_EXCEEDED:
    case IANUS_SUPERVISOR_RECOVERY_ALLOCATION_FAILURE:
    case IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED:
    case IANUS_SUPERVISOR_RECOVERY_ALREADY_INITIALIZED:
    case IANUS_SUPERVISOR_RECOVERY_STORE_MISSING:
    case IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID:
    case IANUS_SUPERVISOR_RECOVERY_BOOT_MISMATCH:
    case IANUS_SUPERVISOR_RECOVERY_RESULT_COUNT:
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
}

static void become_terminal(ianus_supervisor_coordinator_v1 *coordinator)
{
    coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_TERMINAL;
    coordinator->active_present = false;
}

static bool zero_attempt_external_successor(
    const ianus_supervisor_recovery_projection_v1 *ledger)
{
    return ledger->incident_present &&
           (ledger->phase == IANUS_SUPERVISOR_PHASE_RECOVERING) &&
           (ledger->committed_attempts == 0U) &&
           (ledger->last_attempt == 0U) &&
           (ledger->last_runtime_id == 0U) &&
           (ledger->reason == IANUS_SUPERVISOR_REASON_EXTERNAL_RECOVERY);
}

static bool ticket_matches_successor(
    const ianus_crash_safety_ticket_v1 *ticket,
    const ianus_supervisor_recovery_projection_v1 *ledger)
{
    return (ticket->boot_id == ledger->boot_id) &&
           (ticket->incident_id == ledger->incident_id) &&
           (ticket->crash_stamp.value == ledger->crash_stamp.value);
}

static void record_fresh_ticket(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket)
{
    coordinator->ticket = *ticket;
    coordinator->ticket_present = true;
    coordinator->ticket_consumed = false;
    (void)memset(coordinator->ticket_ids, 0,
                 sizeof(coordinator->ticket_ids));
    coordinator->ticket_ids[0] = ticket->ticket_id;
    coordinator->ticket_id_count = 1U;
    coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE;
    coordinator->tuple_present = false;
    coordinator->active_present = false;
    coordinator->spawn_started_consumed = false;
    coordinator->stop_consumed = false;
    coordinator->safe_ready_consumed = false;
    coordinator->recovery_complete_consumed = false;
    coordinator->safe_ready_stamp.value = 0U;
    coordinator->consumed_stop_stamp.value = 0U;
    coordinator->disposition = IANUS_RECOVERY_DISPOSITION_NONE;
    coordinator->generation.value = 0U;
    coordinator->operation.value = 0U;
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_create(
    const ianus_allocator *allocator,
    ianus_supervisor_recovery_v1 *recovery,
    const ianus_supervisor_spawn_port_v1 *spawn_port,
    uint64_t first_runtime_id, uint64_t first_permit_id,
    ianus_supervisor_coordinator_v1 **coordinator)
{
    ianus_supervisor_coordinator_v1 *created;
    ianus_supervisor_recovery_projection_v1 ledger;
    if (coordinator != NULL) {
        *coordinator = NULL;
    }
    if (!allocator_valid(allocator) || (recovery == NULL) ||
        !spawn_port_valid(spawn_port) || (coordinator == NULL) ||
        (first_runtime_id == 0U) || (first_permit_id == 0U)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (ianus_supervisor_recovery_v1_project(recovery, &ledger) !=
        IANUS_SUPERVISOR_RECOVERY_OK) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    created = allocator->allocate(allocator->context, sizeof(*created));
    if (created == NULL) {
        return IANUS_SUPERVISOR_COORDINATOR_ALLOCATION_FAILURE;
    }
    (void)memset(created, 0, sizeof(*created));
    created->allocator = *allocator;
    created->recovery = recovery;
    created->spawn_port = *spawn_port;
    if ((ianus_id_issuer_init(&created->runtime_ids, first_runtime_id) !=
         IANUS_ISSUE_OK) ||
        (ianus_id_issuer_init(&created->permit_ids, first_permit_id) !=
         IANUS_ISSUE_OK)) {
        allocator->deallocate(allocator->context, created);
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (ledger.phase == IANUS_SUPERVISOR_PHASE_IDLE) {
        created->phase = IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE;
    } else if (ledger.phase == IANUS_SUPERVISOR_PHASE_RECOVERED) {
        created->phase = IANUS_SUPERVISOR_COORDINATOR_RECOVERED;
    } else {
        created->phase = IANUS_SUPERVISOR_COORDINATOR_TERMINAL;
    }
    *coordinator = created;
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}

void ianus_supervisor_coordinator_v1_destroy(
    ianus_supervisor_coordinator_v1 *coordinator)
{
    ianus_allocator allocator;
    if (coordinator == NULL) {
        return;
    }
    allocator = coordinator->allocator;
    (void)memset(coordinator, 0, sizeof(*coordinator));
    allocator.deallocate(allocator.context, coordinator);
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_create_successor(
    const ianus_allocator *allocator,
    ianus_supervisor_recovery_v1 *recovery,
    const ianus_supervisor_spawn_port_v1 *spawn_port,
    uint64_t first_runtime_id, uint64_t first_permit_id,
    ianus_supervisor_coordinator_v1 **coordinator)
{
    ianus_supervisor_coordinator_v1 *created;
    ianus_supervisor_recovery_projection_v1 ledger;
    if (coordinator != NULL) {
        *coordinator = NULL;
    }
    if (!allocator_valid(allocator) || (recovery == NULL) ||
        !spawn_port_valid(spawn_port) || (coordinator == NULL) ||
        (first_runtime_id == 0U) || (first_permit_id == 0U)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (ianus_supervisor_recovery_v1_project(recovery, &ledger) !=
            IANUS_SUPERVISOR_RECOVERY_OK ||
        ledger.phase != IANUS_SUPERVISOR_PHASE_RECOVERING ||
        ledger.reason != IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED ||
        !ledger.incident_present || ledger.incident_id == 0U ||
        ledger.crash_stamp.value == 0U || ledger.committed_attempts == 0U ||
        ledger.committed_attempts >
            IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS ||
        ledger.last_attempt != ledger.committed_attempts ||
        ledger.last_runtime_id == 0U) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    created = allocator->allocate(allocator->context, sizeof(*created));
    if (created == NULL) {
        return IANUS_SUPERVISOR_COORDINATOR_ALLOCATION_FAILURE;
    }
    (void)memset(created, 0, sizeof(*created));
    created->allocator = *allocator;
    created->recovery = recovery;
    created->spawn_port = *spawn_port;
    if ((ianus_id_issuer_init(&created->runtime_ids, first_runtime_id) !=
         IANUS_ISSUE_OK) ||
        (ianus_id_issuer_init(&created->permit_ids, first_permit_id) !=
         IANUS_ISSUE_OK)) {
        allocator->deallocate(allocator->context, created);
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    created->phase = IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE;
    *coordinator = created;
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}

static ianus_supervisor_coordinator_result_v1 begin_incident_inner(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket)
{
    ianus_supervisor_recovery_projection_v1 ledger;
    ianus_supervisor_recovery_result_v1 recovery_result;
    ianus_supervisor_coordinator_result_v1 result;
    if (!ticket_valid(ticket)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (coordinator->ticket_present &&
        ticket_equal(&coordinator->ticket, ticket)) {
        return IANUS_SUPERVISOR_COORDINATOR_DUPLICATE;
    }
    if (coordinator->ticket_present &&
        ticket_id_seen(coordinator, ticket->ticket_id)) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (coordinator->ticket_present && coordinator->ticket_consumed &&
        coordinator->stop_consumed &&
        (coordinator->phase == IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE)) {
        if ((ticket->boot_id != coordinator->ticket.boot_id) ||
            (ticket->incident_id != coordinator->ticket.incident_id) ||
            (ticket->target_contract_id !=
             coordinator->ticket.target_contract_id) ||
            (ticket->ticket_id == coordinator->ticket.ticket_id) ||
            (ticket->crash_stamp.value !=
             coordinator->consumed_stop_stamp.value)) {
            return IANUS_SUPERVISOR_COORDINATOR_STALE;
        }
        if (coordinator->ticket_id_count >=
            IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) {
            return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
        }
        coordinator->ticket = *ticket;
        coordinator->ticket_consumed = false;
        coordinator->ticket_ids[coordinator->ticket_id_count] =
            ticket->ticket_id;
        ++coordinator->ticket_id_count;
        coordinator->tuple_present = false;
        coordinator->active_present = false;
        coordinator->spawn_started_consumed = false;
        coordinator->stop_consumed = false;
        coordinator->safe_ready_consumed = false;
        coordinator->recovery_complete_consumed = false;
        coordinator->safe_ready_stamp.value = 0U;
        coordinator->consumed_stop_stamp.value = 0U;
        coordinator->disposition = IANUS_RECOVERY_DISPOSITION_NONE;
        coordinator->generation.value = 0U;
        coordinator->operation.value = 0U;
        return IANUS_SUPERVISOR_COORDINATOR_OK;
    }
    if (coordinator->ticket_present &&
        (coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_RECOVERED)) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (coordinator->ticket_present &&
        (ticket->incident_id == coordinator->ticket.incident_id)) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (!coordinator->ticket_present) {
        if (ianus_supervisor_recovery_v1_project(coordinator->recovery,
                                                  &ledger) !=
            IANUS_SUPERVISOR_RECOVERY_OK) {
            become_terminal(coordinator);
            return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
        }
        if (zero_attempt_external_successor(&ledger)) {
            if (!ticket_matches_successor(ticket, &ledger)) {
                return IANUS_SUPERVISOR_COORDINATOR_STALE;
            }
            record_fresh_ticket(coordinator, ticket);
            return IANUS_SUPERVISOR_COORDINATOR_OK;
        }
    }
    if (coordinator->phase == IANUS_SUPERVISOR_COORDINATOR_TERMINAL) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    if ((coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE) &&
        (coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_RECOVERED)) {
        return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
    }
    if (ianus_supervisor_recovery_v1_project(coordinator->recovery,
                                              &ledger) !=
        IANUS_SUPERVISOR_RECOVERY_OK) {
        become_terminal(coordinator);
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    if (ticket->boot_id != ledger.boot_id) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    recovery_result = ianus_supervisor_recovery_v1_unexpected_stop(
        coordinator->recovery, ticket->incident_id, ticket->crash_stamp);
    result = map_store_result(recovery_result);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) {
        if ((result == IANUS_SUPERVISOR_COORDINATOR_ATTEMPTS_EXHAUSTED) ||
            (result == IANUS_SUPERVISOR_COORDINATOR_STORE_FAILURE) ||
            (result == IANUS_SUPERVISOR_COORDINATOR_STORE_UNCERTAIN) ||
            (result == IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE)) {
            become_terminal(coordinator);
        }
        return result;
    }
    record_fresh_ticket(coordinator, ticket);
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_begin_incident(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket)
{
    ianus_supervisor_coordinator_result_v1 result =
        begin_mutation(coordinator);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) {
        return result;
    }
    return finish_mutation(coordinator,
                           begin_incident_inner(coordinator, ticket));
}

static ianus_supervisor_coordinator_result_v1 issue_permit_inner(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket,
    ianus_respawn_permit_v1 *permit)
{
    ianus_supervisor_recovery_projection_v1 ledger;
    ianus_respawn_permit_v1 draft;
    ianus_supervisor_recovery_result_v1 recovery_result;
    ianus_supervisor_coordinator_result_v1 result;
    uint64_t runtime_id;
    uint64_t permit_id;
    uint8_t committed_attempt = 0U;
    uint8_t expected_attempt;
    (void)memset(permit, 0, sizeof(*permit));
    if (!ticket_valid(ticket)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (!coordinator->ticket_present ||
        !ticket_equal(&coordinator->ticket, ticket)) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (coordinator->phase == IANUS_SUPERVISOR_COORDINATOR_TERMINAL) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    if (coordinator->ticket_consumed) {
        return IANUS_SUPERVISOR_COORDINATOR_DUPLICATE;
    }
    if (coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE) {
        return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
    }
    if (ianus_supervisor_recovery_v1_project(coordinator->recovery,
                                              &ledger) !=
        IANUS_SUPERVISOR_RECOVERY_OK) {
        become_terminal(coordinator);
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    if ((ledger.boot_id != ticket->boot_id) ||
        !ledger.incident_present ||
        (ledger.incident_id != ticket->incident_id) ||
        ((ledger.committed_attempts == 0U) &&
         (ledger.crash_stamp.value != ticket->crash_stamp.value))) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (ledger.committed_attempts >=
        IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) {
        become_terminal(coordinator);
        return IANUS_SUPERVISOR_COORDINATOR_ATTEMPTS_EXHAUSTED;
    }
    expected_attempt = (uint8_t)(ledger.committed_attempts + 1U);
    if (ianus_id_issue(&coordinator->runtime_ids, &runtime_id) !=
        IANUS_ISSUE_OK) {
        return IANUS_SUPERVISOR_COORDINATOR_IDENTIFIER_EXHAUSTED;
    }
    if (ianus_id_issue(&coordinator->permit_ids, &permit_id) !=
        IANUS_ISSUE_OK) {
        return IANUS_SUPERVISOR_COORDINATOR_IDENTIFIER_EXHAUSTED;
    }
    (void)memset(&draft, 0, sizeof(draft));
    draft.contract_version = IANUS_SUPERVISOR_COORDINATOR_V1_VERSION;
    draft.boot_id = ticket->boot_id;
    draft.incident_id = ticket->incident_id;
    draft.attempt = expected_attempt;
    draft.runtime_id = runtime_id;
    draft.permit_id = permit_id;
    if (coordinator->spawn_port.reserve(coordinator->spawn_port.context,
                                        &draft) !=
        IANUS_SPAWN_RESERVE_OK) {
        return IANUS_SUPERVISOR_COORDINATOR_CAPACITY_FAILURE;
    }
    recovery_result = ianus_supervisor_recovery_v1_commit_attempt(
        coordinator->recovery, runtime_id, &committed_attempt);
    result = map_store_result(recovery_result);
    if ((result != IANUS_SUPERVISOR_COORDINATOR_OK) ||
        (committed_attempt != expected_attempt)) {
        coordinator->spawn_port.abort_reserved(
            coordinator->spawn_port.context);
        if (result == IANUS_SUPERVISOR_COORDINATOR_OK) {
            result = IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
        }
        if ((result == IANUS_SUPERVISOR_COORDINATOR_STORE_FAILURE) ||
            (result == IANUS_SUPERVISOR_COORDINATOR_STORE_UNCERTAIN) ||
            (result == IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE)) {
            become_terminal(coordinator);
        }
        return result;
    }
    coordinator->tuple = draft;
    coordinator->tuple_present = true;
    coordinator->active_present = true;
    coordinator->ticket_consumed = true;
    coordinator->spawn_started_consumed = false;
    coordinator->stop_consumed = false;
    coordinator->safe_ready_consumed = false;
    coordinator->recovery_complete_consumed = false;
    coordinator->safe_ready_stamp.value = 0U;
    coordinator->disposition = IANUS_RECOVERY_DISPOSITION_NONE;
    coordinator->generation.value = 0U;
    coordinator->operation.value = 0U;
    coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_AWAITING_SPAWN;
    *permit = draft;
    coordinator->spawn_port.publish_reserved(
        coordinator->spawn_port.context);
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_issue_permit(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket,
    ianus_respawn_permit_v1 *permit)
{
    ianus_supervisor_coordinator_result_v1 result;
    if (permit == NULL) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    (void)memset(permit, 0, sizeof(*permit));
    result = begin_mutation(coordinator);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) {
        return result;
    }
    return finish_mutation(
        coordinator, issue_permit_inner(coordinator, ticket, permit));
}

static ianus_supervisor_coordinator_result_v1 observe_spawn_inner(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_normalized_spawn_fact_v1 *fact)
{
    ianus_supervisor_recovery_result_v1 recovery_result;
    ianus_supervisor_coordinator_result_v1 result;
    if ((fact == NULL) ||
        !tuple_shape_valid(fact->contract_version, fact->boot_id,
                           fact->incident_id, fact->attempt,
                           fact->runtime_id, fact->permit_id) ||
        (fact->kind >= IANUS_SPAWN_FACT_KIND_COUNT) ||
        (fact->observation_stamp.value == 0U)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (!coordinator->tuple_present ||
        !tuple_equal(&coordinator->tuple, fact->contract_version,
                     fact->boot_id, fact->incident_id, fact->attempt,
                     fact->runtime_id, fact->permit_id)) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (fact->kind == IANUS_SPAWN_STARTED) {
        if (coordinator->spawn_started_consumed) {
            return IANUS_SUPERVISOR_COORDINATOR_DUPLICATE;
        }
        if (coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_AWAITING_SPAWN) {
            return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
        }
        coordinator->spawn_started_consumed = true;
        coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_AWAITING_SAFE_READY;
        return IANUS_SUPERVISOR_COORDINATOR_OK;
    }
    if (coordinator->stop_consumed &&
        (coordinator->consumed_stop_kind == fact->kind)) {
        return IANUS_SUPERVISOR_COORDINATOR_DUPLICATE;
    }
    if ((fact->kind == IANUS_SPAWN_FAILED) &&
        (coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_AWAITING_SPAWN)) {
        return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
    }
    if (!coordinator->active_present ||
        (coordinator->phase == IANUS_SUPERVISOR_COORDINATOR_RECOVERED) ||
        (coordinator->phase == IANUS_SUPERVISOR_COORDINATOR_TERMINAL) ||
        (coordinator->phase == IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE)) {
        return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
    }
    recovery_result = ianus_supervisor_recovery_v1_unexpected_stop(
        coordinator->recovery, fact->incident_id,
        fact->observation_stamp);
    result = map_store_result(recovery_result);
    coordinator->stop_consumed = true;
    coordinator->consumed_stop_kind = fact->kind;
    coordinator->consumed_stop_stamp = fact->observation_stamp;
    coordinator->active_present = false;
    coordinator->safe_ready_stamp.value = 0U;
    coordinator->disposition = IANUS_RECOVERY_DISPOSITION_NONE;
    coordinator->generation.value = 0U;
    coordinator->operation.value = 0U;
    if (result == IANUS_SUPERVISOR_COORDINATOR_OK) {
        coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE;
    } else if (result == IANUS_SUPERVISOR_COORDINATOR_ATTEMPTS_EXHAUSTED) {
        become_terminal(coordinator);
    } else {
        become_terminal(coordinator);
    }
    return result;
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_observe_spawn(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_normalized_spawn_fact_v1 *fact)
{
    ianus_supervisor_coordinator_result_v1 result =
        begin_mutation(coordinator);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) {
        return result;
    }
    return finish_mutation(coordinator,
                           observe_spawn_inner(coordinator, fact));
}

static bool acknowledgement_shape_valid(
    const ianus_controller_recovery_ack_v1 *ack)
{
    if ((ack == NULL) ||
        !tuple_shape_valid(ack->contract_version, ack->boot_id,
                           ack->incident_id, ack->attempt,
                           ack->runtime_id, ack->permit_id) ||
        (ack->kind >= IANUS_CONTROLLER_ACK_KIND_COUNT) ||
        (ack->confirmation_stamp.value == 0U) ||
        (ack->disposition >= IANUS_RECOVERY_DISPOSITION_COUNT)) {
        return false;
    }
    if (ack->kind == IANUS_CONTROLLER_ACK_SAFE_READY) {
        return (ack->disposition == IANUS_RECOVERY_DISPOSITION_NONE) &&
               (ack->generation.value == 0U) &&
               (ack->operation.value == 0U);
    }
    if ((ack->disposition == IANUS_RECOVERY_DISPOSITION_NORMAL_POLICY) ||
        (ack->disposition == IANUS_RECOVERY_DISPOSITION_GLOBAL_DIRECT)) {
        return (ack->generation.value != 0U) &&
               (ack->operation.value != 0U);
    }
    if (ack->disposition == IANUS_RECOVERY_DISPOSITION_STABLE_DIRECT_SAFE) {
        return (ack->generation.value == 0U) &&
               (ack->operation.value == 0U);
    }
    return false;
}

static ianus_supervisor_coordinator_result_v1 acknowledge_inner(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_controller_recovery_ack_v1 *ack)
{
    ianus_supervisor_recovery_result_v1 recovery_result;
    ianus_supervisor_coordinator_result_v1 result;
    if (!acknowledgement_shape_valid(ack)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (!coordinator->tuple_present ||
        !tuple_equal(&coordinator->tuple, ack->contract_version,
                     ack->boot_id, ack->incident_id, ack->attempt,
                     ack->runtime_id, ack->permit_id)) {
        return IANUS_SUPERVISOR_COORDINATOR_STALE;
    }
    if (ack->kind == IANUS_CONTROLLER_ACK_SAFE_READY) {
        if (coordinator->safe_ready_consumed) {
            return IANUS_SUPERVISOR_COORDINATOR_DUPLICATE;
        }
        if (coordinator->phase != IANUS_SUPERVISOR_COORDINATOR_AWAITING_SAFE_READY) {
            return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
        }
        coordinator->safe_ready_consumed = true;
        coordinator->safe_ready_stamp = ack->confirmation_stamp;
        coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_AWAITING_RECOVERY_COMPLETE;
        return IANUS_SUPERVISOR_COORDINATOR_OK;
    }
    if (coordinator->recovery_complete_consumed) {
        return IANUS_SUPERVISOR_COORDINATOR_DUPLICATE;
    }
    if (coordinator->phase !=
        IANUS_SUPERVISOR_COORDINATOR_AWAITING_RECOVERY_COMPLETE) {
        return IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER;
    }
    recovery_result = ianus_supervisor_recovery_v1_mark_recovered(
        coordinator->recovery);
    result = map_store_result(recovery_result);
    coordinator->recovery_complete_consumed = true;
    coordinator->active_present = false;
    if (result == IANUS_SUPERVISOR_COORDINATOR_OK) {
        coordinator->disposition = ack->disposition;
        coordinator->generation = ack->generation;
        coordinator->operation = ack->operation;
        coordinator->phase = IANUS_SUPERVISOR_COORDINATOR_RECOVERED;
    } else {
        become_terminal(coordinator);
    }
    return result;
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_acknowledge(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_controller_recovery_ack_v1 *acknowledgement)
{
    ianus_supervisor_coordinator_result_v1 result =
        begin_mutation(coordinator);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) {
        return result;
    }
    return finish_mutation(
        coordinator,
        acknowledge_inner(coordinator, acknowledgement));
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_project(
    const ianus_supervisor_coordinator_v1 *coordinator,
    ianus_supervisor_coordinator_projection_v1 *projection)
{
    if (projection != NULL) {
        (void)memset(projection, 0, sizeof(*projection));
    }
    if ((coordinator == NULL) || (projection == NULL)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (ianus_supervisor_recovery_v1_project(coordinator->recovery,
                                              &projection->ledger) !=
        IANUS_SUPERVISOR_RECOVERY_OK) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    projection->schema_version =
        IANUS_SUPERVISOR_COORDINATOR_V1_VERSION;
    projection->phase = coordinator->phase;
    projection->active_present = coordinator->active_present;
    if (coordinator->active_present) {
        projection->active_attempt = coordinator->tuple.attempt;
        projection->active_runtime_id = coordinator->tuple.runtime_id;
        projection->active_permit_id = coordinator->tuple.permit_id;
    }
    projection->safe_ready_stamp = coordinator->safe_ready_stamp;
    projection->disposition = coordinator->disposition;
    projection->generation = coordinator->generation;
    projection->operation = coordinator->operation;
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_redacted_evidence(
    const ianus_supervisor_coordinator_v1 *coordinator,
    unsigned char *evidence, size_t evidence_capacity,
    size_t *evidence_size)
{
    ianus_supervisor_coordinator_projection_v1 projection;
    char buffer[IANUS_SUPERVISOR_COORDINATOR_V1_EVIDENCE_MAX];
    int written;
    size_t required;
    if (evidence_size != NULL) {
        *evidence_size = 0U;
    }
    if ((coordinator == NULL) || (evidence == NULL) ||
        (evidence_size == NULL)) {
        return IANUS_SUPERVISOR_COORDINATOR_INVALID;
    }
    if (ianus_supervisor_coordinator_v1_project(coordinator, &projection) !=
        IANUS_SUPERVISOR_COORDINATOR_OK) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    written = snprintf(
        buffer, sizeof(buffer),
        "IANUSI8B schema=1 boot=%llu incident=%u incident_id=%llu "
        "crash=%llu ledger_phase=%u attempts=%u phase=%u active=%u "
        "attempt=%u runtime=%llu permit=%llu safe_ready=%llu "
        "disposition=%u generation=%llu operation=%llu redacted=1\n",
        (unsigned long long)projection.ledger.boot_id,
        projection.ledger.incident_present ? 1U : 0U,
        (unsigned long long)projection.ledger.incident_id,
        (unsigned long long)projection.ledger.crash_stamp.value,
        (unsigned int)projection.ledger.phase,
        (unsigned int)projection.ledger.committed_attempts,
        (unsigned int)projection.phase,
        projection.active_present ? 1U : 0U,
        (unsigned int)projection.active_attempt,
        (unsigned long long)projection.active_runtime_id,
        (unsigned long long)projection.active_permit_id,
        (unsigned long long)projection.safe_ready_stamp.value,
        (unsigned int)projection.disposition,
        (unsigned long long)projection.generation.value,
        (unsigned long long)projection.operation.value);
    if ((written < 0) || ((size_t)written >= sizeof(buffer))) {
        return IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE;
    }
    required = (size_t)written;
    *evidence_size = required;
    if (required > evidence_capacity) {
        return IANUS_SUPERVISOR_COORDINATOR_CAPACITY_FAILURE;
    }
    (void)memcpy(evidence, buffer, required);
    return IANUS_SUPERVISOR_COORDINATOR_OK;
}
