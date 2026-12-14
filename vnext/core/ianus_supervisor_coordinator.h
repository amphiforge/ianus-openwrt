#ifndef IANUS_SUPERVISOR_COORDINATOR_H
#define IANUS_SUPERVISOR_COORDINATOR_H

#include "ianus_supervisor_recovery.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ianus_supervisor_coordinator_v1
    ianus_supervisor_coordinator_v1;

enum {
    IANUS_SUPERVISOR_COORDINATOR_V1_VERSION = 1,
    IANUS_SUPERVISOR_COORDINATOR_V1_EVIDENCE_MAX = 384
};

typedef struct {
    uint32_t contract_version;
    uint64_t boot_id;
    uint64_t incident_id;
    ianus_monotonic_stamp crash_stamp;
    uint64_t ticket_id;
    uint64_t target_contract_id;
    ianus_monotonic_stamp direct_safe_confirmation_stamp;
} ianus_crash_safety_ticket_v1;

typedef struct {
    uint32_t contract_version;
    uint64_t boot_id;
    uint64_t incident_id;
    uint8_t attempt;
    uint64_t runtime_id;
    uint64_t permit_id;
} ianus_respawn_permit_v1;

typedef enum {
    IANUS_SPAWN_STARTED = 0,
    IANUS_SPAWN_FAILED,
    IANUS_SPAWN_UNEXPECTED_STOP,
    IANUS_SPAWN_FACT_KIND_COUNT
} ianus_spawn_fact_kind_v1;

typedef struct {
    uint32_t contract_version;
    uint64_t boot_id;
    uint64_t incident_id;
    uint8_t attempt;
    uint64_t runtime_id;
    uint64_t permit_id;
    ianus_spawn_fact_kind_v1 kind;
    ianus_monotonic_stamp observation_stamp;
} ianus_normalized_spawn_fact_v1;

typedef enum {
    IANUS_CONTROLLER_ACK_SAFE_READY = 0,
    IANUS_CONTROLLER_ACK_RECOVERY_COMPLETE,
    IANUS_CONTROLLER_ACK_KIND_COUNT
} ianus_controller_ack_kind_v1;

typedef enum {
    IANUS_RECOVERY_DISPOSITION_NONE = 0,
    IANUS_RECOVERY_DISPOSITION_NORMAL_POLICY,
    IANUS_RECOVERY_DISPOSITION_GLOBAL_DIRECT,
    IANUS_RECOVERY_DISPOSITION_STABLE_DIRECT_SAFE,
    IANUS_RECOVERY_DISPOSITION_COUNT
} ianus_recovery_disposition_v1;

typedef struct {
    uint32_t contract_version;
    uint64_t boot_id;
    uint64_t incident_id;
    uint8_t attempt;
    uint64_t runtime_id;
    uint64_t permit_id;
    ianus_controller_ack_kind_v1 kind;
    ianus_monotonic_stamp confirmation_stamp;
    ianus_recovery_disposition_v1 disposition;
    ianus_generation_id generation;
    ianus_operation_id operation;
} ianus_controller_recovery_ack_v1;

typedef enum {
    IANUS_SPAWN_RESERVE_OK = 0,
    IANUS_SPAWN_RESERVE_CAPACITY_FAILURE,
    IANUS_SPAWN_RESERVE_RESULT_COUNT
} ianus_spawn_reserve_result_v1;

/* A reservation owns capacity for exactly one permit handoff and one result. */
typedef struct {
    void *context;
    ianus_spawn_reserve_result_v1 (*reserve)(
        void *context, const ianus_respawn_permit_v1 *permit);
    void (*abort_reserved)(void *context);
    void (*publish_reserved)(void *context);
} ianus_supervisor_spawn_port_v1;

typedef enum {
    IANUS_SUPERVISOR_COORDINATOR_NO_ACTIVE = 0,
    IANUS_SUPERVISOR_COORDINATOR_AWAITING_SPAWN,
    IANUS_SUPERVISOR_COORDINATOR_AWAITING_SAFE_READY,
    IANUS_SUPERVISOR_COORDINATOR_AWAITING_RECOVERY_COMPLETE,
    IANUS_SUPERVISOR_COORDINATOR_RECOVERED,
    IANUS_SUPERVISOR_COORDINATOR_TERMINAL,
    IANUS_SUPERVISOR_COORDINATOR_PHASE_COUNT
} ianus_supervisor_coordinator_phase_v1;

typedef enum {
    IANUS_SUPERVISOR_COORDINATOR_OK = 0,
    IANUS_SUPERVISOR_COORDINATOR_INVALID,
    IANUS_SUPERVISOR_COORDINATOR_STALE,
    IANUS_SUPERVISOR_COORDINATOR_DUPLICATE,
    IANUS_SUPERVISOR_COORDINATOR_OUT_OF_ORDER,
    IANUS_SUPERVISOR_COORDINATOR_REENTRANT,
    IANUS_SUPERVISOR_COORDINATOR_CAPACITY_FAILURE,
    IANUS_SUPERVISOR_COORDINATOR_IDENTIFIER_EXHAUSTED,
    IANUS_SUPERVISOR_COORDINATOR_ALLOCATION_FAILURE,
    IANUS_SUPERVISOR_COORDINATOR_STORE_FAILURE,
    IANUS_SUPERVISOR_COORDINATOR_STORE_UNCERTAIN,
    IANUS_SUPERVISOR_COORDINATOR_ATTEMPTS_EXHAUSTED,
    IANUS_SUPERVISOR_COORDINATOR_TERMINAL_FAILURE,
    IANUS_SUPERVISOR_COORDINATOR_RESULT_COUNT
} ianus_supervisor_coordinator_result_v1;

typedef struct {
    uint32_t schema_version;
    ianus_supervisor_recovery_projection_v1 ledger;
    ianus_supervisor_coordinator_phase_v1 phase;
    bool active_present;
    uint8_t active_attempt;
    uint64_t active_runtime_id;
    uint64_t active_permit_id;
    ianus_monotonic_stamp safe_ready_stamp;
    ianus_recovery_disposition_v1 disposition;
    ianus_generation_id generation;
    ianus_operation_id operation;
} ianus_supervisor_coordinator_projection_v1;

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_create(
    const ianus_allocator *allocator,
    ianus_supervisor_recovery_v1 *recovery,
    const ianus_supervisor_spawn_port_v1 *spawn_port,
    uint64_t first_runtime_id, uint64_t first_permit_id,
    ianus_supervisor_coordinator_v1 **coordinator);

/*
 * Creates a procd successor only from adopted recovering/attempt-committed
 * truth. It inherits no permit, active runtime, or ticket; begin_incident must
 * consume fresh direct-safe evidence before another permit can be issued.
 */
ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_create_successor(
    const ianus_allocator *allocator,
    ianus_supervisor_recovery_v1 *recovery,
    const ianus_supervisor_spawn_port_v1 *spawn_port,
    uint64_t first_runtime_id, uint64_t first_permit_id,
    ianus_supervisor_coordinator_v1 **coordinator);

void ianus_supervisor_coordinator_v1_destroy(
    ianus_supervisor_coordinator_v1 *coordinator);

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_begin_incident(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket);

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_issue_permit(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_crash_safety_ticket_v1 *ticket,
    ianus_respawn_permit_v1 *permit);

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_observe_spawn(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_normalized_spawn_fact_v1 *fact);

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_acknowledge(
    ianus_supervisor_coordinator_v1 *coordinator,
    const ianus_controller_recovery_ack_v1 *acknowledgement);

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_project(
    const ianus_supervisor_coordinator_v1 *coordinator,
    ianus_supervisor_coordinator_projection_v1 *projection);

ianus_supervisor_coordinator_result_v1
ianus_supervisor_coordinator_v1_redacted_evidence(
    const ianus_supervisor_coordinator_v1 *coordinator,
    unsigned char *evidence, size_t evidence_capacity,
    size_t *evidence_size);

#endif
