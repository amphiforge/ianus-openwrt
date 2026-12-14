#ifndef IANUS_SUPERVISOR_RECOVERY_H
#define IANUS_SUPERVISOR_RECOVERY_H

#include "ianus_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ianus_supervisor_recovery_v1 ianus_supervisor_recovery_v1;

enum {
    IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE = 56,
    IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS = 3,
    IANUS_SUPERVISOR_RECOVERY_V1_EVIDENCE_MAX = 256
};

typedef enum {
    IANUS_SUPERVISOR_PHASE_IDLE = 0,
    IANUS_SUPERVISOR_PHASE_RECOVERING,
    IANUS_SUPERVISOR_PHASE_RECOVERED,
    IANUS_SUPERVISOR_PHASE_TERMINAL,
    IANUS_SUPERVISOR_PHASE_COUNT
} ianus_supervisor_phase_v1;

typedef enum {
    IANUS_SUPERVISOR_REASON_BOOT_INITIALIZED = 0,
    IANUS_SUPERVISOR_REASON_REBOOT_RESET,
    IANUS_SUPERVISOR_REASON_UNEXPECTED_STOP,
    IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED,
    IANUS_SUPERVISOR_REASON_RECOVERY_COMPLETE,
    IANUS_SUPERVISOR_REASON_ATTEMPTS_EXHAUSTED,
    IANUS_SUPERVISOR_REASON_EXTERNAL_RECOVERY,
    IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID,
    IANUS_SUPERVISOR_REASON_TERMINAL_STORE_FAILURE,
    IANUS_SUPERVISOR_REASON_TERMINAL_STORE_UNCERTAIN,
    IANUS_SUPERVISOR_REASON_COUNT
} ianus_supervisor_reason_v1;

/* Finite, pointer-free, non-secret copy for status and evidence consumers. */
typedef struct {
    uint32_t schema_version;
    uint64_t boot_id;
    bool incident_present;
    uint64_t incident_id;
    ianus_monotonic_stamp crash_stamp;
    ianus_supervisor_phase_v1 phase;
    uint8_t committed_attempts;
    uint8_t last_attempt;
    uint64_t last_runtime_id;
    ianus_supervisor_reason_v1 reason;
} ianus_supervisor_recovery_projection_v1;

typedef enum {
    IANUS_SUPERVISOR_CODEC_OK = 0,
    IANUS_SUPERVISOR_CODEC_INVALID_ARGUMENT,
    IANUS_SUPERVISOR_CODEC_BAD_MAGIC,
    IANUS_SUPERVISOR_CODEC_UNSUPPORTED_VERSION,
    IANUS_SUPERVISOR_CODEC_BAD_SIZE,
    IANUS_SUPERVISOR_CODEC_INTEGRITY_FAILURE,
    IANUS_SUPERVISOR_CODEC_INVALID_LEDGER,
    IANUS_SUPERVISOR_CODEC_RESULT_COUNT
} ianus_supervisor_codec_result_v1;

typedef enum {
    IANUS_SUPERVISOR_STORE_READ_OK = 0,
    IANUS_SUPERVISOR_STORE_READ_MISSING,
    IANUS_SUPERVISOR_STORE_READ_FAILURE,
    IANUS_SUPERVISOR_STORE_READ_UNCERTAIN,
    IANUS_SUPERVISOR_STORE_READ_RESULT_COUNT
} ianus_supervisor_store_read_result_v1;

typedef enum {
    IANUS_SUPERVISOR_STORE_COMMITTED = 0,
    IANUS_SUPERVISOR_STORE_NOT_COMMITTED,
    IANUS_SUPERVISOR_STORE_COMMIT_UNCERTAIN,
    IANUS_SUPERVISOR_STORE_COMMIT_RESULT_COUNT
} ianus_supervisor_store_commit_result_v1;

/* Supervisor-only port. Controller-facing code must never receive this value. */
typedef struct {
    void *context;
    ianus_supervisor_store_read_result_v1 (*read)(
        void *context, unsigned char *bytes, size_t capacity, size_t *size);
    ianus_supervisor_store_commit_result_v1 (*commit)(
        void *context, const unsigned char *bytes, size_t size);
} ianus_supervisor_ledger_store_v1;

typedef enum {
    IANUS_SUPERVISOR_RECOVERY_OK = 0,
    IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT,
    IANUS_SUPERVISOR_RECOVERY_LIMIT_EXCEEDED,
    IANUS_SUPERVISOR_RECOVERY_ALLOCATION_FAILURE,
    IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED,
    IANUS_SUPERVISOR_RECOVERY_ALREADY_INITIALIZED,
    IANUS_SUPERVISOR_RECOVERY_STORE_MISSING,
    IANUS_SUPERVISOR_RECOVERY_STORE_FAILURE,
    IANUS_SUPERVISOR_RECOVERY_STORE_UNCERTAIN,
    IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID,
    IANUS_SUPERVISOR_RECOVERY_BOOT_MISMATCH,
    IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE,
    IANUS_SUPERVISOR_RECOVERY_REENTRANT,
    IANUS_SUPERVISOR_RECOVERY_ATTEMPTS_EXHAUSTED,
    IANUS_SUPERVISOR_RECOVERY_RESULT_COUNT
} ianus_supervisor_recovery_result_v1;

ianus_supervisor_codec_result_v1 ianus_supervisor_ledger_v1_encode(
    const ianus_supervisor_recovery_projection_v1 *ledger,
    unsigned char bytes[IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE]);

ianus_supervisor_codec_result_v1 ianus_supervisor_ledger_v1_decode(
    const unsigned char *bytes, size_t size,
    ianus_supervisor_recovery_projection_v1 *ledger);

ianus_supervisor_recovery_result_v1 ianus_supervisor_recovery_v1_create(
    const ianus_allocator *allocator,
    const ianus_supervisor_ledger_store_v1 *store,
    ianus_supervisor_recovery_v1 **recovery);

void ianus_supervisor_recovery_v1_destroy(
    ianus_supervisor_recovery_v1 *recovery);

/* The only initialization path; it may replace absent or untrusted bytes. */
ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_trusted_boot_initialize(
    ianus_supervisor_recovery_v1 *recovery, uint64_t boot_id);

/*
 * Initializes from one strictly decoded current-boot ledger without writing
 * or resetting it. Any absent, uncertain, corrupt, or mismatched input leaves
 * a projectable local terminal truth for the expected boot.
 */
ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_adopt_current_boot(
    ianus_supervisor_recovery_v1 *recovery, uint64_t expected_boot_id);

/* Explicit reboot is the only in-lifetime fresh-boot reset path. */
ianus_supervisor_recovery_result_v1 ianus_supervisor_recovery_v1_reboot(
    ianus_supervisor_recovery_v1 *recovery, uint64_t new_boot_id);

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_unexpected_stop(
    ianus_supervisor_recovery_v1 *recovery, uint64_t incident_id,
    ianus_monotonic_stamp crash_stamp);

/* This records accounting only. It is not a launch capability or permit. */
ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_commit_attempt(
    ianus_supervisor_recovery_v1 *recovery, uint64_t runtime_id,
    uint8_t *committed_attempt);

/* Supervisor-side lifecycle transition; no controller acknowledgement seam. */
ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_mark_recovered(
    ianus_supervisor_recovery_v1 *recovery);

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_external_recovery(
    ianus_supervisor_recovery_v1 *recovery, uint64_t successor_incident_id,
    ianus_monotonic_stamp crash_stamp);

ianus_supervisor_recovery_result_v1 ianus_supervisor_recovery_v1_project(
    const ianus_supervisor_recovery_v1 *recovery,
    ianus_supervisor_recovery_projection_v1 *projection);

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_redacted_evidence(
    const ianus_supervisor_recovery_v1 *recovery, unsigned char *evidence,
    size_t evidence_capacity, size_t *evidence_size);

#endif
