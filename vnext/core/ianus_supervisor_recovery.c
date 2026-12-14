#include "ianus_supervisor_recovery.h"

#include <stdio.h>
#include <string.h>

enum {
    LEDGER_SCHEMA_VERSION = 1,
    OFFSET_SCHEMA = 8,
    OFFSET_SIZE = 10,
    OFFSET_PHASE = 12,
    OFFSET_ATTEMPTS = 13,
    OFFSET_LAST_ATTEMPT = 14,
    OFFSET_REASON = 15,
    OFFSET_FLAGS = 16,
    OFFSET_BOOT = 20,
    OFFSET_INCIDENT = 28,
    OFFSET_CRASH = 36,
    OFFSET_RUNTIME = 44,
    OFFSET_CRC = 52,
    FLAG_INCIDENT_PRESENT = 1
};

static const unsigned char ledger_magic[8] = {
    'I', 'A', 'N', 'U', 'S', 'S', 'R', '1'
};

struct ianus_supervisor_recovery_v1 {
    ianus_allocator allocator;
    ianus_supervisor_ledger_store_v1 store;
    ianus_supervisor_recovery_projection_v1 projection;
    bool initialized;
    bool locally_terminal;
    bool mutating;
};

static void put_u16(unsigned char *bytes, uint16_t value)
{
    bytes[0] = (unsigned char)(value >> 8U);
    bytes[1] = (unsigned char)value;
}

static void put_u32(unsigned char *bytes, uint32_t value)
{
    bytes[0] = (unsigned char)(value >> 24U);
    bytes[1] = (unsigned char)(value >> 16U);
    bytes[2] = (unsigned char)(value >> 8U);
    bytes[3] = (unsigned char)value;
}

static void put_u64(unsigned char *bytes, uint64_t value)
{
    size_t index;
    for (index = 0U; index < 8U; ++index) {
        bytes[7U - index] = (unsigned char)value;
        value >>= 8U;
    }
}

static uint16_t get_u16(const unsigned char *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8U) | bytes[1]);
}

static uint32_t get_u32(const unsigned char *bytes)
{
    return ((uint32_t)bytes[0] << 24U) | ((uint32_t)bytes[1] << 16U) |
           ((uint32_t)bytes[2] << 8U) | (uint32_t)bytes[3];
}

static uint64_t get_u64(const unsigned char *bytes)
{
    uint64_t value = 0U;
    size_t index;
    for (index = 0U; index < 8U; ++index) {
        value = (value << 8U) | bytes[index];
    }
    return value;
}

static uint32_t crc32(const unsigned char *bytes, size_t size)
{
    uint32_t crc = UINT32_C(0xffffffff);
    size_t index;
    for (index = 0U; index < size; ++index) {
        unsigned int bit;
        crc ^= bytes[index];
        for (bit = 0U; bit < 8U; ++bit) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & UINT32_C(1));
            crc = (crc >> 1U) ^ (UINT32_C(0xedb88320) & mask);
        }
    }
    return ~crc;
}

static bool common_valid(
    const ianus_supervisor_recovery_projection_v1 *ledger)
{
    return (ledger != NULL) &&
           (ledger->schema_version == LEDGER_SCHEMA_VERSION) &&
           (ledger->boot_id != 0U) &&
           (ledger->phase < IANUS_SUPERVISOR_PHASE_COUNT) &&
           (ledger->reason < IANUS_SUPERVISOR_REASON_COUNT) &&
           (ledger->committed_attempts <=
            IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) &&
           (ledger->last_attempt <= ledger->committed_attempts);
}

static bool ledger_valid(
    const ianus_supervisor_recovery_projection_v1 *ledger)
{
    if (!common_valid(ledger)) {
        return false;
    }
    if (ledger->phase == IANUS_SUPERVISOR_PHASE_IDLE) {
        return !ledger->incident_present && (ledger->incident_id == 0U) &&
               (ledger->crash_stamp.value == 0U) &&
               (ledger->committed_attempts == 0U) &&
               (ledger->last_attempt == 0U) &&
               (ledger->last_runtime_id == 0U) &&
               ((ledger->reason == IANUS_SUPERVISOR_REASON_BOOT_INITIALIZED) ||
                (ledger->reason == IANUS_SUPERVISOR_REASON_REBOOT_RESET));
    }
    if (!ledger->incident_present || (ledger->incident_id == 0U) ||
        (ledger->crash_stamp.value == 0U)) {
        return false;
    }
    if (ledger->phase == IANUS_SUPERVISOR_PHASE_RECOVERING) {
        if (ledger->committed_attempts == 0U) {
            return (ledger->last_attempt == 0U) &&
                   (ledger->last_runtime_id == 0U) &&
                   ((ledger->reason ==
                     IANUS_SUPERVISOR_REASON_UNEXPECTED_STOP) ||
                    (ledger->reason ==
                     IANUS_SUPERVISOR_REASON_EXTERNAL_RECOVERY));
        }
        return (ledger->last_attempt == ledger->committed_attempts) &&
               (ledger->last_runtime_id != 0U) &&
               ((ledger->reason ==
                 IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED) ||
                (ledger->reason ==
                 IANUS_SUPERVISOR_REASON_UNEXPECTED_STOP));
    }
    if (ledger->phase == IANUS_SUPERVISOR_PHASE_RECOVERED) {
        return (ledger->committed_attempts > 0U) &&
               (ledger->last_attempt == ledger->committed_attempts) &&
               (ledger->last_runtime_id != 0U) &&
               (ledger->reason ==
                IANUS_SUPERVISOR_REASON_RECOVERY_COMPLETE);
    }
    return (ledger->committed_attempts ==
            IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) &&
           (ledger->last_attempt == ledger->committed_attempts) &&
           (ledger->last_runtime_id != 0U) &&
           (ledger->reason ==
            IANUS_SUPERVISOR_REASON_ATTEMPTS_EXHAUSTED);
}

ianus_supervisor_codec_result_v1 ianus_supervisor_ledger_v1_encode(
    const ianus_supervisor_recovery_projection_v1 *ledger,
    unsigned char bytes[IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE])
{
    unsigned char encoded[IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE];
    if ((ledger == NULL) || (bytes == NULL)) {
        return IANUS_SUPERVISOR_CODEC_INVALID_ARGUMENT;
    }
    if (!ledger_valid(ledger)) {
        return IANUS_SUPERVISOR_CODEC_INVALID_LEDGER;
    }
    (void)memset(encoded, 0, sizeof(encoded));
    (void)memcpy(encoded, ledger_magic, sizeof(ledger_magic));
    put_u16(encoded + OFFSET_SCHEMA, LEDGER_SCHEMA_VERSION);
    put_u16(encoded + OFFSET_SIZE,
            IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE);
    encoded[OFFSET_PHASE] = (unsigned char)ledger->phase;
    encoded[OFFSET_ATTEMPTS] = ledger->committed_attempts;
    encoded[OFFSET_LAST_ATTEMPT] = ledger->last_attempt;
    encoded[OFFSET_REASON] = (unsigned char)ledger->reason;
    put_u32(encoded + OFFSET_FLAGS,
            ledger->incident_present ? FLAG_INCIDENT_PRESENT : 0U);
    put_u64(encoded + OFFSET_BOOT, ledger->boot_id);
    put_u64(encoded + OFFSET_INCIDENT, ledger->incident_id);
    put_u64(encoded + OFFSET_CRASH, ledger->crash_stamp.value);
    put_u64(encoded + OFFSET_RUNTIME, ledger->last_runtime_id);
    put_u32(encoded + OFFSET_CRC, crc32(encoded, OFFSET_CRC));
    (void)memcpy(bytes, encoded, sizeof(encoded));
    return IANUS_SUPERVISOR_CODEC_OK;
}

ianus_supervisor_codec_result_v1 ianus_supervisor_ledger_v1_decode(
    const unsigned char *bytes, size_t size,
    ianus_supervisor_recovery_projection_v1 *ledger)
{
    ianus_supervisor_recovery_projection_v1 decoded;
    uint32_t flags;
    if (ledger != NULL) {
        (void)memset(ledger, 0, sizeof(*ledger));
    }
    if ((bytes == NULL) || (ledger == NULL)) {
        return IANUS_SUPERVISOR_CODEC_INVALID_ARGUMENT;
    }
    if (size != IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE) {
        return IANUS_SUPERVISOR_CODEC_BAD_SIZE;
    }
    if (memcmp(bytes, ledger_magic, sizeof(ledger_magic)) != 0) {
        return IANUS_SUPERVISOR_CODEC_BAD_MAGIC;
    }
    if (get_u16(bytes + OFFSET_SCHEMA) != LEDGER_SCHEMA_VERSION) {
        return IANUS_SUPERVISOR_CODEC_UNSUPPORTED_VERSION;
    }
    if (get_u16(bytes + OFFSET_SIZE) != size) {
        return IANUS_SUPERVISOR_CODEC_BAD_SIZE;
    }
    if (get_u32(bytes + OFFSET_CRC) != crc32(bytes, OFFSET_CRC)) {
        return IANUS_SUPERVISOR_CODEC_INTEGRITY_FAILURE;
    }
    flags = get_u32(bytes + OFFSET_FLAGS);
    if ((flags & ~((uint32_t)FLAG_INCIDENT_PRESENT)) != 0U) {
        return IANUS_SUPERVISOR_CODEC_INVALID_LEDGER;
    }
    (void)memset(&decoded, 0, sizeof(decoded));
    decoded.schema_version = LEDGER_SCHEMA_VERSION;
    decoded.phase = (ianus_supervisor_phase_v1)bytes[OFFSET_PHASE];
    decoded.committed_attempts = bytes[OFFSET_ATTEMPTS];
    decoded.last_attempt = bytes[OFFSET_LAST_ATTEMPT];
    decoded.reason = (ianus_supervisor_reason_v1)bytes[OFFSET_REASON];
    decoded.incident_present = (flags & FLAG_INCIDENT_PRESENT) != 0U;
    decoded.boot_id = get_u64(bytes + OFFSET_BOOT);
    decoded.incident_id = get_u64(bytes + OFFSET_INCIDENT);
    decoded.crash_stamp.value = get_u64(bytes + OFFSET_CRASH);
    decoded.last_runtime_id = get_u64(bytes + OFFSET_RUNTIME);
    if (!ledger_valid(&decoded)) {
        return IANUS_SUPERVISOR_CODEC_INVALID_LEDGER;
    }
    *ledger = decoded;
    return IANUS_SUPERVISOR_CODEC_OK;
}

static bool allocator_valid(const ianus_allocator *allocator)
{
    return (allocator != NULL) && (allocator->allocate != NULL) &&
           (allocator->deallocate != NULL);
}

static bool store_valid(const ianus_supervisor_ledger_store_v1 *store)
{
    return (store != NULL) && (store->read != NULL) &&
           (store->commit != NULL);
}

static void make_idle(ianus_supervisor_recovery_projection_v1 *ledger,
                      uint64_t boot_id, ianus_supervisor_reason_v1 reason)
{
    (void)memset(ledger, 0, sizeof(*ledger));
    ledger->schema_version = LEDGER_SCHEMA_VERSION;
    ledger->boot_id = boot_id;
    ledger->phase = IANUS_SUPERVISOR_PHASE_IDLE;
    ledger->reason = reason;
}

static void become_local_terminal(
    ianus_supervisor_recovery_v1 *recovery,
    ianus_supervisor_reason_v1 reason)
{
    recovery->projection.phase = IANUS_SUPERVISOR_PHASE_TERMINAL;
    recovery->projection.reason = reason;
    recovery->locally_terminal = true;
}

static ianus_supervisor_recovery_result_v1 commit_ledger(
    ianus_supervisor_recovery_v1 *recovery,
    const ianus_supervisor_recovery_projection_v1 *next)
{
    unsigned char encoded[IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE];
    ianus_supervisor_store_commit_result_v1 result;
    if (ianus_supervisor_ledger_v1_encode(next, encoded) !=
        IANUS_SUPERVISOR_CODEC_OK) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    result = recovery->store.commit(recovery->store.context, encoded,
                                    sizeof(encoded));
    if (result == IANUS_SUPERVISOR_STORE_COMMITTED) {
        recovery->projection = *next;
        recovery->locally_terminal = false;
        return IANUS_SUPERVISOR_RECOVERY_OK;
    }
    if (result == IANUS_SUPERVISOR_STORE_NOT_COMMITTED) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_STORE_FAILURE);
        return IANUS_SUPERVISOR_RECOVERY_STORE_FAILURE;
    }
    become_local_terminal(
        recovery, IANUS_SUPERVISOR_REASON_TERMINAL_STORE_UNCERTAIN);
    return IANUS_SUPERVISOR_RECOVERY_STORE_UNCERTAIN;
}

static ianus_supervisor_recovery_result_v1 load_current(
    ianus_supervisor_recovery_v1 *recovery,
    ianus_supervisor_recovery_projection_v1 *current)
{
    unsigned char encoded[IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE];
    size_t size = 0U;
    ianus_supervisor_store_read_result_v1 read_result;
    if (recovery->locally_terminal) {
        *current = recovery->projection;
        return IANUS_SUPERVISOR_RECOVERY_OK;
    }
    read_result = recovery->store.read(recovery->store.context, encoded,
                                       sizeof(encoded), &size);
    if (read_result == IANUS_SUPERVISOR_STORE_READ_MISSING) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID);
        return IANUS_SUPERVISOR_RECOVERY_STORE_MISSING;
    }
    if (read_result == IANUS_SUPERVISOR_STORE_READ_FAILURE) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_STORE_FAILURE);
        return IANUS_SUPERVISOR_RECOVERY_STORE_FAILURE;
    }
    if (read_result != IANUS_SUPERVISOR_STORE_READ_OK) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_STORE_UNCERTAIN);
        return IANUS_SUPERVISOR_RECOVERY_STORE_UNCERTAIN;
    }
    if (ianus_supervisor_ledger_v1_decode(encoded, size, current) !=
        IANUS_SUPERVISOR_CODEC_OK) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID);
        return IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID;
    }
    if (current->boot_id != recovery->projection.boot_id) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID);
        return IANUS_SUPERVISOR_RECOVERY_BOOT_MISMATCH;
    }
    recovery->projection = *current;
    return IANUS_SUPERVISOR_RECOVERY_OK;
}

ianus_supervisor_recovery_result_v1 ianus_supervisor_recovery_v1_create(
    const ianus_allocator *allocator,
    const ianus_supervisor_ledger_store_v1 *store,
    ianus_supervisor_recovery_v1 **recovery)
{
    ianus_supervisor_recovery_v1 *created;
    if (recovery != NULL) {
        *recovery = NULL;
    }
    if (!allocator_valid(allocator) || !store_valid(store) ||
        (recovery == NULL)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    created = allocator->allocate(allocator->context, sizeof(*created));
    if (created == NULL) {
        return IANUS_SUPERVISOR_RECOVERY_ALLOCATION_FAILURE;
    }
    (void)memset(created, 0, sizeof(*created));
    created->allocator = *allocator;
    created->store = *store;
    *recovery = created;
    return IANUS_SUPERVISOR_RECOVERY_OK;
}

void ianus_supervisor_recovery_v1_destroy(
    ianus_supervisor_recovery_v1 *recovery)
{
    ianus_allocator allocator;
    if (recovery == NULL) {
        return;
    }
    allocator = recovery->allocator;
    (void)memset(recovery, 0, sizeof(*recovery));
    allocator.deallocate(allocator.context, recovery);
}

static ianus_supervisor_recovery_result_v1 trusted_boot_initialize_inner(
    ianus_supervisor_recovery_v1 *recovery, uint64_t boot_id)
{
    ianus_supervisor_recovery_projection_v1 initial;
    ianus_supervisor_recovery_result_v1 result;
    if ((recovery == NULL) || (boot_id == 0U)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_ALREADY_INITIALIZED;
    }
    make_idle(&initial, boot_id,
              IANUS_SUPERVISOR_REASON_BOOT_INITIALIZED);
    recovery->projection = initial;
    recovery->initialized = true;
    result = commit_ledger(recovery, &initial);
    return result;
}

static ianus_supervisor_recovery_result_v1 adopt_current_boot_inner(
    ianus_supervisor_recovery_v1 *recovery, uint64_t expected_boot_id)
{
    unsigned char encoded[IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE];
    ianus_supervisor_recovery_projection_v1 adopted;
    ianus_supervisor_store_read_result_v1 read_result;
    size_t size = 0U;
    if ((recovery == NULL) || (expected_boot_id == 0U)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_ALREADY_INITIALIZED;
    }
    make_idle(&recovery->projection, expected_boot_id,
              IANUS_SUPERVISOR_REASON_BOOT_INITIALIZED);
    recovery->initialized = true;
    read_result = recovery->store.read(recovery->store.context, encoded,
                                       sizeof(encoded), &size);
    if (read_result == IANUS_SUPERVISOR_STORE_READ_MISSING) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID);
        return IANUS_SUPERVISOR_RECOVERY_STORE_MISSING;
    }
    if (read_result == IANUS_SUPERVISOR_STORE_READ_FAILURE) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_STORE_FAILURE);
        return IANUS_SUPERVISOR_RECOVERY_STORE_FAILURE;
    }
    if (read_result != IANUS_SUPERVISOR_STORE_READ_OK) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_STORE_UNCERTAIN);
        return IANUS_SUPERVISOR_RECOVERY_STORE_UNCERTAIN;
    }
    if (ianus_supervisor_ledger_v1_decode(encoded, size, &adopted) !=
        IANUS_SUPERVISOR_CODEC_OK) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID);
        return IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID;
    }
    if (adopted.boot_id != expected_boot_id) {
        become_local_terminal(
            recovery, IANUS_SUPERVISOR_REASON_TERMINAL_LEDGER_INVALID);
        return IANUS_SUPERVISOR_RECOVERY_BOOT_MISMATCH;
    }
    recovery->projection = adopted;
    recovery->locally_terminal =
        adopted.phase == IANUS_SUPERVISOR_PHASE_TERMINAL;
    return IANUS_SUPERVISOR_RECOVERY_OK;
}

static ianus_supervisor_recovery_result_v1 reboot_inner(
    ianus_supervisor_recovery_v1 *recovery, uint64_t new_boot_id)
{
    ianus_supervisor_recovery_projection_v1 next;
    if ((recovery == NULL) || (new_boot_id == 0U)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    if (new_boot_id == recovery->projection.boot_id) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    make_idle(&next, new_boot_id, IANUS_SUPERVISOR_REASON_REBOOT_RESET);
    return commit_ledger(recovery, &next);
}

static ianus_supervisor_recovery_result_v1 unexpected_stop_inner(
    ianus_supervisor_recovery_v1 *recovery, uint64_t incident_id,
    ianus_monotonic_stamp crash_stamp)
{
    ianus_supervisor_recovery_projection_v1 current;
    ianus_supervisor_recovery_projection_v1 next;
    ianus_supervisor_recovery_result_v1 result;
    if ((recovery == NULL) || (incident_id == 0U) ||
        (crash_stamp.value == 0U)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    result = load_current(recovery, &current);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    if (current.phase == IANUS_SUPERVISOR_PHASE_TERMINAL) {
        return current.reason == IANUS_SUPERVISOR_REASON_ATTEMPTS_EXHAUSTED
                   ? IANUS_SUPERVISOR_RECOVERY_ATTEMPTS_EXHAUSTED
                   : IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID;
    }
    next = current;
    if (current.phase == IANUS_SUPERVISOR_PHASE_RECOVERED) {
        if (incident_id == current.incident_id) {
            return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
        }
    }
    if ((current.phase == IANUS_SUPERVISOR_PHASE_IDLE) ||
        (current.phase == IANUS_SUPERVISOR_PHASE_RECOVERED)) {
        next.incident_present = true;
        next.incident_id = incident_id;
        next.crash_stamp = crash_stamp;
        next.phase = IANUS_SUPERVISOR_PHASE_RECOVERING;
        next.committed_attempts = 0U;
        next.last_attempt = 0U;
        next.last_runtime_id = 0U;
        next.reason = IANUS_SUPERVISOR_REASON_UNEXPECTED_STOP;
        return commit_ledger(recovery, &next);
    }
    if (current.reason != IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED) {
        return IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE;
    }
    if (incident_id != current.incident_id) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (current.committed_attempts ==
        IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) {
        next.phase = IANUS_SUPERVISOR_PHASE_TERMINAL;
        next.reason = IANUS_SUPERVISOR_REASON_ATTEMPTS_EXHAUSTED;
        result = commit_ledger(recovery, &next);
        return result == IANUS_SUPERVISOR_RECOVERY_OK
                   ? IANUS_SUPERVISOR_RECOVERY_ATTEMPTS_EXHAUSTED
                   : result;
    }
    next.reason = IANUS_SUPERVISOR_REASON_UNEXPECTED_STOP;
    return commit_ledger(recovery, &next);
}

static ianus_supervisor_recovery_result_v1 commit_attempt_inner(
    ianus_supervisor_recovery_v1 *recovery, uint64_t runtime_id,
    uint8_t *committed_attempt)
{
    ianus_supervisor_recovery_projection_v1 current;
    ianus_supervisor_recovery_projection_v1 next;
    ianus_supervisor_recovery_result_v1 result;
    if (committed_attempt != NULL) {
        *committed_attempt = 0U;
    }
    if ((recovery == NULL) || (runtime_id == 0U) ||
        (committed_attempt == NULL)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    result = load_current(recovery, &current);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    if (current.phase == IANUS_SUPERVISOR_PHASE_TERMINAL) {
        return current.reason == IANUS_SUPERVISOR_REASON_ATTEMPTS_EXHAUSTED
                   ? IANUS_SUPERVISOR_RECOVERY_ATTEMPTS_EXHAUSTED
                   : IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID;
    }
    if (current.phase != IANUS_SUPERVISOR_PHASE_RECOVERING) {
        return IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE;
    }
    if (current.reason == IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED) {
        return IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE;
    }
    if (current.committed_attempts >=
        IANUS_SUPERVISOR_RECOVERY_V1_MAX_ATTEMPTS) {
        next = current;
        next.phase = IANUS_SUPERVISOR_PHASE_TERMINAL;
        next.reason = IANUS_SUPERVISOR_REASON_ATTEMPTS_EXHAUSTED;
        result = commit_ledger(recovery, &next);
        return result == IANUS_SUPERVISOR_RECOVERY_OK
                   ? IANUS_SUPERVISOR_RECOVERY_ATTEMPTS_EXHAUSTED
                   : result;
    }
    next = current;
    ++next.committed_attempts;
    next.last_attempt = next.committed_attempts;
    next.last_runtime_id = runtime_id;
    next.reason = IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED;
    result = commit_ledger(recovery, &next);
    if (result == IANUS_SUPERVISOR_RECOVERY_OK) {
        *committed_attempt = next.committed_attempts;
    }
    return result;
}

static ianus_supervisor_recovery_result_v1 mark_recovered_inner(
    ianus_supervisor_recovery_v1 *recovery)
{
    ianus_supervisor_recovery_projection_v1 current;
    ianus_supervisor_recovery_projection_v1 next;
    ianus_supervisor_recovery_result_v1 result;
    if (recovery == NULL) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    result = load_current(recovery, &current);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    if ((current.phase != IANUS_SUPERVISOR_PHASE_RECOVERING) ||
        (current.committed_attempts == 0U) ||
        (current.reason != IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED)) {
        return IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE;
    }
    next = current;
    next.phase = IANUS_SUPERVISOR_PHASE_RECOVERED;
    next.reason = IANUS_SUPERVISOR_REASON_RECOVERY_COMPLETE;
    return commit_ledger(recovery, &next);
}

static ianus_supervisor_recovery_result_v1 external_recovery_inner(
    ianus_supervisor_recovery_v1 *recovery, uint64_t successor_incident_id,
    ianus_monotonic_stamp crash_stamp)
{
    ianus_supervisor_recovery_projection_v1 next;
    if ((recovery == NULL) || (successor_incident_id == 0U) ||
        (crash_stamp.value == 0U)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    if (recovery->projection.phase != IANUS_SUPERVISOR_PHASE_TERMINAL) {
        return IANUS_SUPERVISOR_RECOVERY_WRONG_PHASE;
    }
    if (successor_incident_id == recovery->projection.incident_id) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    next = recovery->projection;
    next.incident_present = true;
    next.incident_id = successor_incident_id;
    next.crash_stamp = crash_stamp;
    next.phase = IANUS_SUPERVISOR_PHASE_RECOVERING;
    next.committed_attempts = 0U;
    next.last_attempt = 0U;
    next.last_runtime_id = 0U;
    next.reason = IANUS_SUPERVISOR_REASON_EXTERNAL_RECOVERY;
    return commit_ledger(recovery, &next);
}

static ianus_supervisor_recovery_result_v1 begin_mutation(
    ianus_supervisor_recovery_v1 *recovery)
{
    if (recovery == NULL) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (recovery->mutating) {
        return IANUS_SUPERVISOR_RECOVERY_REENTRANT;
    }
    recovery->mutating = true;
    return IANUS_SUPERVISOR_RECOVERY_OK;
}

static ianus_supervisor_recovery_result_v1 finish_mutation(
    ianus_supervisor_recovery_v1 *recovery,
    ianus_supervisor_recovery_result_v1 result)
{
    recovery->mutating = false;
    return result;
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_trusted_boot_initialize(
    ianus_supervisor_recovery_v1 *recovery, uint64_t boot_id)
{
    ianus_supervisor_recovery_result_v1 result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(
        recovery, trusted_boot_initialize_inner(recovery, boot_id));
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_adopt_current_boot(
    ianus_supervisor_recovery_v1 *recovery, uint64_t expected_boot_id)
{
    ianus_supervisor_recovery_result_v1 result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(
        recovery, adopt_current_boot_inner(recovery, expected_boot_id));
}

ianus_supervisor_recovery_result_v1 ianus_supervisor_recovery_v1_reboot(
    ianus_supervisor_recovery_v1 *recovery, uint64_t new_boot_id)
{
    ianus_supervisor_recovery_result_v1 result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(recovery, reboot_inner(recovery, new_boot_id));
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_unexpected_stop(
    ianus_supervisor_recovery_v1 *recovery, uint64_t incident_id,
    ianus_monotonic_stamp crash_stamp)
{
    ianus_supervisor_recovery_result_v1 result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(
        recovery,
        unexpected_stop_inner(recovery, incident_id, crash_stamp));
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_commit_attempt(
    ianus_supervisor_recovery_v1 *recovery, uint64_t runtime_id,
    uint8_t *committed_attempt)
{
    ianus_supervisor_recovery_result_v1 result;
    if (committed_attempt != NULL) {
        *committed_attempt = 0U;
    }
    result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(
        recovery,
        commit_attempt_inner(recovery, runtime_id, committed_attempt));
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_mark_recovered(
    ianus_supervisor_recovery_v1 *recovery)
{
    ianus_supervisor_recovery_result_v1 result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(recovery, mark_recovered_inner(recovery));
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_external_recovery(
    ianus_supervisor_recovery_v1 *recovery, uint64_t successor_incident_id,
    ianus_monotonic_stamp crash_stamp)
{
    ianus_supervisor_recovery_result_v1 result = begin_mutation(recovery);
    if (result != IANUS_SUPERVISOR_RECOVERY_OK) {
        return result;
    }
    return finish_mutation(
        recovery, external_recovery_inner(
                      recovery, successor_incident_id, crash_stamp));
}

ianus_supervisor_recovery_result_v1 ianus_supervisor_recovery_v1_project(
    const ianus_supervisor_recovery_v1 *recovery,
    ianus_supervisor_recovery_projection_v1 *projection)
{
    if (projection != NULL) {
        (void)memset(projection, 0, sizeof(*projection));
    }
    if ((recovery == NULL) || (projection == NULL)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    *projection = recovery->projection;
    return IANUS_SUPERVISOR_RECOVERY_OK;
}

ianus_supervisor_recovery_result_v1
ianus_supervisor_recovery_v1_redacted_evidence(
    const ianus_supervisor_recovery_v1 *recovery, unsigned char *evidence,
    size_t evidence_capacity, size_t *evidence_size)
{
    char buffer[IANUS_SUPERVISOR_RECOVERY_V1_EVIDENCE_MAX];
    int written;
    size_t required;
    if (evidence_size != NULL) {
        *evidence_size = 0U;
    }
    if ((recovery == NULL) || (evidence == NULL) ||
        (evidence_size == NULL)) {
        return IANUS_SUPERVISOR_RECOVERY_INVALID_ARGUMENT;
    }
    if (!recovery->initialized) {
        return IANUS_SUPERVISOR_RECOVERY_NOT_INITIALIZED;
    }
    written = snprintf(
        buffer, sizeof(buffer),
        "IANUSI8A schema=1 boot=%llu incident=%u incident_id=%llu "
        "crash=%llu phase=%u attempts=%u last_attempt=%u runtime=%llu "
        "reason=%u redacted=1\n",
        (unsigned long long)recovery->projection.boot_id,
        recovery->projection.incident_present ? 1U : 0U,
        (unsigned long long)recovery->projection.incident_id,
        (unsigned long long)recovery->projection.crash_stamp.value,
        (unsigned int)recovery->projection.phase,
        (unsigned int)recovery->projection.committed_attempts,
        (unsigned int)recovery->projection.last_attempt,
        (unsigned long long)recovery->projection.last_runtime_id,
        (unsigned int)recovery->projection.reason);
    if ((written < 0) || ((size_t)written >= sizeof(buffer))) {
        return IANUS_SUPERVISOR_RECOVERY_LEDGER_INVALID;
    }
    required = (size_t)written;
    *evidence_size = required;
    if (required > evidence_capacity) {
        return IANUS_SUPERVISOR_RECOVERY_LIMIT_EXCEEDED;
    }
    (void)memcpy(evidence, buffer, required);
    return IANUS_SUPERVISOR_RECOVERY_OK;
}
