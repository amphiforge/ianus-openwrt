#ifndef IANUS_EXECUTOR_JOURNAL_VNEXT_H
#define IANUS_EXECUTOR_JOURNAL_VNEXT_H

#include <stddef.h>
#include <stdint.h>

#define IANUS_EXECUTOR_JOURNAL_VNEXT_LIMIT 131072u

enum ianus_executor_journal_phase_vnext {
    IANUS_EXECUTOR_JOURNAL_PREPARED = 1,
    IANUS_EXECUTOR_JOURNAL_SETTLED = 2,
};

enum ianus_executor_journal_result_vnext {
    IANUS_EXECUTOR_JOURNAL_OK,
    IANUS_EXECUTOR_JOURNAL_MISSING,
    IANUS_EXECUTOR_JOURNAL_REJECTED,
    IANUS_EXECUTOR_JOURNAL_UNCERTAIN,
};

struct ianus_executor_journal_context_vnext {
    uint8_t boot_id[16];
    uint64_t netns_dev;
    uint64_t netns_ino;
};

struct ianus_executor_journal_record_vnext {
    uint64_t sequence;
    enum ianus_executor_journal_phase_vnext phase;
    size_t size;
};

/* Caller holds the executor runtime flock, serializes calls, and supplies a
 * trusted root-owned 0700 /tmp directory FD plus the current kernel identity.
 * MISSING reports absence only. PREPARED means mutation may have occurred.
 * Payload must be redacted and canonical; its schema belongs to the caller.
 * Record and payload may only be used on OK. */
enum ianus_executor_journal_result_vnext ianus_executor_journal_vnext_read(
    int directory, const struct ianus_executor_journal_context_vnext *context,
    struct ianus_executor_journal_record_vnext *record, void *payload, size_t capacity);

/* Supply prior_sequence=0 only for an independently proved pristine runtime.
 * Write validates the existing envelope and commits exactly prior_sequence+1.
 * Only OK permits dependent action. After UNCERTAIN the caller must fence;
 * a leftover temp file always blocks read/write and is never removed here. */
enum ianus_executor_journal_result_vnext ianus_executor_journal_vnext_write(
    int directory, const struct ianus_executor_journal_context_vnext *context,
    uint64_t prior_sequence, enum ianus_executor_journal_phase_vnext phase,
    const void *payload, size_t size);

#endif
