#ifndef IANUS_EXECUTOR_EFFECT_VNEXT_H
#define IANUS_EXECUTOR_EFFECT_VNEXT_H

#include "ianus_command_service_vnext.h"

#define IANUS_EXECUTOR_EFFECT_CAPACITY 8u

struct ianus_executor_effect_key_vnext {
    uint64_t executor_runtime_id;
    uint64_t operation_sequence;
    uint64_t generation;
    uint64_t intent_revision;
};

struct ianus_executor_effect_vnext {
    struct ianus_executor_effect_key_vnext key;
    enum ianus_command_application application;
};

struct ianus_executor_effect_queue_vnext {
    uint64_t runtime_id;
    size_t head;
    size_t count;
    struct ianus_executor_effect_vnext items[IANUS_EXECUTOR_EFFECT_CAPACITY];
};

struct ianus_executor_effect_slot_vnext {
    struct ianus_executor_effect_key_vnext key;
    struct ianus_command_id id;
    struct ianus_command_result result;
    enum ianus_command_application observed;
    bool handed_off;
};

struct ianus_executor_effect_projection_vnext {
    uint64_t runtime_id;
    struct ianus_executor_effect_slot_vnext slots[IANUS_EXECUTOR_EFFECT_CAPACITY];
};

/* Serialize access with the caller's existing lock. Reset only on an exact
 * epoch transition, using zero to disable admission after loss of custody.
 * A full queue refuses the observation. The caller must keep custody of it.
 * Peek copies the head and pop requires the exact head after a successful send. */
void ianus_executor_effect_queue_reset(struct ianus_executor_effect_queue_vnext *, uint64_t runtime_id);
bool ianus_executor_effect_queue_push(struct ianus_executor_effect_queue_vnext *,
    const struct ianus_executor_effect_vnext *);
bool ianus_executor_effect_queue_peek(const struct ianus_executor_effect_queue_vnext *,
    struct ianus_executor_effect_vnext *);
bool ianus_executor_effect_queue_pop(struct ianus_executor_effect_queue_vnext *,
    const struct ianus_executor_effect_vnext *);

/* The manager reserves the exact command tuple before any effect can arrive,
 * using each command id only once. Cancel releases an unhanded reservation
 * after the command fails. Reset discards old-epoch state and is appropriate
 * when the corresponding manager ledger also loses custody. */
void ianus_executor_effect_projection_reset(struct ianus_executor_effect_projection_vnext *,
    uint64_t runtime_id);
bool ianus_executor_effect_expect(struct ianus_executor_effect_projection_vnext *,
    const struct ianus_executor_effect_key_vnext *, struct ianus_command_id);
bool ianus_executor_effect_cancel(struct ianus_executor_effect_projection_vnext *, struct ianus_command_id);

/* Handoff and observe serialize with the command ledger. Only a previously
 * reserved key can receive an early observation. A matching terminal result
 * goes through the normal ledger settlement once the pending handoff exists. */
bool ianus_executor_effect_handoff(struct ianus_executor_effect_projection_vnext *,
    struct ianus_command_ledger *, const struct ianus_command_result *, uint64_t now_ms);
bool ianus_executor_effect_observe(struct ianus_executor_effect_projection_vnext *,
    struct ianus_command_ledger *, const struct ianus_executor_effect_vnext *, uint64_t now_ms);
bool ianus_executor_effect_lookup(const struct ianus_executor_effect_projection_vnext *,
    struct ianus_command_id, struct ianus_command_result *);

#endif
