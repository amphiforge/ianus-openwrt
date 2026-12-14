#include "ianus_executor_effect_vnext.h"

static bool terminal(enum ianus_command_application application)
{
    switch (application) {
    case IANUS_APPLICATION_CONFIRMED:
    case IANUS_APPLICATION_REFUSED:
    case IANUS_APPLICATION_TIMEOUT:
    case IANUS_APPLICATION_UNKNOWN:
    case IANUS_APPLICATION_SUPERSEDED:
        return true;
    default:
        return false;
    }
}

static bool same_key(const struct ianus_executor_effect_key_vnext *a,
    const struct ianus_executor_effect_key_vnext *b)
{
    return a->executor_runtime_id == b->executor_runtime_id && a->operation_sequence == b->operation_sequence &&
        a->generation == b->generation && a->intent_revision == b->intent_revision;
}

static bool valid_key(const struct ianus_executor_effect_key_vnext *key, uint64_t runtime_id)
{
    return runtime_id && key->executor_runtime_id == runtime_id && key->operation_sequence && key->generation;
}

static bool same_id(struct ianus_command_id a, struct ianus_command_id b)
{
    return a.epoch == b.epoch && a.sequence == b.sequence;
}

void ianus_executor_effect_queue_reset(struct ianus_executor_effect_queue_vnext *queue, uint64_t runtime_id)
{
    *queue = (struct ianus_executor_effect_queue_vnext){.runtime_id = runtime_id};
}

bool ianus_executor_effect_queue_push(struct ianus_executor_effect_queue_vnext *queue,
    const struct ianus_executor_effect_vnext *effect)
{
    if (!valid_key(&effect->key, queue->runtime_id) || !terminal(effect->application) ||
        queue->count == IANUS_EXECUTOR_EFFECT_CAPACITY) return false;
    for (size_t offset = 0; offset < queue->count; ++offset) {
        const size_t index = (queue->head + offset) % IANUS_EXECUTOR_EFFECT_CAPACITY;
        if (queue->items[index].key.operation_sequence == effect->key.operation_sequence) return false;
    }
    const size_t tail = (queue->head + queue->count) % IANUS_EXECUTOR_EFFECT_CAPACITY;
    queue->items[tail] = *effect;
    ++queue->count;
    return true;
}

bool ianus_executor_effect_queue_peek(const struct ianus_executor_effect_queue_vnext *queue,
    struct ianus_executor_effect_vnext *effect)
{
    if (!queue->count) return false;
    *effect = queue->items[queue->head];
    return true;
}

bool ianus_executor_effect_queue_pop(struct ianus_executor_effect_queue_vnext *queue,
    const struct ianus_executor_effect_vnext *effect)
{
    const struct ianus_executor_effect_vnext *head = &queue->items[queue->head];
    if (!queue->count || !same_key(&head->key, &effect->key) || head->application != effect->application)
        return false;
    queue->head = (queue->head + 1u) % IANUS_EXECUTOR_EFFECT_CAPACITY;
    --queue->count;
    return true;
}

void ianus_executor_effect_projection_reset(struct ianus_executor_effect_projection_vnext *projection,
    uint64_t runtime_id)
{
    *projection = (struct ianus_executor_effect_projection_vnext){.runtime_id = runtime_id};
}

bool ianus_executor_effect_expect(struct ianus_executor_effect_projection_vnext *projection,
    const struct ianus_executor_effect_key_vnext *key, struct ianus_command_id id)
{
    if (!valid_key(key, projection->runtime_id) || !id.epoch || id.sequence != key->operation_sequence)
        return false;
    struct ianus_executor_effect_slot_vnext *free_slot = NULL;
    for (size_t i = 0; i < IANUS_EXECUTOR_EFFECT_CAPACITY; ++i) {
        struct ianus_executor_effect_slot_vnext *slot = &projection->slots[i];
        if (slot->id.sequence == id.sequence) return false;
        if (!free_slot && !slot->id.sequence) free_slot = slot;
    }
    if (!free_slot) return false;
    *free_slot = (struct ianus_executor_effect_slot_vnext){.key = *key, .id = id};
    return true;
}

bool ianus_executor_effect_cancel(struct ianus_executor_effect_projection_vnext *projection,
    struct ianus_command_id id)
{
    if (!id.sequence) return false;
    for (size_t i = 0; i < IANUS_EXECUTOR_EFFECT_CAPACITY; ++i) {
        struct ianus_executor_effect_slot_vnext *slot = &projection->slots[i];
        if (same_id(slot->id, id) && !slot->handed_off) {
            *slot = (struct ianus_executor_effect_slot_vnext){0};
            return true;
        }
    }
    return false;
}

static void settle(struct ianus_executor_effect_slot_vnext *slot, struct ianus_command_ledger *ledger, uint64_t now)
{
    ianus_command_settle_application(ledger, slot->result, slot->observed, now);
    *slot = (struct ianus_executor_effect_slot_vnext){0};
}

bool ianus_executor_effect_handoff(struct ianus_executor_effect_projection_vnext *projection,
    struct ianus_command_ledger *ledger, const struct ianus_command_result *result, uint64_t now)
{
    if (!now || !result->id.sequence || result->id.epoch != ledger->epoch) return false;
    for (size_t i = 0; i < IANUS_EXECUTOR_EFFECT_CAPACITY; ++i) {
        struct ianus_executor_effect_slot_vnext *slot = &projection->slots[i];
        if (slot->handed_off || !same_id(slot->id, result->id) ||
            slot->key.generation != result->generation || slot->key.intent_revision != result->intent_revision)
            continue;
        if (!ianus_command_handoff_application(ledger, result)) return false;
        slot->result = *result;
        slot->handed_off = true;
        if (terminal(slot->observed)) settle(slot, ledger, now);
        return true;
    }
    return false;
}

bool ianus_executor_effect_observe(struct ianus_executor_effect_projection_vnext *projection,
    struct ianus_command_ledger *ledger, const struct ianus_executor_effect_vnext *effect, uint64_t now)
{
    if (!now || !valid_key(&effect->key, projection->runtime_id) || !terminal(effect->application)) return false;
    for (size_t i = 0; i < IANUS_EXECUTOR_EFFECT_CAPACITY; ++i) {
        struct ianus_executor_effect_slot_vnext *slot = &projection->slots[i];
        if (slot->id.epoch != ledger->epoch || !same_key(&slot->key, &effect->key) || terminal(slot->observed))
            continue;
        slot->observed = effect->application;
        if (slot->handed_off) settle(slot, ledger, now);
        return true;
    }
    return false;
}

bool ianus_executor_effect_lookup(const struct ianus_executor_effect_projection_vnext *projection,
    struct ianus_command_id id, struct ianus_command_result *result)
{
    for (size_t i = 0; i < IANUS_EXECUTOR_EFFECT_CAPACITY; ++i) {
        const struct ianus_executor_effect_slot_vnext *slot = &projection->slots[i];
        if (slot->handed_off && same_id(slot->id, id)) {
            *result = slot->result;
            return true;
        }
    }
    return false;
}
