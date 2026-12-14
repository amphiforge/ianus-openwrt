#include "ianus_command_service_vnext.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool same_id(struct ianus_command_id a, struct ianus_command_id b)
{
    return a.epoch == b.epoch && a.sequence == b.sequence;
}

void ianus_command_ledger_init(struct ianus_command_ledger *ledger, uint64_t epoch)
{
    memset(ledger, 0, sizeof(*ledger));
    ledger->epoch = epoch;
}

enum ianus_command_lane ianus_command_lane(enum ianus_command_kind kind)
{
    switch (kind) {
    case IANUS_COMMAND_OFF: return IANUS_COMMAND_LANE_OFF;
    case IANUS_COMMAND_CAPTURE_ADD:
    case IANUS_COMMAND_CAPTURE_REPLACE: return IANUS_COMMAND_LANE_CAPTURE;
    default: return IANUS_COMMAND_LANE_MUTATION;
    }
}

bool ianus_command_reserve(struct ianus_command_ledger *ledger, enum ianus_command_kind kind)
{
    enum ianus_command_lane lane = ianus_command_lane(kind);
    struct ianus_command_live *live = &ledger->live[lane];
    const struct ianus_command_live *mutation = &ledger->live[IANUS_COMMAND_LANE_MUTATION];
    const struct ianus_command_live *capture = &ledger->live[IANUS_COMMAND_LANE_CAPTURE];
    bool large = kind == IANUS_COMMAND_DNS || kind == IANUS_COMMAND_OVERRIDES;
    bool large_mutation = mutation->occupied && (mutation->result.kind == IANUS_COMMAND_DNS ||
                          mutation->result.kind == IANUS_COMMAND_OVERRIDES);

    if (ianus_command_wire_limit(kind) == 0u || ledger->epoch == 0u ||
        ledger->sequence == UINT64_MAX || live->occupied ||
        (large && capture->occupied) || (lane == IANUS_COMMAND_LANE_CAPTURE && large_mutation))
        return false;
    *live = (struct ianus_command_live){ .result = { .kind = kind }, .occupied = true };
    return true;
}

bool ianus_command_abandon(struct ianus_command_ledger *ledger, enum ianus_command_kind kind)
{
    struct ianus_command_live *live = &ledger->live[ianus_command_lane(kind)];
    if (!live->occupied || live->result.kind != kind || live->result.id.sequence != 0u)
        return false;
    *live = (struct ianus_command_live){0};
    return true;
}

bool ianus_command_begin(struct ianus_command_ledger *ledger, enum ianus_command_kind kind,
                         uint64_t generation, uint64_t intent_revision,
                         struct ianus_command_result *out)
{
    struct ianus_command_live *live = &ledger->live[ianus_command_lane(kind)];
    if (!live->occupied || live->result.kind != kind || live->result.id.sequence != 0u ||
        ledger->sequence == UINT64_MAX)
        return false;
    live->result.id = (struct ianus_command_id){ ledger->epoch, ++ledger->sequence };
    live->result.generation = generation;
    live->result.intent_revision = intent_revision;
    live->result.outcome = IANUS_COMMAND_IN_PROGRESS;
    *out = live->result;
    return true;
}

static bool expired(const struct ianus_command_terminal *entry, uint64_t now_ms)
{
    return now_ms >= entry->settled_ms && now_ms - entry->settled_ms >= IANUS_COMMAND_RESULTS_TTL_MS;
}

static void remember(struct ianus_command_ledger *ledger, const struct ianus_command_result *result,
                     uint64_t now_ms)
{
    while (ledger->count != 0u && (ledger->count == IANUS_COMMAND_RESULTS_LIMIT ||
           expired(&ledger->entries[ledger->oldest], now_ms))) {
        ledger->oldest = (ledger->oldest + 1u) % IANUS_COMMAND_RESULTS_LIMIT;
        --ledger->count;
    }
    size_t position = (ledger->oldest + ledger->count) % IANUS_COMMAND_RESULTS_LIMIT;
    ledger->entries[position] = (struct ianus_command_terminal){ *result, now_ms };
    ++ledger->count;
}

static bool settle(struct ianus_command_ledger *ledger, const struct ianus_command_result *result,
                   uint64_t now_ms, bool retain, bool resolving)
{
    struct ianus_command_live *live = &ledger->live[ianus_command_lane(result->kind)];
    if (!live->occupied || live->retained != resolving || live->result.kind != result->kind ||
        result->id.sequence == 0u || !same_id(live->result.id, result->id) ||
        result->outcome == IANUS_COMMAND_IN_PROGRESS ||
        (result->outcome == IANUS_COMMAND_UNKNOWN && !retain))
        return false;
    if (retain) {
        live->retained = true;
        live->result = *result;
    } else {
        remember(ledger, result, now_ms);
        *live = (struct ianus_command_live){0};
    }
    return true;
}

bool ianus_command_finish(struct ianus_command_ledger *ledger, const struct ianus_command_result *result,
                          uint64_t now_ms, bool retain)
{
    return settle(ledger, result, now_ms, retain, false);
}

bool ianus_command_resolve(struct ianus_command_ledger *ledger, const struct ianus_command_result *result,
                           uint64_t now_ms)
{
    return settle(ledger, result, now_ms, false, true);
}

bool ianus_command_lookup(const struct ianus_command_ledger *ledger, struct ianus_command_id id,
                          uint64_t now_ms, struct ianus_command_result *out)
{
    if (id.epoch != ledger->epoch || id.sequence == 0u) return false;
    for (size_t index = 0; index < IANUS_COMMAND_LANE_COUNT; ++index) {
        const struct ianus_command_live *live = &ledger->live[index];
        if (live->occupied && same_id(live->result.id, id)) {
            *out = live->result;
            return true;
        }
    }
    for (size_t index = 0; index < ledger->count; ++index) {
        const struct ianus_command_terminal *entry =
            &ledger->entries[(ledger->oldest + index) % IANUS_COMMAND_RESULTS_LIMIT];
        if (same_id(entry->result.id, id) && !expired(entry, now_ms)) {
            *out = entry->result;
            return true;
        }
    }
    return false;
}

bool ianus_command_handoff_application(struct ianus_command_ledger *ledger,
                                       const struct ianus_command_result *result)
{
    struct ianus_command_live *live = &ledger->live[ianus_command_lane(result->kind)];
    if (!live->occupied || live->retained || !same_id(live->result.id, result->id) ||
        live->result.kind != result->kind || result->id.sequence == 0u ||
        result->application != IANUS_APPLICATION_PENDING ||
        (result->outcome != IANUS_COMMAND_SAVED && result->outcome != IANUS_COMMAND_INTENT)) return false;
    *live = (struct ianus_command_live){0};
    return true;
}

void ianus_command_settle_application(struct ianus_command_ledger *ledger, struct ianus_command_result result,
                                      enum ianus_command_application application, uint64_t now_ms)
{
    if (result.id.epoch != ledger->epoch || result.id.sequence == 0u ||
        result.application != IANUS_APPLICATION_PENDING || application == IANUS_APPLICATION_PENDING) return;
    result.application = application;
    remember(ledger, &result, now_ms);
}

bool ianus_command_id_parse(const char text[static IANUS_COMMAND_ID_LENGTH],
                            struct ianus_command_id *out)
{
    uint64_t words[2] = {0, 0};
    for (size_t i = 0; i < IANUS_COMMAND_ID_LENGTH; ++i) {
        unsigned char c = (unsigned char)text[i];
        uint64_t digit;
        if (c >= '0' && c <= '9') digit = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (uint64_t)(c - 'a') + 10u;
        else return false;
        words[i / 16u] = (words[i / 16u] << 4u) | digit;
    }
    if (words[0] == 0u || words[1] == 0u) return false;
    *out = (struct ianus_command_id){ words[0], words[1] };
    return true;
}

void ianus_command_id_format(struct ianus_command_id id,
                             char out[static IANUS_COMMAND_ID_LENGTH + 1u])
{
    (void)snprintf(out, IANUS_COMMAND_ID_LENGTH + 1u, "%016" PRIx64 "%016" PRIx64,
                   id.epoch, id.sequence);
}

static bool same_profile(struct ianus_metadata_id a, struct ianus_metadata_id b)
{
    return a.high == b.high && a.low == b.low;
}

static bool current_profile(const struct ianus_metadata_model *metadata, struct ianus_metadata_id id,
                            uint64_t revision)
{
    for (size_t index = 0; index < metadata->count; ++index) {
        const struct ianus_metadata_profile *profile = &metadata->profiles[index];
        if (same_profile(profile->id, id)) return profile->revision == revision;
    }
    return false;
}

static enum ianus_command_outcome prepare_metadata(const struct ianus_metadata_model *current,
    const struct ianus_metadata_command *command, struct ianus_metadata_model *next)
{
    struct ianus_metadata_scratch scratch;
    switch (ianus_metadata_apply(current, command, next, sizeof(*next), &scratch, sizeof(scratch))) {
    case IANUS_METADATA_OK: return IANUS_COMMAND_SAVED;
    case IANUS_METADATA_UNKNOWN_ID:
    case IANUS_METADATA_STALE_CONTENT:
    case IANUS_METADATA_STALE_ORDER: return IANUS_COMMAND_STALE;
    case IANUS_METADATA_CAPACITY:
    case IANUS_METADATA_COUNTER_EXHAUSTED: return IANUS_COMMAND_UNAVAILABLE;
    default: return IANUS_COMMAND_INVALID;
    }
}

static enum ianus_command_outcome prepare_section(const struct ianus_registry_state *current,
    const struct ianus_command *command, struct ianus_registry_state *next)
{
    bool dns = command->kind == IANUS_COMMAND_DNS;
    uint64_t expected = dns ? command->data.dns.revision : command->data.overrides.revision;
    uint64_t revision = dns ? current->dns.revision : current->overrides.revision;
    if (expected != revision) return IANUS_COMMAND_STALE;
    if (revision == UINT64_MAX || current->metadata.generation == UINT64_MAX)
        return IANUS_COMMAND_UNAVAILABLE;
    if (dns) {
        next->dns = command->data.dns;
        ++next->dns.revision;
    } else {
        next->overrides = command->data.overrides;
        ++next->overrides.revision;
    }
    ++next->metadata.generation;
    return ianus_registry_validate(next) ? IANUS_COMMAND_SAVED : IANUS_COMMAND_INVALID;
}

enum ianus_command_outcome ianus_command_prepare(const struct ianus_registry_state *current,
    const struct ianus_command_intent *intent, const struct ianus_command *command,
    struct ianus_registry_state *next, struct ianus_command_intent *next_intent)
{
    *next_intent = *intent;
    switch (command->kind) {
    case IANUS_COMMAND_CAPTURE_ADD:
        return current->metadata.count < IANUS_METADATA_PROFILE_LIMIT &&
               current->metadata.generation != UINT64_MAX && current->metadata.order_revision != UINT64_MAX &&
               (current->metadata.last_issued_profile_id.high != UINT64_MAX ||
                current->metadata.last_issued_profile_id.low != UINT64_MAX)
               ? IANUS_COMMAND_IN_PROGRESS : IANUS_COMMAND_UNAVAILABLE;
    case IANUS_COMMAND_CAPTURE_REPLACE:
        if (!current_profile(&current->metadata, command->data.capture.profile_id,
                             command->data.capture.expected_revision)) return IANUS_COMMAND_STALE;
        return current->metadata.generation != UINT64_MAX && command->data.capture.expected_revision != UINT64_MAX
               ? IANUS_COMMAND_IN_PROGRESS : IANUS_COMMAND_UNAVAILABLE;
    case IANUS_COMMAND_CONNECT:
        if (!current_profile(&current->metadata, command->data.connect.profile_id,
                             command->data.connect.expected_revision)) return IANUS_COMMAND_STALE;
        if (!current->metadata.vpn_enabled || intent->revision == UINT64_MAX)
            return IANUS_COMMAND_UNAVAILABLE;
        next_intent->revision++;
        next_intent->has_target = true;
        next_intent->target = command->data.connect.profile_id;
        next_intent->target_revision = command->data.connect.expected_revision;
        return IANUS_COMMAND_INTENT;
    case IANUS_COMMAND_DNS:
    case IANUS_COMMAND_OVERRIDES:
        *next = *current;
        return prepare_section(current, command, next);
    case IANUS_COMMAND_OFF:
    case IANUS_COMMAND_ENABLE:
    case IANUS_COMMAND_DELETE:
    case IANUS_COMMAND_RENAME:
    case IANUS_COMMAND_REORDER: {
        *next = *current;
        enum ianus_command_outcome outcome = prepare_metadata(&current->metadata,
                                                 &command->data.metadata, &next->metadata);
        if (outcome != IANUS_COMMAND_SAVED) return outcome;
        bool revoke = command->kind == IANUS_COMMAND_OFF ||
                      (command->kind == IANUS_COMMAND_DELETE && intent->has_target &&
                       same_profile(intent->target, command->data.metadata.data.remove.id));
        if (revoke || (command->kind == IANUS_COMMAND_ENABLE && !current->metadata.vpn_enabled)) {
            if (intent->revision == UINT64_MAX) return IANUS_COMMAND_UNAVAILABLE;
            ++next_intent->revision;
            next_intent->has_target = false;
        }
        return outcome;
    }
    }
    return IANUS_COMMAND_INVALID;
}

enum ianus_command_outcome ianus_command_writer_outcome(enum ianus_writer_outcome outcome)
{
    switch (outcome) {
    case IANUS_WRITER_SAVED: return IANUS_COMMAND_SAVED;
    case IANUS_WRITER_UNKNOWN: return IANUS_COMMAND_UNKNOWN;
    case IANUS_WRITER_BUSY: return IANUS_COMMAND_BUSY;
    case IANUS_WRITER_STALE: return IANUS_COMMAND_STALE;
    case IANUS_WRITER_EXHAUSTED: return IANUS_COMMAND_UNAVAILABLE;
    case IANUS_WRITER_NOT_SAVED: return IANUS_COMMAND_NOT_SAVED;
    default: return IANUS_COMMAND_INVALID;
    }
}

const char *ianus_command_outcome_name(enum ianus_command_outcome outcome)
{
    switch (outcome) {
    case IANUS_COMMAND_BUSY: return "busy";
    case IANUS_COMMAND_INVALID: return "invalid";
    case IANUS_COMMAND_STALE: return "stale";
    case IANUS_COMMAND_NOT_SAVED: return "not_saved";
    case IANUS_COMMAND_UNKNOWN: return "unknown";
    case IANUS_COMMAND_SAVED: return "saved";
    case IANUS_COMMAND_INTENT: return "intent";
    case IANUS_COMMAND_CAPTURED: return "captured";
    case IANUS_COMMAND_INPUT_MISMATCH: return "input_mismatch";
    case IANUS_COMMAND_TIMEOUT: return "timeout";
    case IANUS_COMMAND_UNAVAILABLE: return "unavailable";
    case IANUS_COMMAND_IN_PROGRESS: return "in_progress";
    }
    return "unavailable";
}
