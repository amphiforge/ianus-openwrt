#include "ianus_executor_command_vnext.h"
#include "ianus_registry_store_vnext.h"

#include <stdlib.h>
#include <string.h>

static bool same_id(struct ianus_metadata_id a, struct ianus_metadata_id b)
{
    return a.high == b.high && a.low == b.low;
}

static bool same_name(const struct ianus_metadata_name *a, const struct ianus_metadata_name *b)
{
    return a->length == b->length && memcmp(a->bytes, b->bytes, a->length) == 0;
}

/* Ordered, validated registries allow the one deleted entry to be found in
 * one pass. Full identity and content checks follow via canonical encoding. */
static const struct ianus_metadata_profile *deleted_profile(const struct ianus_metadata_model *former,
    const struct ianus_metadata_model *next)
{
    if (former->count != next->count + 1u) return NULL;
    size_t index = 0;
    while (index < next->count && same_id(former->profiles[index].id, next->profiles[index].id))
        ++index;
    return &former->profiles[index];
}

static const struct ianus_metadata_profile *changed_profile(const struct ianus_metadata_model *former,
    const struct ianus_metadata_model *next, bool capture, size_t *index)
{
    if (former->count != next->count) return NULL;
    const struct ianus_metadata_profile *changed = NULL;
    for (size_t i = 0; i < former->count; ++i) {
        const struct ianus_metadata_profile *a = &former->profiles[i], *b = &next->profiles[i];
        if (!same_id(a->id, b->id)) return NULL;
        if (capture ? same_id(a->content.object, b->content.object) : same_name(&a->name, &b->name))
            continue;
        if (changed) return NULL;
        changed = b;
        *index = i;
    }
    /* An unchanged name advances only the generation. Any existing member
     * witnesses the same durable delta. */
    return changed ? changed : (!capture && next->count ? &next->profiles[0] : NULL);
}

static bool rebuild_capture(struct ianus_command *command, const struct ianus_registry_state *former,
    const struct ianus_registry_state *next, const struct ianus_command_intent *intent,
    const struct ianus_metadata_id *live, struct ianus_registry_state *rebuilt,
    struct ianus_executor_command_delta_vnext *delta)
{
    const bool add = command->kind == IANUS_COMMAND_CAPTURE_ADD;
    struct ianus_metadata_command change = { .operation = add ? IANUS_METADATA_ADD : IANUS_METADATA_REPLACE };
    const struct ianus_metadata_profile *saved;
    if (add) {
        if (next->metadata.count != former->metadata.count + 1u) return false;
        saved = &next->metadata.profiles[former->metadata.count];
        change.data.add.name = saved->name;
        change.data.add.content = saved->content;
        command->data.capture.name = saved->name;
    } else {
        size_t index = 0;
        saved = changed_profile(&former->metadata, &next->metadata, true, &index);
        if (!saved) return false;
        command->data.capture.profile_id = saved->id;
        command->data.capture.expected_revision = former->metadata.profiles[index].revision;
        change.data.replace.id = saved->id;
        change.data.replace.expected_revision = command->data.capture.expected_revision;
        change.data.replace.content = saved->content;
    }
    if (!saved->content.original_size || same_id(saved->content.object, (struct ianus_metadata_id){0}))
        return false;
    command->data.capture.size = saved->content.original_size;
    memcpy(command->data.capture.sha256, saved->content.sha256, sizeof(command->data.capture.sha256));
    if (ianus_command_prepare(former, intent, command, rebuilt, &delta->intent) != IANUS_COMMAND_IN_PROGRESS)
        return false;

    *rebuilt = *former;
    struct ianus_metadata_scratch scratch;
    if (ianus_metadata_apply(&former->metadata, &change, &rebuilt->metadata, sizeof(rebuilt->metadata),
            &scratch, sizeof(scratch)) != IANUS_METADATA_OK) return false;
    delta->capture_profile = saved->id;
    delta->capture_revision = saved->revision;
    delta->capture_reapply = !add && former->metadata.vpn_enabled &&
        (intent->has_target ? same_id(intent->target, saved->id) : (live && same_id(*live, saved->id)));
    if (delta->capture_reapply) {
        if (intent->revision == UINT64_MAX) return false;
        delta->intent = (struct ianus_command_intent){
            .revision = intent->revision + 1u, .target = saved->id,
            .target_revision = saved->revision, .has_target = true,
        };
    }
    return true;
}

static bool rebuild_command(struct ianus_command *command, const struct ianus_registry_state *former,
    const struct ianus_registry_state *next, const struct ianus_command_intent *intent,
    const struct ianus_metadata_id *live, struct ianus_registry_state *rebuilt,
    struct ianus_executor_command_delta_vnext *delta)
{
    struct ianus_metadata_command *metadata = &command->data.metadata;
    switch (command->kind) {
    case IANUS_COMMAND_RENAME: {
        size_t index = 0;
        const struct ianus_metadata_profile *renamed = changed_profile(&former->metadata, &next->metadata,
            false, &index);
        if (!renamed) return false;
        metadata->operation = IANUS_METADATA_RENAME;
        metadata->data.rename.id = renamed->id;
        metadata->data.rename.name = renamed->name;
        break;
    }
    case IANUS_COMMAND_REORDER:
        metadata->operation = IANUS_METADATA_REORDER;
        metadata->data.reorder.expected_order_revision = former->metadata.order_revision;
        metadata->data.reorder.count = next->metadata.count;
        for (size_t i = 0; i < next->metadata.count; ++i)
            metadata->data.reorder.ids[i] = next->metadata.profiles[i].id;
        break;
    case IANUS_COMMAND_DELETE: {
        const struct ianus_metadata_profile *removed = deleted_profile(&former->metadata, &next->metadata);
        if (!removed) return false;
        metadata->operation = IANUS_METADATA_DELETE;
        metadata->data.remove.id = removed->id;
        metadata->data.remove.expected_revision = removed->revision;
        delta->removes_live = live && same_id(*live, removed->id);
        break;
    }
    case IANUS_COMMAND_ENABLE:
    case IANUS_COMMAND_OFF:
        metadata->operation = IANUS_METADATA_SET_ENABLED;
        metadata->data.enabled = command->kind == IANUS_COMMAND_ENABLE;
        break;
    case IANUS_COMMAND_DNS:
        command->data.dns = next->dns;
        command->data.dns.revision = former->dns.revision;
        break;
    case IANUS_COMMAND_OVERRIDES:
        command->data.overrides = next->overrides;
        command->data.overrides.revision = former->overrides.revision;
        break;
    case IANUS_COMMAND_CAPTURE_ADD:
    case IANUS_COMMAND_CAPTURE_REPLACE:
        return rebuild_capture(command, former, next, intent, live, rebuilt, delta);
    default:
        return false;
    }
    if (ianus_command_prepare(former, intent, command, rebuilt, &delta->intent) != IANUS_COMMAND_SAVED)
        return false;
    if (delta->removes_live && delta->intent.revision == intent->revision) {
        if (intent->revision == UINT64_MAX) return false;
        ++delta->intent.revision;
    }
    return true;
}

static bool matches(const struct ianus_registry_state *state, uint8_t *encoded, size_t capacity,
    const struct ianus_writer_fingerprint *verified)
{
    struct ianus_writer_fingerprint actual;
    size_t size;
    return ianus_registry_store_prepare_candidate(state, encoded, capacity, &size, &actual) ==
        IANUS_REGISTRY_CODEC_OK && actual.present &&
        memcmp(actual.sha256, verified->sha256, sizeof(actual.sha256)) == 0;
}

bool ianus_executor_command_vnext_verify(enum ianus_command_kind kind,
    const struct ianus_registry_state *former, const struct ianus_registry_state *next,
    const struct ianus_command_intent *intent, const struct ianus_metadata_id *live_profile,
    const struct ianus_writer_fingerprint *verified, uint8_t *encoded, size_t capacity,
    struct ianus_executor_command_delta_vnext *out)
{
    if (!former || !next || !intent || !verified || !verified->present || !encoded || !capacity || !out ||
        former->metadata.generation == UINT64_MAX || next->metadata.generation != former->metadata.generation + 1u ||
        !ianus_registry_validate(former) || !matches(next, encoded, capacity, verified)) return false;

    struct command_workspace {
        struct ianus_registry_state rebuilt;
        struct ianus_command command;
    };
    struct command_workspace *workspace = calloc(1u, sizeof(*workspace));
    if (!workspace) return false;
    workspace->command.kind = kind;
    struct ianus_executor_command_delta_vnext delta = {0};
    const bool exact = rebuild_command(&workspace->command, former, next, intent, live_profile,
        &workspace->rebuilt, &delta) && matches(&workspace->rebuilt, encoded, capacity, verified);
    free(workspace);
    if (exact) *out = delta;
    return exact;
}
