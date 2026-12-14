#include "ianus_registry_metadata_vnext.h"

#include <string.h>

_Static_assert(IANUS_METADATA_PROFILE_LIMIT <= 32u, "reorder mask too small");

static bool id_equal(struct ianus_metadata_id lhs, struct ianus_metadata_id rhs)
{
    return lhs.high == rhs.high && lhs.low == rhs.low;
}

static bool id_after(struct ianus_metadata_id lhs, struct ianus_metadata_id rhs)
{
    return lhs.high > rhs.high || (lhs.high == rhs.high && lhs.low > rhs.low);
}

bool ianus_metadata_name_valid(const struct ianus_metadata_name *name)
{
    size_t i = 0;

    if (name == NULL || name->length > IANUS_METADATA_NAME_LIMIT) {
        return false;
    }

    while (i < name->length) {
        uint32_t leading = name->bytes[i++];
        uint32_t scalar = leading;
        uint32_t minimum = 0;
        size_t tails = 0;

        if (leading >= 0xc2u && leading <= 0xdfu) {
            scalar = leading & 0x1fu;
            minimum = 0x80u;
            tails = 1;
        } else if (leading >= 0xe0u && leading <= 0xefu) {
            scalar = leading & 0x0fu;
            minimum = 0x800u;
            tails = 2;
        } else if (leading >= 0xf0u && leading <= 0xf4u) {
            scalar = leading & 0x07u;
            minimum = 0x10000u;
            tails = 3;
        } else if (leading >= 0x80u) {
            return false;
        }

        if (tails > name->length - i) {
            return false;
        }
        for (size_t j = 0; j < tails; ++j) {
            uint32_t tail = name->bytes[i++];
            if ((tail & 0xc0u) != 0x80u) {
                return false;
            }
            scalar = (scalar << 6) | (tail & 0x3fu);
        }

        if (scalar < minimum || scalar > 0x10ffffu ||
            (scalar >= 0xd800u && scalar <= 0xdfffu) || scalar <= 0x1fu ||
            (scalar >= 0x7fu && scalar <= 0x9fu)) {
            return false;
        }
    }
    return true;
}

static void copy_name(struct ianus_metadata_name *to,
                      const struct ianus_metadata_name *from)
{
    to->length = from->length;
    memset(to->bytes, 0, sizeof(to->bytes));
    memcpy(to->bytes, from->bytes, from->length);
}

bool ianus_metadata_validate(const struct ianus_metadata_model *model)
{
    if (model == NULL || model->schema != IANUS_METADATA_SCHEMA ||
        model->count > IANUS_METADATA_PROFILE_LIMIT) {
        return false;
    }

    for (size_t i = 0; i < model->count; ++i) {
        const struct ianus_metadata_profile *profile = &model->profiles[i];
        if ((profile->id.high == 0 && profile->id.low == 0) ||
            id_after(profile->id, model->last_issued_profile_id) ||
            profile->content.original_size > IANUS_METADATA_ORIGINAL_LIMIT ||
            !ianus_metadata_name_valid(&profile->name)) {
            return false;
        }

        for (size_t j = 0; j < i; ++j) {
            const struct ianus_metadata_profile *prior = &model->profiles[j];
            if (id_equal(profile->id, prior->id) ||
                id_equal(profile->content.object, prior->content.object)) {
                return false;
            }
        }
    }
    return true;
}

static bool new_content_valid(const struct ianus_metadata_model *model,
                              const struct ianus_metadata_content *content)
{
    if (content->original_size > IANUS_METADATA_ORIGINAL_LIMIT) {
        return false;
    }
    for (size_t i = 0; i < model->count; ++i) {
        if (id_equal(content->object, model->profiles[i].content.object)) {
            return false;
        }
    }
    return true;
}

static size_t find_profile(const struct ianus_metadata_model *model,
                           struct ianus_metadata_id id)
{
    for (size_t i = 0; i < model->count; ++i) {
        if (id_equal(model->profiles[i].id, id)) {
            return i;
        }
    }
    return model->count;
}

static enum ianus_metadata_result check_content_revision(
    const struct ianus_metadata_model *model, struct ianus_metadata_id id,
    uint64_t expected_revision, size_t *index)
{
    *index = find_profile(model, id);
    if (*index == model->count) {
        return IANUS_METADATA_UNKNOWN_ID;
    }
    if (model->profiles[*index].revision != expected_revision) {
        return IANUS_METADATA_STALE_CONTENT;
    }
    return IANUS_METADATA_OK;
}

static enum ianus_metadata_result check_reorder(
    const struct ianus_metadata_model *model,
    const struct ianus_metadata_command *command)
{
    uint32_t used = 0;

    if (command->data.reorder.expected_order_revision != model->order_revision) {
        return IANUS_METADATA_STALE_ORDER;
    }
    if (command->data.reorder.count != model->count) {
        return IANUS_METADATA_MALFORMED;
    }

    for (size_t i = 0; i < model->count; ++i) {
        size_t index = find_profile(model, command->data.reorder.ids[i]);
        if (index == model->count) {
            return IANUS_METADATA_MALFORMED;
        }
        uint32_t bit = UINT32_C(1) << index;
        if ((used & bit) != 0) {
            return IANUS_METADATA_MALFORMED;
        }
        used |= bit;
    }
    return IANUS_METADATA_OK;
}

static enum ianus_metadata_result check_command(
    const struct ianus_metadata_model *current,
    const struct ianus_metadata_command *command, size_t *index)
{
    enum ianus_metadata_result result;
    switch (command->operation) {
    case IANUS_METADATA_ADD:
        if (current->count == IANUS_METADATA_PROFILE_LIMIT) {
            return IANUS_METADATA_CAPACITY;
        }
    if (!ianus_metadata_name_valid(&command->data.add.name) ||
            !new_content_valid(current, &command->data.add.content)) {
            return IANUS_METADATA_MALFORMED;
        }
        if (current->last_issued_profile_id.high == UINT64_MAX &&
            current->last_issued_profile_id.low == UINT64_MAX) {
            return IANUS_METADATA_COUNTER_EXHAUSTED;
        }
        break;

    case IANUS_METADATA_REPLACE:
        result = check_content_revision(current, command->data.replace.id,
                                        command->data.replace.expected_revision,
                                        index);
        if (result != IANUS_METADATA_OK) {
            return result;
        }
        if (!new_content_valid(current, &command->data.replace.content)) {
            return IANUS_METADATA_MALFORMED;
        }
        if (current->profiles[*index].revision == UINT64_MAX) {
            return IANUS_METADATA_COUNTER_EXHAUSTED;
        }
        break;

    case IANUS_METADATA_RENAME:
        *index = find_profile(current, command->data.rename.id);
        if (*index == current->count) {
            return IANUS_METADATA_UNKNOWN_ID;
        }
    if (!ianus_metadata_name_valid(&command->data.rename.name)) {
            return IANUS_METADATA_MALFORMED;
        }
        break;

    case IANUS_METADATA_REORDER:
        result = check_reorder(current, command);
        if (result != IANUS_METADATA_OK) {
            return result;
        }
        break;

    case IANUS_METADATA_DELETE:
        result = check_content_revision(current, command->data.remove.id,
                                        command->data.remove.expected_revision,
                                        index);
        if (result != IANUS_METADATA_OK) {
            return result;
        }
        break;

    case IANUS_METADATA_SET_ENABLED:
        break;

    default:
        return IANUS_METADATA_MALFORMED;
    }

    bool changes_order = command->operation == IANUS_METADATA_ADD ||
                         command->operation == IANUS_METADATA_REORDER ||
                         command->operation == IANUS_METADATA_DELETE;
    if (current->generation == UINT64_MAX ||
        (changes_order && current->order_revision == UINT64_MAX)) {
        return IANUS_METADATA_COUNTER_EXHAUSTED;
    }
    return IANUS_METADATA_OK;
}

static void apply_checked(const struct ianus_metadata_model *current,
                          const struct ianus_metadata_command *command,
                          struct ianus_metadata_model *next,
                          struct ianus_metadata_scratch *scratch, size_t index)
{
    memcpy(next, current, sizeof(*next));
    ++next->generation;

    switch (command->operation) {
    case IANUS_METADATA_ADD: {
        struct ianus_metadata_profile *profile = &next->profiles[next->count];
        struct ianus_metadata_id *issued = &next->last_issued_profile_id;
        if (issued->low == UINT64_MAX) {
            ++issued->high;
            issued->low = 0;
        } else {
            ++issued->low;
        }
        memset(profile, 0, sizeof(*profile));
        profile->id = *issued;
        profile->revision = 1;
        profile->content = command->data.add.content;
        copy_name(&profile->name, &command->data.add.name);
        ++next->count;
        ++next->order_revision;
        break;
    }

    case IANUS_METADATA_REPLACE:
        next->profiles[index].content = command->data.replace.content;
        ++next->profiles[index].revision;
        break;

    case IANUS_METADATA_RENAME:
        copy_name(&next->profiles[index].name, &command->data.rename.name);
        break;

    case IANUS_METADATA_REORDER:
        for (size_t i = 0; i < current->count; ++i) {
            scratch->source_index[i] = (uint8_t)find_profile(
                current, command->data.reorder.ids[i]);
        }
        for (size_t i = 0; i < current->count; ++i) {
            next->profiles[i] = current->profiles[scratch->source_index[i]];
        }
        ++next->order_revision;
        break;

    case IANUS_METADATA_DELETE:
        --next->count;
        for (size_t i = index; i < next->count; ++i) {
            next->profiles[i] = current->profiles[i + 1];
        }
        memset(&next->profiles[next->count], 0, sizeof(next->profiles[0]));
        ++next->order_revision;
        break;

    case IANUS_METADATA_SET_ENABLED:
        next->vpn_enabled = command->data.enabled;
        break;
    }
}

struct metadata_buffer {
    uintptr_t begin;
    size_t size;
};

static bool buffers_disjoint(const struct metadata_buffer *buffers, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t begin = buffers[i].begin;
        if (begin == 0 || buffers[i].size > UINTPTR_MAX - begin) {
            return false;
        }
        uintptr_t end = begin + buffers[i].size;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t prior_begin = buffers[j].begin;
            uintptr_t prior_end = prior_begin + buffers[j].size;
            if (begin < prior_end && prior_begin < end) {
                return false;
            }
        }
    }
    return true;
}

enum ianus_metadata_result ianus_metadata_apply(
    const struct ianus_metadata_model *current,
    const struct ianus_metadata_command *command,
    struct ianus_metadata_model *next, size_t next_bytes,
    struct ianus_metadata_scratch *scratch, size_t scratch_bytes)
{
    const struct metadata_buffer buffers[] = {
        { (uintptr_t)current, sizeof(*current) },
        { (uintptr_t)command, sizeof(*command) },
        { (uintptr_t)next, next_bytes },
        { (uintptr_t)scratch, scratch_bytes },
    };

    if (next_bytes < sizeof(*next) || scratch_bytes < sizeof(*scratch) ||
        !buffers_disjoint(buffers, sizeof(buffers) / sizeof(buffers[0]))) {
        return IANUS_METADATA_BUFFER_ERROR;
    }
    if (!ianus_metadata_validate(current)) {
        return IANUS_METADATA_MALFORMED;
    }

    size_t index = 0;
    enum ianus_metadata_result result = check_command(current, command, &index);
    if (result == IANUS_METADATA_OK) {
        apply_checked(current, command, next, scratch, index);
    }
    return result;
}
