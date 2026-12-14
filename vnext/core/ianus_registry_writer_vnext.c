#include "ianus_registry_writer_vnext.h"

#include <string.h>

static bool same_id(struct ianus_metadata_id lhs, struct ianus_metadata_id rhs)
{
    return lhs.high == rhs.high && lhs.low == rhs.low;
}

static bool same_file(struct ianus_writer_file lhs, struct ianus_writer_file rhs)
{
    return lhs.kind == rhs.kind &&
           (lhs.kind != IANUS_WRITER_OBJECT || same_id(lhs.object, rhs.object));
}

static bool same_identity(struct ianus_writer_identity lhs, struct ianus_writer_identity rhs)
{
    return lhs.device == rhs.device && lhs.inode == rhs.inode;
}

static bool same_fingerprint(struct ianus_writer_fingerprint lhs,
                             struct ianus_writer_fingerprint rhs)
{
    return lhs.present == rhs.present &&
           (!lhs.present || memcmp(lhs.sha256, rhs.sha256, sizeof(lhs.sha256)) == 0);
}

static bool id_before(struct ianus_metadata_id first, struct ianus_metadata_id second)
{
    return first.high < second.high || (first.high == second.high && first.low < second.low);
}

static bool valid_bytes(struct ianus_writer_bytes bytes, size_t limit)
{
    return bytes.size <= limit && (bytes.size == 0 || bytes.data != NULL);
}

static bool valid_io(const struct ianus_writer_io_ops *ops)
{
    return ops != NULL && ops->create_write != NULL && ops->verify != NULL &&
           ops->sync_file != NULL && ops->sync_dir != NULL && ops->identify != NULL &&
           ops->replace != NULL && ops->observe != NULL && ops->unlink_owned != NULL;
}

static bool valid_remnant(const struct ianus_writer_owned *owned, enum ianus_writer_file_kind kind)
{
    return owned == NULL || (owned->occupied && owned->identified && owned->file.kind == kind);
}

bool ianus_registry_writer_init(
    struct ianus_registry_writer *writer, const struct ianus_writer_io_ops *ops,
    void *context, uint64_t generation, struct ianus_writer_fingerprint registry,
    const struct ianus_writer_owned *retained_object, const struct ianus_writer_owned *registry_temp)
{
    if (writer == NULL || !valid_io(ops) || (!registry.present && generation != 0) ||
        !valid_remnant(retained_object, IANUS_WRITER_OBJECT) ||
        !valid_remnant(registry_temp, IANUS_WRITER_REGISTRY_TEMP)) {
        return false;
    }

    struct ianus_registry_writer start = {
        .ops = ops,
        .context = context,
        .generation = generation,
        .registry.previous = registry,
    };
    if (retained_object != NULL) {
        start.replaced_object = *retained_object;
        start.replaced_object.release_ticket = UINT64_C(1);
        start.last_release_ticket = UINT64_C(1);
    }
    if (registry_temp != NULL) {
        start.registry.temp = *registry_temp;
    }
    *writer = start;
    return true;
}

static const struct ianus_metadata_profile *find_object(
    const struct ianus_metadata_model *model, struct ianus_metadata_id object)
{
    for (size_t index = 0; index < model->count; ++index) {
        if (same_id(model->profiles[index].content.object, object)) {
            return &model->profiles[index];
        }
    }
    return NULL;
}

struct content_delta {
    const struct ianus_metadata_profile *add;
    const struct ianus_metadata_profile *retire;
};

static bool describe_content_delta(const struct ianus_metadata_model *current,
                                   const struct ianus_metadata_model *next,
                                   struct content_delta *delta)
{
    for (size_t index = 0; index < current->count; ++index) {
        const struct ianus_metadata_profile *old = &current->profiles[index];
        const struct ianus_metadata_profile *kept = find_object(next, old->content.object);
        if (kept == NULL) {
            if (delta->retire != NULL) {
                return false;
            }
            delta->retire = old;
        } else if (!same_id(old->id, kept->id) || old->revision != kept->revision ||
                   old->content.original_size != kept->content.original_size ||
                   memcmp(old->content.sha256, kept->content.sha256,
                          sizeof(old->content.sha256)) != 0) {
            return false;
        }
    }

    for (size_t index = 0; index < next->count; ++index) {
        const struct ianus_metadata_profile *entry = &next->profiles[index];
        if (find_object(current, entry->content.object) == NULL) {
            if (delta->add != NULL) {
                return false;
            }
            delta->add = entry;
        }
    }
    return delta->add == NULL || delta->retire == NULL ||
           same_id(delta->add->id, delta->retire->id);
}

static bool stage_file(struct ianus_registry_writer *writer, struct ianus_writer_file file,
                       struct ianus_writer_bytes bytes,
                       const uint8_t sha256[IANUS_METADATA_DIGEST_BYTES],
                       struct ianus_writer_owned *slot)
{
    const struct ianus_writer_io_ops *ops = writer->ops;
    struct ianus_writer_owned created = { .file = file };
    enum ianus_writer_io outcome = ops->create_write(writer->context, file, bytes, &created);

    /* A malformed or uncertain receipt cannot release this reservation. */
    if (!same_file(created.file, file) ||
        (outcome == IANUS_WRITER_IO_OK && (!created.identified || !created.occupied))) {
        *slot = (struct ianus_writer_owned){ .file = file, .occupied = true };
        return false;
    }
    if (outcome == IANUS_WRITER_IO_UNCERTAIN || created.identified) {
        created.occupied = true;
    }
    *slot = created;
    return outcome == IANUS_WRITER_IO_OK &&
           ops->verify(writer->context, slot, bytes, sha256) == IANUS_WRITER_IO_OK &&
           ops->sync_file(writer->context, slot) == IANUS_WRITER_IO_OK;
}

static enum ianus_writer_outcome check_published(struct ianus_registry_writer *writer)
{
    struct ianus_writer_fingerprint actual = { 0 };
    if (writer->ops->observe(writer->context, IANUS_WRITER_REGISTRY, &actual) != IANUS_WRITER_IO_OK) {
        return IANUS_WRITER_NOT_SAVED;
    }
    return same_fingerprint(actual, writer->registry.previous) ? IANUS_WRITER_SAVED : IANUS_WRITER_STALE;
}

static enum ianus_writer_outcome publish_envelope(
    struct ianus_registry_writer *writer, struct ianus_writer_bytes bytes,
    struct ianus_writer_fingerprint fingerprint)
{
    const struct ianus_writer_io_ops *ops = writer->ops;
    struct ianus_writer_pending *pending = &writer->registry;
    const struct ianus_writer_file file = { .kind = IANUS_WRITER_REGISTRY_TEMP };
    if (!stage_file(writer, file, bytes, fingerprint.sha256, &pending->temp)) {
        return IANUS_WRITER_NOT_SAVED;
    }

    enum ianus_writer_io replace = ops->replace(writer->context, &pending->temp, IANUS_WRITER_REGISTRY);
    if (replace == IANUS_WRITER_IO_FAILED) {
        return IANUS_WRITER_NOT_SAVED;
    }
    if (replace == IANUS_WRITER_IO_OK) {
        /* This identity is now at the published name, never a temp remnant. */
        pending->temp = (struct ianus_writer_owned){ 0 };
        if (ops->sync_dir(writer->context, IANUS_WRITER_SETTINGS_DIRECTORY) ==
            IANUS_WRITER_IO_OK) {
            pending->previous = fingerprint;
            return IANUS_WRITER_SAVED;
        }
    }

    pending->candidate = fingerprint;
    pending->uncertain = true;
    return IANUS_WRITER_UNKNOWN;
}

static enum ianus_writer_outcome publish_registry(struct ianus_registry_writer *writer,
                                                 const struct ianus_writer_registry_change *change)
{
    struct content_delta delta = { 0 };
    struct ianus_writer_owned old_object = { 0 };

    if (!ianus_metadata_validate(change->current) || !ianus_metadata_validate(change->next) ||
        !valid_bytes(change->registry, IANUS_WRITER_REGISTRY_LIMIT) ||
        change->registry.size == 0 || !change->registry_fingerprint.present ||
        !valid_bytes(change->original, IANUS_METADATA_ORIGINAL_LIMIT)) {
        return IANUS_WRITER_INVALID;
    }
    if (change->current->generation != writer->generation) {
        return IANUS_WRITER_STALE;
    }
    if (writer->generation == UINT64_MAX) {
        return IANUS_WRITER_EXHAUSTED;
    }
    if (change->next->generation != writer->generation + UINT64_C(1) ||
        id_before(change->next->last_issued_profile_id, change->current->last_issued_profile_id) ||
        (!writer->registry.previous.present && change->current->count != 0) ||
        !describe_content_delta(change->current, change->next, &delta)) {
        return IANUS_WRITER_INVALID;
    }
    if (delta.add != NULL ? change->original.size != delta.add->content.original_size :
                            change->original.size != 0) {
        return IANUS_WRITER_INVALID;
    }

    const bool changes_objects = delta.add != NULL || delta.retire != NULL;
    if (writer->registry.uncertain || writer->registry.temp.occupied ||
        (changes_objects &&
         (writer->candidate_object.occupied || writer->replaced_object.occupied))) {
        return IANUS_WRITER_BUSY;
    }
    if (changes_objects && writer->last_release_ticket == UINT64_MAX) {
        return IANUS_WRITER_EXHAUSTED;
    }
    enum ianus_writer_outcome before = check_published(writer);
    if (before != IANUS_WRITER_SAVED) {
        return before;
    }
    if (delta.retire != NULL) {
        old_object.file = (struct ianus_writer_file){ IANUS_WRITER_OBJECT, delta.retire->content.object };
        if (writer->ops->identify(writer->context, old_object.file, &old_object.identity) !=
            IANUS_WRITER_IO_OK) {
            return IANUS_WRITER_NOT_SAVED;
        }
        old_object.occupied = true;
        old_object.identified = true;
    }
    if (changes_objects) {
        ++writer->last_release_ticket;
        old_object.release_ticket = writer->last_release_ticket;
    }
    if (delta.add != NULL) {
        struct ianus_writer_file file = { IANUS_WRITER_OBJECT, delta.add->content.object };
        const bool staged = stage_file(writer, file, change->original, delta.add->content.sha256,
                                       &writer->candidate_object);
        writer->candidate_object.release_ticket = writer->last_release_ticket;
        if (!staged ||
            writer->ops->sync_dir(writer->context, IANUS_WRITER_OBJECTS_DIRECTORY) !=
                IANUS_WRITER_IO_OK) {
            return IANUS_WRITER_NOT_SAVED;
        }
    }

    enum ianus_writer_outcome result = publish_envelope(writer, change->registry,
                                                        change->registry_fingerprint);
    if (result == IANUS_WRITER_SAVED) {
        writer->generation = change->next->generation;
        if (delta.add != NULL) {
            writer->candidate_object = (struct ianus_writer_owned){ 0 };
        }
    } else if (result == IANUS_WRITER_UNKNOWN) {
        writer->candidate_generation = change->next->generation;
        writer->object_in_attempt = delta.add != NULL;
        writer->retirement_in_attempt = delta.retire != NULL;
    }
    if (old_object.occupied && (result == IANUS_WRITER_SAVED || result == IANUS_WRITER_UNKNOWN)) {
        writer->replaced_object = old_object;
    }
    return result;
}

enum ianus_writer_outcome ianus_registry_writer_publish(
    struct ianus_registry_writer *writer, const struct ianus_writer_registry_change *change)
{
    if (writer == NULL || writer->ops == NULL || change == NULL) {
        return IANUS_WRITER_INVALID;
    }
    if (writer->running) {
        return IANUS_WRITER_BUSY;
    }
    writer->running = true;
    enum ianus_writer_outcome result = publish_registry(writer, change);
    writer->running = false;
    return result;
}

static enum ianus_writer_outcome reconcile_envelope(struct ianus_registry_writer *writer)
{
    const struct ianus_writer_io_ops *ops = writer->ops;
    struct ianus_writer_pending *pending = &writer->registry;
    struct ianus_writer_fingerprint seen = { 0 };
    struct ianus_writer_fingerprint confirmed = { 0 };

    if (ops->observe(writer->context, IANUS_WRITER_REGISTRY, &seen) != IANUS_WRITER_IO_OK) {
        return IANUS_WRITER_UNKNOWN;
    }
    const bool is_candidate = same_fingerprint(seen, pending->candidate);
    if ((!is_candidate && !same_fingerprint(seen, pending->previous)) ||
        ops->sync_dir(writer->context, IANUS_WRITER_SETTINGS_DIRECTORY) != IANUS_WRITER_IO_OK ||
        ops->observe(writer->context, IANUS_WRITER_REGISTRY, &confirmed) != IANUS_WRITER_IO_OK ||
        !same_fingerprint(seen, confirmed)) {
        return IANUS_WRITER_UNKNOWN;
    }

    if (is_candidate) {
        pending->previous = confirmed;
        writer->generation = writer->candidate_generation;
        if (writer->object_in_attempt) {
            writer->candidate_object = (struct ianus_writer_owned){ 0 };
        }
    } else if (writer->retirement_in_attempt) {
        /* The old object is still authoritative. The staged new one is not. */
        writer->replaced_object = (struct ianus_writer_owned){ 0 };
    }
    writer->candidate_generation = 0;
    writer->object_in_attempt = false;
    writer->retirement_in_attempt = false;
    pending->candidate = (struct ianus_writer_fingerprint){ 0 };
    pending->uncertain = false;
    return is_candidate ? IANUS_WRITER_SAVED : IANUS_WRITER_NOT_SAVED;
}

enum ianus_writer_outcome ianus_registry_writer_reconcile(
    struct ianus_registry_writer *writer, enum ianus_writer_channel channel)
{
    if (writer == NULL || writer->ops == NULL) {
        return IANUS_WRITER_INVALID;
    }
    if (writer->running) {
        return IANUS_WRITER_BUSY;
    }
    if (channel != IANUS_WRITER_REGISTRY || !writer->registry.uncertain) {
        return IANUS_WRITER_INVALID;
    }
    writer->running = true;
    enum ianus_writer_outcome result = reconcile_envelope(writer);
    writer->running = false;
    return result;
}

static enum ianus_writer_outcome cleanup_owned(struct ianus_registry_writer *writer,
                                               struct ianus_writer_owned *owned,
                                               enum ianus_writer_directory directory)
{
    if (!owned->occupied || !owned->identified) {
        return IANUS_WRITER_CLEANUP_PENDING;
    }

    const struct ianus_writer_io_ops *ops = writer->ops;
    writer->running = true;
    bool cleaned = ops->unlink_owned(writer->context, owned) == IANUS_WRITER_IO_OK &&
                   ops->sync_dir(writer->context, directory) == IANUS_WRITER_IO_OK;
    writer->running = false;
    if (!cleaned) {
        return IANUS_WRITER_CLEANUP_PENDING;
    }
    *owned = (struct ianus_writer_owned){ 0 };
    return IANUS_WRITER_CLEANED;
}

enum ianus_writer_outcome ianus_registry_writer_cleanup_temp(
    struct ianus_registry_writer *writer, enum ianus_writer_channel channel)
{
    if (writer == NULL || writer->ops == NULL) {
        return IANUS_WRITER_INVALID;
    }
    if (channel != IANUS_WRITER_REGISTRY) {
        return IANUS_WRITER_INVALID;
    }
    struct ianus_writer_pending *pending = &writer->registry;
    if (writer->running || pending->uncertain) {
        return IANUS_WRITER_BUSY;
    }
    if (!pending->temp.occupied) {
        return IANUS_WRITER_CLEANED;
    }
    return cleanup_owned(writer, &pending->temp, IANUS_WRITER_SETTINGS_DIRECTORY);
}

static bool release_matches(const struct ianus_writer_owned *owned, struct ianus_writer_file file,
                            struct ianus_writer_identity identity, uint64_t release_ticket)
{
    return owned->occupied && owned->identified && owned->release_ticket == release_ticket &&
           same_file(owned->file, file) &&
           same_identity(owned->identity, identity);
}

enum ianus_writer_outcome ianus_registry_writer_release_object(
    struct ianus_registry_writer *writer, struct ianus_writer_file file,
    struct ianus_writer_identity identity, uint64_t release_ticket)
{
    if (writer == NULL || writer->ops == NULL || file.kind != IANUS_WRITER_OBJECT ||
        release_ticket == 0) {
        return IANUS_WRITER_INVALID;
    }
    if (writer->running || writer->registry.uncertain) {
        return IANUS_WRITER_BUSY;
    }
    if (release_matches(&writer->candidate_object, file, identity, release_ticket)) {
        return cleanup_owned(writer, &writer->candidate_object, IANUS_WRITER_OBJECTS_DIRECTORY);
    }
    if (release_matches(&writer->replaced_object, file, identity, release_ticket)) {
        return cleanup_owned(writer, &writer->replaced_object, IANUS_WRITER_OBJECTS_DIRECTORY);
    }
    return IANUS_WRITER_STALE;
}
