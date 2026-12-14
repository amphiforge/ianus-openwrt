#ifndef IANUS_REGISTRY_WRITER_VNEXT_H
#define IANUS_REGISTRY_WRITER_VNEXT_H

#include "ianus_registry_metadata_vnext.h"

#define IANUS_WRITER_REGISTRY_LIMIT 131072u

enum ianus_writer_channel { IANUS_WRITER_REGISTRY };
enum ianus_writer_file_kind {
    IANUS_WRITER_OBJECT,
    IANUS_WRITER_REGISTRY_TEMP,
};
enum ianus_writer_directory {
    IANUS_WRITER_OBJECTS_DIRECTORY,
    IANUS_WRITER_SETTINGS_DIRECTORY,
};

/* Opaque backend identity, bound to one regular file rather than its name. */
struct ianus_writer_identity { uint64_t device; uint64_t inode; };

struct ianus_writer_file {
    enum ianus_writer_file_kind kind;
    struct ianus_metadata_id object;
};

struct ianus_writer_owned {
    struct ianus_writer_file file;
    struct ianus_writer_identity identity;
    uint64_t release_ticket; /* Issued by the writer for an occupied object. */
    bool occupied;
    bool identified;
};

struct ianus_writer_bytes { const uint8_t *data; size_t size; };

/* SHA-256 of the exact published envelope bytes, or an absent observation. */
struct ianus_writer_fingerprint {
    bool present;
    uint8_t sha256[IANUS_METADATA_DIGEST_BYTES];
};

enum ianus_writer_io { IANUS_WRITER_IO_OK, IANUS_WRITER_IO_FAILED, IANUS_WRITER_IO_UNCERTAIN };

/*
 * The adapter uses one reviewed directory identity per directory class and
 * checks regular-file identity, protection, no symlink, and no hard links.
 * create_write uses exclusive creation, writes all bytes (handling a short
 * write), and reports the new file's identity even if writing then fails.
 * IO_UNCERTAIN without an identity reserves a slot until scoped recovery.
 * verify checks full byte content, EOF and the expected SHA-256 of those
 * bytes; sync_file confirms file sync. Create/verify may take a zero-length
 * original with a NULL data pointer.
 * replace atomically publishes only the supplied owned temp. IO_FAILED means
 * it is known not to have published. observe reads only the published file,
 * fully validating a registry and its referenced objects before returning its
 * fingerprint.
 * unlink_owned acts only on the held file identity (known absence is IO_OK).
 * Callbacks are synchronous and bounded. They do not reenter the writer.
 */
struct ianus_writer_io_ops {
    enum ianus_writer_io (*create_write)(void *, struct ianus_writer_file,
                                         struct ianus_writer_bytes,
                                         struct ianus_writer_owned *);
    enum ianus_writer_io (*verify)(void *, const struct ianus_writer_owned *,
                                   struct ianus_writer_bytes,
                                   const uint8_t sha256[IANUS_METADATA_DIGEST_BYTES]);
    enum ianus_writer_io (*sync_file)(void *, const struct ianus_writer_owned *);
    enum ianus_writer_io (*sync_dir)(void *, enum ianus_writer_directory);
    enum ianus_writer_io (*identify)(void *, struct ianus_writer_file,
                                      struct ianus_writer_identity *);
    enum ianus_writer_io (*replace)(void *, const struct ianus_writer_owned *,
                                     enum ianus_writer_channel);
    enum ianus_writer_io (*observe)(void *, enum ianus_writer_channel,
                                     struct ianus_writer_fingerprint *);
    enum ianus_writer_io (*unlink_owned)(void *, const struct ianus_writer_owned *);
};

enum ianus_writer_outcome {
    IANUS_WRITER_INVALID,
    IANUS_WRITER_STALE,
    IANUS_WRITER_EXHAUSTED,
    IANUS_WRITER_BUSY,
    IANUS_WRITER_NOT_SAVED,
    IANUS_WRITER_UNKNOWN,
    IANUS_WRITER_SAVED,
    IANUS_WRITER_CLEANED,
    IANUS_WRITER_CLEANUP_PENDING,
};

struct ianus_writer_pending {
    struct ianus_writer_fingerprint previous;
    struct ianus_writer_fingerprint candidate;
    struct ianus_writer_owned temp;
    bool uncertain;
};

struct ianus_registry_writer {
    const struct ianus_writer_io_ops *ops;
    void *context;
    uint64_t generation;
    uint64_t candidate_generation;
    uint64_t last_release_ticket;
    struct ianus_writer_pending registry;
    struct ianus_writer_owned candidate_object;
    struct ianus_writer_owned replaced_object;
    bool object_in_attempt;
    bool retirement_in_attempt;
    bool running;
};

struct ianus_writer_registry_change {
    const struct ianus_metadata_model *current;
    const struct ianus_metadata_model *next;
    struct ianus_writer_bytes registry;
    struct ianus_writer_fingerprint registry_fingerprint;
    /* Content bytes only for one added/replaced object, otherwise size zero. */
    struct ianus_writer_bytes original;
};

/*
 * Exactly one controller owns and serializes a writer. Before initialization
 * it reads the authoritative registry via the codec, verifies object contents
 * and binds generation/fingerprints. For initial provisioning only, absence
 * of the registry is represented by an absent registry fingerprint. After a
 * restart, the backend re-establishes verified publication durability before
 * initialization (use ianus_registry_store_attach for the POSIX backend).
 * The owner inventories referenced and retained identities, then supplies
 * at most one extra object and any owned temp remnants. Those remnants must
 * be outside the current published state.
 */
bool ianus_registry_writer_init(
    struct ianus_registry_writer *writer, const struct ianus_writer_io_ops *ops,
    void *context, uint64_t generation, struct ianus_writer_fingerprint registry,
    const struct ianus_writer_owned *retained_object, const struct ianus_writer_owned *registry_temp);

/*
 * The controller supplies complete encoded bytes produced by the codec from
 * the specified candidate, plus their fingerprint. The current model is the
 * verified snapshot of this writer. This boundary also admits metadata-only
 * registry changes while an older object is awaiting cleanup, if publication
 * itself is resolved.
 */
enum ianus_writer_outcome ianus_registry_writer_publish(
    struct ianus_registry_writer *writer, const struct ianus_writer_registry_change *change);
/* Re-establish durability for an observed previous/candidate publication. */
enum ianus_writer_outcome ianus_registry_writer_reconcile(
    struct ianus_registry_writer *writer, enum ianus_writer_channel channel);

/*
 * Explicit cleanup events only. An object release must match the ticket from
 * the current writer instance and the exact file identity. The controller
 * binds events to that writer's lifetime when restarting.
 */
enum ianus_writer_outcome ianus_registry_writer_cleanup_temp(
    struct ianus_registry_writer *writer, enum ianus_writer_channel channel);
enum ianus_writer_outcome ianus_registry_writer_release_object(
    struct ianus_registry_writer *writer, struct ianus_writer_file file,
    struct ianus_writer_identity identity, uint64_t release_ticket);

#endif
