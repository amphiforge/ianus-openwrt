#ifndef IANUS_REGISTRY_STORE_VNEXT_H
#define IANUS_REGISTRY_STORE_VNEXT_H

#include "ianus_registry_codec_vnext.h"
#include "ianus_registry_writer_vnext.h"

#include <sys/types.h>

enum ianus_store_read_result {
    IANUS_STORE_READ_OK,
    IANUS_STORE_READ_ABSENT,
    IANUS_STORE_READ_ERROR,
};

struct ianus_store_workspace {
    uint8_t bytes[IANUS_REGISTRY_JSON_LIMIT];
    struct ianus_registry_state observed;
    struct ianus_registry_state scratch;
};

struct ianus_registry_store {
    int settings_fd;
    int objects_fd;
    uid_t uid;
    struct ianus_writer_identity settings_identity;
    struct ianus_writer_identity objects_identity;
    struct ianus_store_workspace *workspace;
};

struct ianus_store_readback {
    struct ianus_writer_fingerprint registry;
};

/* Initialize a fresh store and borrow directory_fd. The store holds its own settings and objects
 * directory FDs and the exclusive writer lock. Caller owns workspace for the
 * store lifetime. It serializes operations and passes disjoint output buffers.
 */
bool ianus_registry_store_open(struct ianus_registry_store *store, int directory_fd,
                               uid_t owner, struct ianus_store_workspace *workspace);
bool ianus_registry_store_close(struct ianus_registry_store *store);
const struct ianus_writer_io_ops *ianus_registry_store_io(void);

/* Reads only the published registry and all exact object references. An absent
 * registry is a separate result for explicit firstboot handling. Outputs change
 * only on successful load.
 */
enum ianus_store_read_result ianus_registry_store_load(
    struct ianus_registry_store *store, struct ianus_registry_state *state,
    struct ianus_store_readback *readback);

/* Borrow directory_fd and verify the published registry, all referenced
 * objects without a writer lock or recovery effects.
 * Workspace and output buffers must be disjoint. Only OK changes outputs.
 * Readback does not establish durability or grant mutation authority. The
 * caller must fence publication and corroborate the durable commit/current
 * generation before using the readback to authorize network effects. */
enum ianus_store_read_result ianus_registry_store_read_published_at(
    int directory_fd, uid_t owner, struct ianus_store_workspace *workspace,
    struct ianus_registry_state *state, struct ianus_store_readback *readback);

/* The serialized owner supplies a content reference from the current verified
 * registry. Read stable exact bytes and EOF, then compare the stored digest.
 * The caller discards and erases the destination on refusal. */
bool ianus_registry_store_read_original(struct ianus_registry_store *,
    const struct ianus_metadata_content *, uint8_t *bytes, size_t capacity);
/* The executor supplies content from its verified published generation. The
 * publication barrier must protect that reference until this read settles. */
bool ianus_registry_store_read_original_at(int directory_fd, uid_t owner,
    struct ianus_store_workspace *workspace, const struct ianus_metadata_content *content,
    uint8_t *bytes, size_t capacity);

/* For an existing registry, verify, sync its directory, then reread before
 * admitting mutations or cleanup. Recover remnant identities under the lock.
 * The controller still needs a runtime owner release before removing an object.
 */
bool ianus_registry_store_attach(struct ianus_registry_store *store,
                                 struct ianus_registry_writer *writer,
                                 struct ianus_registry_state *state,
                                 struct ianus_store_readback *readback);

/* Encode and fingerprint the exact candidate without opening the writer or
 * making an on-disk change. Successful preparation alone does not save it. */
enum ianus_registry_codec_result ianus_registry_store_prepare_candidate(
    const struct ianus_registry_state *next, uint8_t *encoded, size_t capacity,
    size_t *size, struct ianus_writer_fingerprint *fingerprint);

/* Encode the same candidate and fingerprint that are submitted to the writer.
 * The caller supplies an independent serialization buffer and updates its
 * current state after a verified save or successful reconciliation.
 * Profile changes must come from a successful profile update on the current registry.
 * For DNS/override changes the controller validates the respective revision
 * and advances generation without changing the profile fields.
 */
enum ianus_writer_outcome ianus_registry_store_publish(
    struct ianus_registry_store *store, struct ianus_registry_writer *writer,
    const struct ianus_registry_state *current,
    const struct ianus_registry_state *next, struct ianus_writer_bytes original,
    uint8_t *encoded, size_t capacity);
#endif
