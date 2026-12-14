#ifndef IANUS_EXECUTOR_COMMAND_VNEXT_H
#define IANUS_EXECUTOR_COMMAND_VNEXT_H

#include "ianus_command_service_vnext.h"

struct ianus_executor_command_delta_vnext {
    struct ianus_command_intent intent;
    bool removes_live;
    bool capture_reapply;
    struct ianus_metadata_id capture_profile;
    uint64_t capture_revision;
};

/* Compare independently read, verified storage against one durable command.
 * For captures the caller must independently confirm the published originals
 * through the store. Pass NULL for an absent live profile. The encoding
 * scratch must be disjoint from inputs and output. Neither storage nor
 * native effects are modified. Output changes only on success.
 * A same-name RENAME is accepted when it is a possible exact durable
 * change, without inferring a target. CONNECT uses separate typed evidence. */
bool ianus_executor_command_vnext_verify(enum ianus_command_kind kind,
    const struct ianus_registry_state *former, const struct ianus_registry_state *next,
    const struct ianus_command_intent *intent, const struct ianus_metadata_id *live_profile,
    const struct ianus_writer_fingerprint *verified, uint8_t *encoded, size_t capacity,
    struct ianus_executor_command_delta_vnext *out);

#endif
