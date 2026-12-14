#ifndef IANUS_EXECUTOR_CONTENT_VNEXT_H
#define IANUS_EXECUTOR_CONTENT_VNEXT_H

#include "ianus_registry_metadata_vnext.h"

#include <jansson.h>

#define IANUS_EXECUTOR_CONTENT_FIELD "_native_custody"
#define IANUS_EXECUTOR_CONTENT_LIMIT 3u

struct ianus_executor_content_vnext {
    uint64_t generation;
    uint64_t intent_revision;
    bool known;
    bool has_live_profile;
    struct ianus_metadata_id live_profile;
    size_t held_count;
    struct ianus_metadata_id held[IANUS_EXECUTOR_CONTENT_LIMIT];
};

/* Authenticated private STATUS only. Never forward this field in a public
 * STATUS response. The caller owns freshness and current launch authority. */
bool ianus_executor_content_vnext_inject(json_t *status, const struct ianus_executor_content_vnext *custody);

/* Require exact desired generations and positively known custody. False
 * leaves output unchanged and grants no release authority. When decoding
 * raw JSON, the caller must use JSON_REJECT_DUPLICATES before extracting. */
bool ianus_executor_content_vnext_extract(const json_t *status, uint64_t expected_generation,
    uint64_t expected_intent_revision, struct ianus_executor_content_vnext *out);

#endif
