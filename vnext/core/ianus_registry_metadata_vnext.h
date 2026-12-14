#ifndef IANUS_REGISTRY_METADATA_VNEXT_H
#define IANUS_REGISTRY_METADATA_VNEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_METADATA_SCHEMA UINT32_C(1)
#define IANUS_METADATA_PROFILE_LIMIT 32u
#define IANUS_METADATA_NAME_LIMIT 128u
#define IANUS_METADATA_ORIGINAL_LIMIT UINT32_C(131072)
#define IANUS_METADATA_DIGEST_BYTES 32u

struct ianus_metadata_id {
    uint64_t high;
    uint64_t low;
};

struct ianus_metadata_name {
    size_t length;
    uint8_t bytes[IANUS_METADATA_NAME_LIMIT];
};

struct ianus_metadata_content {
    struct ianus_metadata_id object;
    uint32_t original_size;
    uint8_t sha256[IANUS_METADATA_DIGEST_BYTES];
};

struct ianus_metadata_profile {
    struct ianus_metadata_id id;
    uint64_t revision;
    struct ianus_metadata_content content;
    struct ianus_metadata_name name;
};

struct ianus_metadata_model {
    uint32_t schema;
    uint64_t generation;
    uint64_t order_revision;
    struct ianus_metadata_id last_issued_profile_id;
    bool vpn_enabled;
    size_t count;
    struct ianus_metadata_profile profiles[IANUS_METADATA_PROFILE_LIMIT];
};

enum ianus_metadata_operation {
    IANUS_METADATA_ADD,
    IANUS_METADATA_REPLACE,
    IANUS_METADATA_RENAME,
    IANUS_METADATA_REORDER,
    IANUS_METADATA_DELETE,
    IANUS_METADATA_SET_ENABLED,
};

struct ianus_metadata_command {
    enum ianus_metadata_operation operation;
    union {
        struct {
            struct ianus_metadata_name name;
            struct ianus_metadata_content content;
        } add;
        struct {
            struct ianus_metadata_id id;
            uint64_t expected_revision;
            struct ianus_metadata_content content;
        } replace;
        struct {
            struct ianus_metadata_id id;
            struct ianus_metadata_name name;
        } rename;
        struct {
            uint64_t expected_order_revision;
            size_t count;
            struct ianus_metadata_id ids[IANUS_METADATA_PROFILE_LIMIT];
        } reorder;
        struct {
            struct ianus_metadata_id id;
            uint64_t expected_revision;
        } remove;
        bool enabled;
    } data;
};

struct ianus_metadata_scratch {
    uint8_t source_index[IANUS_METADATA_PROFILE_LIMIT];
};

enum ianus_metadata_result {
    IANUS_METADATA_OK,
    IANUS_METADATA_MALFORMED,
    IANUS_METADATA_STALE_CONTENT,
    IANUS_METADATA_STALE_ORDER,
    IANUS_METADATA_UNKNOWN_ID,
    IANUS_METADATA_CAPACITY,
    IANUS_METADATA_COUNTER_EXHAUSTED,
    IANUS_METADATA_BUFFER_ERROR,
};

/* Check the canonical UTF-8 display name accepted by add and rename. */
bool ianus_metadata_name_valid(const struct ianus_metadata_name *name);

/* Check an initialized model without changing it or advancing any counters. */
bool ianus_metadata_validate(const struct ianus_metadata_model *model);

/*
 * Start an empty lineage with a zero-initialized model and schema set to
 * IANUS_METADATA_SCHEMA. The caller owns initialized, properly aligned objects
 * and serializes commands against its latest accepted model. Only count entries
 * and each name's length bytes are semantic. A name may be empty.
 *
 * All four buffers are required and must be pairwise disjoint, including
 * the full byte extents supplied for next and scratch. Their sizes must cover
 * the respective types. No buffer changes on refusal. On success only next
 * and, for reorder, the workspace scratch may change. Add appends the issued
 * ID in next and starts content revision at 1. Each accepted command advances
 * generation, including same-value rename, reorder or set-enabled commands.
 * Reorder advances order_revision even for an identical order.
 */
enum ianus_metadata_result ianus_metadata_apply(
    const struct ianus_metadata_model *current,
    const struct ianus_metadata_command *command,
    struct ianus_metadata_model *next, size_t next_bytes,
    struct ianus_metadata_scratch *scratch, size_t scratch_bytes);

#endif
