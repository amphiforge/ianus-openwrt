#ifndef IANUS_COMMAND_CODEC_VNEXT_H
#define IANUS_COMMAND_CODEC_VNEXT_H

#include "ianus_registry_codec_vnext.h"

#define IANUS_COMMAND_CONTROL_LIMIT 16384u
#define IANUS_COMMAND_OVERRIDES_LIMIT 131072u
#define IANUS_COMMAND_DNS_LIMIT 1048576u
#define IANUS_COMMAND_SELECTOR_CAPACITY 65u

/* The authenticated transport chooses the command kind before reading the body. */
enum ianus_command_kind {
    IANUS_COMMAND_RENAME,
    IANUS_COMMAND_REORDER,
    IANUS_COMMAND_DELETE,
    IANUS_COMMAND_OFF,
    IANUS_COMMAND_ENABLE,
    IANUS_COMMAND_CONNECT,
    IANUS_COMMAND_DNS,
    IANUS_COMMAND_OVERRIDES,
    IANUS_COMMAND_CAPTURE_ADD,
    IANUS_COMMAND_CAPTURE_REPLACE,
};

struct ianus_command {
    enum ianus_command_kind kind;
    union {
        struct ianus_metadata_command metadata;
        /* A replace command carries the expected revision of its own section. */
        struct ianus_registry_dns dns;
        struct ianus_registry_overrides overrides;
        struct {
            struct ianus_metadata_id profile_id;
            uint64_t expected_revision;
        } connect;
        struct {
            char selector[IANUS_COMMAND_SELECTOR_CAPACITY];
            uint32_t size;
            uint8_t sha256[IANUS_METADATA_DIGEST_BYTES];
            struct ianus_metadata_id profile_id;
            uint64_t expected_revision;
            struct ianus_metadata_name name;
        } capture;
    } data;
};

enum ianus_command_codec_result {
    IANUS_COMMAND_CODEC_OK,
    IANUS_COMMAND_CODEC_INVALID,
    IANUS_COMMAND_CODEC_SIZE,
    /* Includes provider allocation failures that may be reported as syntax. */
    IANUS_COMMAND_CODEC_PARSE,
};

/* Unsupported kinds return zero. */
size_t ianus_command_wire_limit(enum ianus_command_kind kind);

/* Buffers must be independently owned and disjoint. On refusal out is unchanged.
 * A decoded command still needs current dependencies and admission before effects.
 */
enum ianus_command_codec_result ianus_command_decode(
    enum ianus_command_kind kind, const uint8_t *bytes, size_t size,
    struct ianus_command *out, struct ianus_command *scratch);

#endif
