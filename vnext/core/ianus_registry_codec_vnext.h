#ifndef IANUS_REGISTRY_CODEC_VNEXT_H
#define IANUS_REGISTRY_CODEC_VNEXT_H

#include "ianus_registry_metadata_vnext.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_REGISTRY_JSON_LIMIT 131072u
#define IANUS_REGISTRY_DNS_LIMIT 256u
#define IANUS_REGISTRY_DNS_NAME_LIMIT 253u
#define IANUS_REGISTRY_RULE_LIMIT 256u

struct ianus_registry_dns_suffix {
    uint8_t length;
    char bytes[IANUS_REGISTRY_DNS_NAME_LIMIT];
};

struct ianus_registry_dns {
    uint64_t revision;
    size_t count;
    struct ianus_registry_dns_suffix suffixes[IANUS_REGISTRY_DNS_LIMIT];
};

enum ianus_registry_route {
    IANUS_REGISTRY_ROUTE_DIRECT,
    IANUS_REGISTRY_ROUTE_AWG,
};

struct ianus_registry_rule {
    uint32_t network;
    uint8_t prefix;
    enum ianus_registry_route route;
};

struct ianus_registry_overrides {
    uint64_t revision;
    size_t count;
    struct ianus_registry_rule rules[IANUS_REGISTRY_RULE_LIMIT];
};

/* IPv4 network values store the first decimal octet in the high eight bits.
 * DNS suffix bytes use explicit lengths. The persisted routing mode is split.
 */
struct ianus_registry_state {
    struct ianus_metadata_model metadata;
    struct ianus_registry_dns dns;
    struct ianus_registry_overrides overrides;
};

enum ianus_registry_codec_result {
    IANUS_REGISTRY_CODEC_OK,
    IANUS_REGISTRY_CODEC_INVALID,
    IANUS_REGISTRY_CODEC_INTEGRITY,
    IANUS_REGISTRY_CODEC_CAPACITY,
    IANUS_REGISTRY_CODEC_BUFFER,
    IANUS_REGISTRY_CODEC_PROVIDER,
    /* The pinned JSON loader reports syntax for some allocation failures. */
    IANUS_REGISTRY_CODEC_PARSE,
};

bool ianus_registry_validate(const struct ianus_registry_state *state);
bool ianus_registry_dns_validate(const struct ianus_registry_dns *dns);
bool ianus_registry_overrides_validate(const struct ianus_registry_overrides *overrides);

/* Decode a canonical IPv4 network/prefix literal. Outputs change on success. */
bool ianus_registry_parse_cidr(const char *bytes, size_t length,
                               uint32_t *network, uint8_t *prefix);

/* Each call requires pairwise disjoint buffers, including the full byte span
 * provided by the caller. Encode sets size only on success and writes exact
 * JSON bytes without a terminator. Discard output bytes on any encode error.
 * Decode publishes out only on success. Scratch may change after validation
 * of the buffer arguments.
 */
enum ianus_registry_codec_result ianus_registry_encode(
    const struct ianus_registry_state *state, uint8_t *bytes, size_t capacity, size_t *size);
enum ianus_registry_codec_result ianus_registry_decode(
    const uint8_t *bytes, size_t size, struct ianus_registry_state *out,
    struct ianus_registry_state *scratch);
#endif
