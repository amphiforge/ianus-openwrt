#ifndef IANUS_AWG_PROFILE_VNEXT_H
#define IANUS_AWG_PROFILE_VNEXT_H

#include "ianus_registry_metadata_vnext.h"

#define IANUS_AWG_PROFILE_LIMIT IANUS_METADATA_ORIGINAL_LIMIT

enum ianus_awg_profile_result {
    IANUS_AWG_PROFILE_OK,
    IANUS_AWG_PROFILE_INVALID,
    IANUS_AWG_PROFILE_UNSAFE,
    IANUS_AWG_PROFILE_CAPACITY,
};

enum ianus_awg_network_field {
    IANUS_AWG_NETWORK_ADDRESS,
    IANUS_AWG_NETWORK_DNS,
    IANUS_AWG_NETWORK_MTU,
    IANUS_AWG_NETWORK_ENDPOINT,
};

/* The platform receives only the selected values and may reject its own
 * unsupported network use. The normal AWG provider still sees Endpoint. */
typedef bool (*ianus_awg_network_visitor)(void *context, enum ianus_awg_network_field field,
    const uint8_t *bytes, size_t length);

enum ianus_awg_profile_result ianus_awg_profile_visit_network(const uint8_t *original, size_t size,
    ianus_awg_network_visitor visitor, void *context);

/* Check bounded .conf framing and ownership rules without a native apply.
 * The original, native scratch and native_size occupy disjoint ranges. The
 * original is immutable; keep its exact bytes in the durable store. Native
 * scratch contains sensitive data and may change on refusal. native_size is
 * written only on success. Native syntax and values remain the responsibility
 * of pinned awg setconf. Platform Address, MTU and DNS remain in the original.
 */
enum ianus_awg_profile_result ianus_awg_profile_prepare(const uint8_t *original, size_t size,
                                                        uint8_t *native, size_t native_capacity,
                                                        size_t *native_size);

#endif
