#ifndef IANUS_IPV4_POLICY_VNEXT_H
#define IANUS_IPV4_POLICY_VNEXT_H

#include "ianus_registry_codec_vnext.h"
#include "ianus_ru_vnext.h"
#include "ianus_wan_vnext.h"

enum ianus_ipv4_mode_vnext {
    IANUS_IPV4_MODE_UNCONFIRMED,
    IANUS_IPV4_MODE_OFF,
    IANUS_IPV4_MODE_CONFIG_INVALID,
    IANUS_IPV4_MODE_DATASET_UNAVAILABLE,
    IANUS_IPV4_MODE_NO_WORKING_PROFILE,
    IANUS_IPV4_MODE_WAN_RECOVERY,
    IANUS_IPV4_MODE_SPLIT,
};

enum ianus_ipv4_tunnel_vnext {
    IANUS_IPV4_TUNNEL_UNCONFIRMED,
    IANUS_IPV4_TUNNEL_INITIAL_SELECTION,
    IANUS_IPV4_TUNNEL_WORKING,
    IANUS_IPV4_TUNNEL_LOSS_RECOVERY,
    IANUS_IPV4_TUNNEL_EXHAUSTED,
};

enum ianus_ipv4_input_vnext {
    IANUS_IPV4_INPUT_UNCONFIRMED,
    IANUS_IPV4_INPUT_REFUSED,
    IANUS_IPV4_INPUT_CONFIRMED,
};

/* Roles carry separate native provenance. A destination IP cannot establish
 * that a packet belongs to the WAN DNS or AWG transport role. */
enum ianus_ipv4_role_vnext {
    IANUS_IPV4_ROLE_CLIENT,
    IANUS_IPV4_ROLE_LOCAL,
    IANUS_IPV4_ROLE_WAN_DNS,
    IANUS_IPV4_ROLE_AWG_DNS,
    IANUS_IPV4_ROLE_ENDPOINT,
};

enum ianus_ipv4_path_vnext {
    IANUS_IPV4_PATH_UNCONFIRMED,
    IANUS_IPV4_PATH_LOCAL,
    IANUS_IPV4_PATH_DIRECT,
    IANUS_IPV4_PATH_AWG,
};

/* Determine the desired policy. The result is not a native apply receipt. */
enum ianus_ipv4_mode_vnext ianus_ipv4_mode_vnext_select(enum ianus_ipv4_input_vnext registry,
    bool enabled, enum ianus_ipv4_input_vnext dataset, enum ianus_wan_phase_vnext wan,
    enum ianus_ipv4_tunnel_vnext tunnel);

/* For split, overrides must come from the validated registry and dataset must
 * be the verified full bundled artifact. Addresses are in numeric IPv4 order. */
enum ianus_ipv4_path_vnext ianus_ipv4_path_vnext_select(enum ianus_ipv4_mode_vnext mode,
    enum ianus_ipv4_role_vnext role, const struct ianus_registry_overrides *overrides,
    const struct ianus_ru_vnext *dataset, uint32_t destination);

const char *ianus_ipv4_mode_vnext_name(enum ianus_ipv4_mode_vnext mode);

#endif
