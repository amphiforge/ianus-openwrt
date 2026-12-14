#include "ianus_ipv4_policy_vnext.h"

enum ianus_ipv4_mode_vnext ianus_ipv4_mode_vnext_select(enum ianus_ipv4_input_vnext registry,
    bool enabled, enum ianus_ipv4_input_vnext dataset, enum ianus_wan_phase_vnext wan,
    enum ianus_ipv4_tunnel_vnext tunnel)
{
    if (registry == IANUS_IPV4_INPUT_REFUSED) return IANUS_IPV4_MODE_CONFIG_INVALID;
    if (registry != IANUS_IPV4_INPUT_CONFIRMED) return IANUS_IPV4_MODE_UNCONFIRMED;
    if (!enabled) return IANUS_IPV4_MODE_OFF;
    if (wan != IANUS_WAN_PHASE_UP && wan != IANUS_WAN_PHASE_DEGRADED && wan != IANUS_WAN_PHASE_RECOVERING)
        return IANUS_IPV4_MODE_UNCONFIRMED;
    if (dataset == IANUS_IPV4_INPUT_REFUSED) return IANUS_IPV4_MODE_DATASET_UNAVAILABLE;
    if (dataset != IANUS_IPV4_INPUT_CONFIRMED) return IANUS_IPV4_MODE_UNCONFIRMED;
    if (wan == IANUS_WAN_PHASE_RECOVERING) return IANUS_IPV4_MODE_WAN_RECOVERY;

    switch (tunnel) {
    case IANUS_IPV4_TUNNEL_WORKING: return IANUS_IPV4_MODE_SPLIT;
    case IANUS_IPV4_TUNNEL_INITIAL_SELECTION:
    case IANUS_IPV4_TUNNEL_EXHAUSTED: return IANUS_IPV4_MODE_NO_WORKING_PROFILE;
    case IANUS_IPV4_TUNNEL_LOSS_RECOVERY:
    case IANUS_IPV4_TUNNEL_UNCONFIRMED: return IANUS_IPV4_MODE_UNCONFIRMED;
    }
    return IANUS_IPV4_MODE_UNCONFIRMED;
}

static enum ianus_ipv4_path_vnext split_path(const struct ianus_registry_overrides *overrides,
    const struct ianus_ru_vnext *dataset, uint32_t destination)
{
    if (!overrides || overrides->count > IANUS_REGISTRY_RULE_LIMIT) return IANUS_IPV4_PATH_UNCONFIRMED;
    const enum ianus_ru_vnext_class membership = ianus_ru_vnext_classify(dataset, destination);
    if (membership == IANUS_RU_VNEXT_UNAVAILABLE) return IANUS_IPV4_PATH_UNCONFIRMED;

    const struct ianus_registry_rule *best = NULL;
    for (size_t i = 0u; i < overrides->count; ++i) {
        const struct ianus_registry_rule *rule = &overrides->rules[i];
        if (rule->prefix > 32u ||
            (rule->route != IANUS_REGISTRY_ROUTE_AWG && rule->route != IANUS_REGISTRY_ROUTE_DIRECT))
            return IANUS_IPV4_PATH_UNCONFIRMED;
        const uint32_t mask = rule->prefix == 0u ? 0u : UINT32_MAX << (32u - rule->prefix);
        if ((destination & mask) != rule->network) continue;
        if (!best || rule->prefix > best->prefix) best = rule;
        else if (rule->prefix == best->prefix && rule->route != best->route)
            return IANUS_IPV4_PATH_UNCONFIRMED;
    }
    if (best) return best->route == IANUS_REGISTRY_ROUTE_DIRECT ? IANUS_IPV4_PATH_DIRECT : IANUS_IPV4_PATH_AWG;
    return membership == IANUS_RU_VNEXT_RU ? IANUS_IPV4_PATH_DIRECT : IANUS_IPV4_PATH_AWG;
}

enum ianus_ipv4_path_vnext ianus_ipv4_path_vnext_select(enum ianus_ipv4_mode_vnext mode,
    enum ianus_ipv4_role_vnext role, const struct ianus_registry_overrides *overrides,
    const struct ianus_ru_vnext *dataset, uint32_t destination)
{
    switch (role) {
    case IANUS_IPV4_ROLE_LOCAL: return IANUS_IPV4_PATH_LOCAL;
    case IANUS_IPV4_ROLE_ENDPOINT:
    case IANUS_IPV4_ROLE_WAN_DNS: return IANUS_IPV4_PATH_DIRECT;
    case IANUS_IPV4_ROLE_AWG_DNS:
        return mode == IANUS_IPV4_MODE_SPLIT ? IANUS_IPV4_PATH_AWG : IANUS_IPV4_PATH_UNCONFIRMED;
    case IANUS_IPV4_ROLE_CLIENT: break;
    default: return IANUS_IPV4_PATH_UNCONFIRMED;
    }

    switch (mode) {
    case IANUS_IPV4_MODE_SPLIT: return split_path(overrides, dataset, destination);
    case IANUS_IPV4_MODE_OFF:
    case IANUS_IPV4_MODE_CONFIG_INVALID:
    case IANUS_IPV4_MODE_DATASET_UNAVAILABLE:
    case IANUS_IPV4_MODE_NO_WORKING_PROFILE:
    case IANUS_IPV4_MODE_WAN_RECOVERY: return IANUS_IPV4_PATH_DIRECT;
    case IANUS_IPV4_MODE_UNCONFIRMED: return IANUS_IPV4_PATH_UNCONFIRMED;
    }
    return IANUS_IPV4_PATH_UNCONFIRMED;
}

const char *ianus_ipv4_mode_vnext_name(enum ianus_ipv4_mode_vnext mode)
{
    switch (mode) {
    case IANUS_IPV4_MODE_UNCONFIRMED: return "unconfirmed";
    case IANUS_IPV4_MODE_OFF: return "off";
    case IANUS_IPV4_MODE_CONFIG_INVALID: return "configuration-invalid";
    case IANUS_IPV4_MODE_DATASET_UNAVAILABLE: return "dataset-unavailable";
    case IANUS_IPV4_MODE_NO_WORKING_PROFILE: return "no-working-profile";
    case IANUS_IPV4_MODE_WAN_RECOVERY: return "wan-recovery";
    case IANUS_IPV4_MODE_SPLIT: return "split";
    }
    return "unconfirmed";
}
