#include "ianus_executor_native_checkpoint_vnext.h"

#include <limits.h>
#include <mbedtls/sha256.h>
#include <string.h>

static const uint8_t tag[] = {'I', 'N', 'C', 'P', 0, 0, 0, 1};

struct wire {
    uint8_t *output;
    const uint8_t *input;
    size_t offset, size;
};

static bool bytes(struct wire *wire, void *value, size_t size)
{
    if (size > wire->size - wire->offset) return false;
    if (wire->input) memcpy(value, wire->input + wire->offset, size);
    else memcpy(wire->output + wire->offset, value, size);
    wire->offset += size;
    return true;
}

static bool scalar(struct wire *wire, uint64_t *value, uint64_t max)
{
    uint8_t raw[8];
    if (!wire->input) {
        for (size_t i = 0; i < sizeof(raw); ++i)
            raw[i] = (uint8_t)(*value >> (8u * (sizeof(raw) - 1u - i)));
    }
    if (!bytes(wire, raw, sizeof(raw))) return false;
    if (wire->input) {
        *value = 0u;
        for (size_t i = 0; i < sizeof(raw); ++i) *value = (*value << 8u) | raw[i];
    }
    return *value <= max;
}

#define U64(field) do { if (!scalar(wire, &(field), UINT64_MAX)) return false; } while (0)
#define NARROW(field, type, max) do { \
        uint64_t value = (field); \
        if (!scalar(wire, &value, (max))) return false; \
        (field) = (type)value; \
    } while (0)
#define U32(field) NARROW(field, uint32_t, UINT32_MAX)

static bool tuple(struct wire *wire, struct ianus_ipv4_runtime_target *target)
{
    U32(target->address);
    NARROW(target->port, uint16_t, UINT16_MAX);
    return true;
}

static bool transfer(struct wire *wire, struct ianus_executor_native_checkpoint_vnext *record)
{
    uint8_t header[sizeof(tag)];
    memcpy(header, tag, sizeof(tag));
    if (!bytes(wire, header, sizeof(header)) || memcmp(header, tag, sizeof(tag))) return false;
    U64(record->lease.number);
    U64(record->lease.original.high);
    U64(record->lease.original.low);
    U64(record->lease.namespace_device);
    U64(record->lease.namespace_inode);
    U64(record->profile.id.high);
    U64(record->profile.id.low);
    U64(record->profile.revision);
    U64(record->registry_generation);
    U64(record->plan_generation);
    if (!bytes(wire, record->registry_sha, sizeof(record->registry_sha)) ||
        !bytes(wire, record->ip_sha, sizeof(record->ip_sha)) ||
        !bytes(wire, record->nft_sha, sizeof(record->nft_sha)) ||
        !bytes(wire, record->dns_sha, sizeof(record->dns_sha))) return false;
    U64(record->nft_table);
    for (size_t i = 0; i < IANUS_IPV4_NFT_CHAIN_LIMIT; ++i) {
        struct ianus_ipv4_nft_chain_receipt *chain = &record->chains[i];
        U64(chain->handle);
        NARROW(chain->rule_count, size_t, IANUS_IPV4_NFT_RULE_LIMIT);
        if (!bytes(wire, chain->semantics, sizeof(chain->semantics))) return false;
        for (size_t j = 0; j < chain->rule_count; ++j) U64(chain->rule_handles[j]);
    }
    U64(record->fw_table);
    U64(record->fw_set);
    U64(record->fw_forward);
    U64(record->fw_nat);
    U32(record->lan_ifindex);
    U32(record->wan_ifindex);
    U32(record->awg_ifindex);
    U32(record->awg_group);
    U32(record->lan_source);
    U32(record->wan_source);
    U32(record->wan_gateway);
    U32(record->awg_source);
    U32(record->dns_listener);
    NARROW(record->lan_prefix, uint8_t, 32u);
    NARROW(record->wan_prefix, uint8_t, 32u);
    if (!tuple(wire, &record->endpoint)) return false;
    NARROW(record->health_count, size_t, 2u);
    for (size_t i = 0; i < record->health_count; ++i)
        if (!tuple(wire, &record->health[i])) return false;
    U32(record->jail_pid);
    U32(record->master_pid);
    U64(record->jail_birth);
    U64(record->master_birth);
    return true;
}

#undef U64
#undef NARROW
#undef U32

static bool nonzero(const uint8_t *bytes, size_t size)
{
    for (size_t i = 0; i < size; ++i)
        if (bytes[i]) return true;
    return false;
}

static bool same_id(struct ianus_metadata_id a, struct ianus_metadata_id b)
{
    return a.high == b.high && a.low == b.low;
}

static bool valid(const struct ianus_executor_native_checkpoint_vnext *record)
{
    const struct ianus_metadata_id zero = {0};
    if (!record->lease.number || !record->lease.namespace_inode || same_id(record->lease.original, zero) ||
        same_id(record->profile.id, zero) || !record->profile.revision || !record->registry_generation ||
        !record->plan_generation ||
        !nonzero(record->registry_sha, sizeof(record->registry_sha)) ||
        !nonzero(record->ip_sha, sizeof(record->ip_sha)) || !nonzero(record->nft_sha, sizeof(record->nft_sha)) ||
        !nonzero(record->dns_sha, sizeof(record->dns_sha)) || !record->nft_table ||
        !record->fw_table || !record->fw_set || !record->fw_forward || !record->fw_nat ||
        !record->lan_ifindex || !record->wan_ifindex || !record->awg_ifindex || !record->awg_group ||
        record->lan_ifindex == record->wan_ifindex || record->lan_ifindex == record->awg_ifindex ||
        record->wan_ifindex == record->awg_ifindex || !record->lan_source || !record->wan_source ||
        !record->awg_source || !record->dns_listener || record->lan_prefix > 32u || record->wan_prefix > 32u ||
        !record->endpoint.address || !record->endpoint.port || record->health_count > 2u ||
        record->jail_pid <= 1u || record->jail_pid > INT_MAX || record->master_pid <= 1u ||
        record->master_pid > INT_MAX || record->jail_pid == record->master_pid ||
        !record->jail_birth || !record->master_birth) return false;
    for (size_t i = 0; i < record->health_count; ++i)
        if (!record->health[i].address || record->health[i].port != 443u) return false;
    uint64_t seen[IANUS_IPV4_NFT_RULE_LIMIT + IANUS_IPV4_NFT_CHAIN_LIMIT];
    size_t count = 0;
    for (size_t i = 0; i < IANUS_IPV4_NFT_CHAIN_LIMIT; ++i) {
        const struct ianus_ipv4_nft_chain_receipt *chain = &record->chains[i];
        if (!chain->rule_count || chain->rule_count > IANUS_IPV4_NFT_RULE_LIMIT ||
            chain->rule_count >= sizeof(seen) / sizeof(seen[0]) - count ||
            !nonzero(chain->semantics, sizeof(chain->semantics))) return false;
        for (size_t j = 0; j <= chain->rule_count; ++j) {
            const uint64_t handle = j ? chain->rule_handles[j - 1u] : chain->handle;
            if (!handle) return false;
            for (size_t k = 0; k < count; ++k)
                if (handle == seen[k]) return false;
            seen[count++] = handle;
        }
    }
    return true;
}

bool ianus_executor_native_checkpoint_vnext_decode(const uint8_t *payload, size_t size,
    struct ianus_executor_native_checkpoint_vnext *out)
{
    if (!payload || !out || !size || size > IANUS_EXECUTOR_NATIVE_CHECKPOINT_LIMIT) return false;
    struct ianus_executor_native_checkpoint_vnext record = {0};
    struct wire wire = {.input = payload, .size = size};
    if (!transfer(&wire, &record) || wire.offset != size || !valid(&record)) return false;
    *out = record;
    return true;
}

static bool digest(const char *text, size_t size, uint8_t *hash)
{
    return size && mbedtls_sha256((const uint8_t *)text, size, hash, 0) == 0;
}

static bool same_awg(const struct ianus_awg_instance *a, const struct ianus_awg_instance *b)
{
    return a->namespace_device == b->namespace_device && a->namespace_inode == b->namespace_inode &&
        a->group == b->group && a->ifindex == b->ifindex && !a->pending_child && !b->pending_child &&
        !memcmp(a->name, b->name, sizeof(a->name)) &&
        a->public_peer[0] && !memcmp(a->public_peer, b->public_peer, sizeof(a->public_peer));
}

static bool same_suffixes(const struct ianus_registry_dns *a, const struct ianus_registry_dns *b)
{
    if (!a || a->revision != b->revision || a->count != b->count) return false;
    for (size_t i = 0; i < a->count; ++i) {
        const struct ianus_registry_dns_suffix *left = &a->suffixes[i], *right = &b->suffixes[i];
        if (left->length != right->length || memcmp(left->bytes, right->bytes, right->length))
            return false;
    }
    return true;
}

static bool evidence_shape(const struct ianus_executor_native_checkpoint_evidence_vnext *evidence)
{
    return evidence && evidence->settings && evidence->registry && evidence->registry->present &&
        evidence->live_lease && evidence->awg && evidence->lan && evidence->wan && evidence->dns &&
        evidence->dns->mode == IANUS_DNS_RUNTIME_GUARDED && evidence->settings->metadata.vpn_enabled &&
        evidence->wan->sample == IANUS_WAN_SAMPLE_UP && evidence->wan->dns_confirmed &&
        memchr(evidence->lan->name, 0, sizeof(evidence->lan->name)) &&
        memchr(evidence->wan->device, 0, sizeof(evidence->wan->device)) &&
        memchr(evidence->awg->name, 0, sizeof(evidence->awg->name)) &&
        ianus_registry_validate(evidence->settings) &&
        same_suffixes(evidence->dns->wan_suffixes, &evidence->settings->dns);
}

static bool evidence_matches(const struct ianus_executor_native_checkpoint_vnext *record,
    const struct ianus_executor_native_checkpoint_evidence_vnext *evidence)
{
    const struct ianus_awg_lease *lease = evidence->live_lease;
    const struct ianus_awg_instance *awg = evidence->awg;
    if (evidence->settings->metadata.generation != record->registry_generation ||
        memcmp(evidence->registry->sha256, record->registry_sha, sizeof(record->registry_sha)) ||
        lease->number != record->lease.number || !same_id(lease->original, record->lease.original) ||
        lease->namespace_device != record->lease.namespace_device || lease->namespace_inode != record->lease.namespace_inode ||
        awg->namespace_device != lease->namespace_device || awg->namespace_inode != lease->namespace_inode ||
        awg->ifindex != record->awg_ifindex || awg->group != record->awg_group || awg->pending_child ||
        evidence->lan->ifindex != record->lan_ifindex || evidence->lan->source != record->lan_source ||
        evidence->lan->prefix != record->lan_prefix ||
        evidence->wan->ifindex != record->wan_ifindex || evidence->wan->source_address != record->wan_source ||
        evidence->wan->gateway != record->wan_gateway || evidence->wan->source_prefix != record->wan_prefix ||
        evidence->dns->local_listener != record->dns_listener ||
        !evidence->dns->awg_device || !evidence->dns->wan_device ||
        strcmp(evidence->dns->awg_device, awg->name) || strcmp(evidence->dns->wan_device, evidence->wan->device) ||
        evidence->dns->awg_source != record->awg_source || evidence->dns->wan_source != record->wan_source ||
        !same_id(evidence->profile.id, record->profile.id) || evidence->profile.revision != record->profile.revision)
        return false;
    const struct ianus_metadata_model *metadata = &evidence->settings->metadata;
    for (size_t i = 0; i < metadata->count; ++i) {
        const struct ianus_metadata_profile *profile = &metadata->profiles[i];
        if (same_id(profile->id, record->profile.id))
            return profile->revision == record->profile.revision && same_id(profile->content.object, lease->original);
    }
    return false;
}

static bool render_plan(const struct ianus_executor_native_checkpoint_vnext *record,
    const struct ianus_executor_native_checkpoint_evidence_vnext *evidence, char *scratch, size_t capacity,
    struct ianus_ipv4_runtime_plan *plan, uint8_t *dns_hash)
{
    struct ianus_dns_runtime_roles roles;
    size_t size;
    if (!ianus_dns_runtime_render(evidence->dns, scratch, capacity, &size, &roles) ||
        !digest(scratch, size, dns_hash)) return false;
    struct ianus_ipv4_runtime_request request = {
        .namespace_device = record->lease.namespace_device, .namespace_inode = record->lease.namespace_inode,
        .generation = record->plan_generation, .mode = IANUS_IPV4_MODE_SPLIT, .lan = *evidence->lan,
        .wan = *evidence->wan, .awg = *evidence->awg, .awg_source = record->awg_source,
        .endpoint = record->endpoint, .health_count = record->health_count, .dns = roles,
        .overrides = &evidence->settings->overrides, .ru_confirmed = true,
    };
    memcpy(request.health, record->health, sizeof(request.health));
    return ianus_ipv4_runtime_plan(&request, plan);
}

static bool plan_matches(const struct ianus_executor_native_checkpoint_vnext *record,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity)
{
    uint8_t hash[IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST];
    size_t size;
    return ianus_ipv4_runtime_render_ip(plan, scratch, capacity, &size) && digest(scratch, size, hash) &&
        !memcmp(hash, record->ip_sha, sizeof(hash)) &&
        ianus_ipv4_runtime_render_nft(plan, scratch, capacity, &size) && digest(scratch, size, hash) &&
        !memcmp(hash, record->nft_sha, sizeof(hash));
}

bool ianus_executor_native_checkpoint_vnext_rebuild(
    const struct ianus_executor_native_checkpoint_vnext *record,
    const struct ianus_executor_native_checkpoint_evidence_vnext *evidence,
    char *scratch, size_t capacity, struct ianus_network_activation *out, struct ianus_fw4_lease *forwarding)
{
    if (!record || !out || !forwarding || !scratch || !evidence_shape(evidence) || !valid(record) ||
        !evidence_matches(record, evidence)) return false;
    struct ianus_network_activation network = {
        .stage = IANUS_NETWORK_STAGE_ACTIVE, .result = IANUS_NETWORK_ACTIVATION_ACTIVE, .started = true,
        .awg = *evidence->awg, .dns_instance = "ianus", .dns_listener = record->dns_listener,
        .dns = {.stage = IANUS_DNS_STAGE_COMPLETE, .jail_pid = (int)record->jail_pid,
            .master_pid = (int)record->master_pid, .jail_start = record->jail_birth, .master_start = record->master_birth},
        .ip = {.outer_dispatched = true, .outer_confirmed = true, .ip_dispatched = true, .ip_confirmed = true,
            .nft_dispatched = true, .nft_acknowledged = true},
        .nft = {.namespace_device = record->lease.namespace_device, .namespace_inode = record->lease.namespace_inode,
            .generation = record->plan_generation, .table_handle = record->nft_table,
            .acquired = true},
    };
    uint8_t dns_hash[IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST];
    if (!render_plan(record, evidence, scratch, capacity, &network.ip.plan, dns_hash) ||
        memcmp(dns_hash, record->dns_sha, sizeof(dns_hash)) ||
        !plan_matches(record, &network.ip.plan, scratch, capacity)) return false;
    memcpy(network.nft.plan_sha, record->nft_sha, sizeof(network.nft.plan_sha));
    memcpy(network.nft.chains, record->chains, sizeof(network.nft.chains));
    struct ianus_fw4_lease fw = {
        .namespace_device = record->lease.namespace_device, .namespace_inode = record->lease.namespace_inode,
        .table_handle = record->fw_table, .set_handle = record->fw_set,
        .forward_handle = record->fw_forward, .nat_handle = record->fw_nat,
        .lan_ifindex = record->lan_ifindex, .wan_ifindex = record->wan_ifindex, .awg_ifindex = record->awg_ifindex,
        .prepared = true, .insert_dispatched = true,
    };
    memcpy(fw.lan, evidence->lan->name, strlen(evidence->lan->name) + 1u);
    memcpy(fw.wan, evidence->wan->device, strlen(evidence->wan->device) + 1u);
    memcpy(fw.awg, evidence->awg->name, strlen(evidence->awg->name) + 1u);
    *out = network;
    *forwarding = fw;
    return true;
}

static bool settled(const struct ianus_network_activation *network, const struct ianus_fw4_lease *forwarding)
{
    const struct ianus_ipv4_effect *ip = &network->ip;
    const struct ianus_ipv4_nft_owner *nft = &network->nft;
    const struct ianus_dns_runtime *dns = &network->dns;
    return network->started && !network->off_started && !network->abandon_started && !network->staged_nft_plan &&
        network->stage == IANUS_NETWORK_STAGE_ACTIVE && network->result == IANUS_NETWORK_ACTIVATION_ACTIVE &&
        ip->plan.request.mode == IANUS_IPV4_MODE_SPLIT && ip->plan.request.ru_confirmed &&
        ip->outer_dispatched && ip->outer_confirmed && ip->ip_dispatched && ip->ip_confirmed &&
        ip->nft_dispatched && ip->nft_acknowledged && !ip->pending_child && !ip->unresolved &&
        !ip->ip_retire_dispatched && !ip->ip_retired && !ip->wan_dns_dispatched && !ip->health_dispatched &&
        !ip->health_child_reaped && !ip->pending_health_count &&
        nft->acquired && !nft->recovery && !nft->health_guard.count &&
        !nft->pending_child && !nft->delete_dispatched && !nft->retired && !nft->replace_dispatched &&
        dns->stage == IANUS_DNS_STAGE_COMPLETE && !dns->pending_child && !dns->unresolved_effect &&
        dns->jail_pid > 1 && dns->master_pid > 1 &&
        !memcmp(network->dns_instance, "ianus", sizeof("ianus")) &&
        forwarding->prepared && forwarding->insert_dispatched && !forwarding->delete_dispatched &&
        !forwarding->retired && !forwarding->pending_child && !forwarding->pending_lock;
}

bool ianus_executor_native_checkpoint_vnext_capture(
    const struct ianus_executor_native_checkpoint_evidence_vnext *evidence,
    const struct ianus_network_activation *network, const struct ianus_fw4_lease *forwarding,
    char *scratch, size_t scratch_capacity, uint8_t *payload, size_t capacity, size_t *size)
{
    if (!network || !forwarding || !scratch || !payload || !capacity || !size || !evidence_shape(evidence) ||
        !settled(network, forwarding)) return false;

    const struct ianus_ipv4_runtime_plan *plan = &network->ip.plan;
    const struct ianus_ipv4_runtime_request *request = &plan->request;
    const struct ianus_ipv4_nft_owner *nft = &network->nft;
    const struct ianus_awg_lease *lease = evidence->live_lease;
    if (!same_awg(&network->awg, evidence->awg) || !same_awg(&request->awg, evidence->awg) ||
        request->namespace_device != lease->namespace_device || request->namespace_inode != lease->namespace_inode ||
        nft->namespace_device != lease->namespace_device || nft->namespace_inode != lease->namespace_inode ||
        forwarding->namespace_device != lease->namespace_device || forwarding->namespace_inode != lease->namespace_inode ||
        forwarding->lan_ifindex != request->lan.ifindex || forwarding->wan_ifindex != request->wan.ifindex ||
        forwarding->awg_ifindex != request->awg.ifindex || nft->generation != request->generation ||
        !memchr(request->lan.name, 0, sizeof(request->lan.name)) ||
        !memchr(request->wan.device, 0, sizeof(request->wan.device)) ||
        strncmp(forwarding->lan, request->lan.name, sizeof(forwarding->lan)) ||
        strncmp(forwarding->wan, request->wan.device, sizeof(forwarding->wan)) ||
        strncmp(forwarding->awg, request->awg.name, sizeof(forwarding->awg))) return false;

    struct ianus_executor_native_checkpoint_vnext record = {
        .lease = *lease, .profile = evidence->profile, .registry_generation = evidence->settings->metadata.generation,
        .plan_generation = request->generation, .nft_table = nft->table_handle,
        .fw_table = forwarding->table_handle, .fw_set = forwarding->set_handle,
        .fw_forward = forwarding->forward_handle, .fw_nat = forwarding->nat_handle,
        .lan_ifindex = request->lan.ifindex, .wan_ifindex = request->wan.ifindex,
        .awg_ifindex = request->awg.ifindex, .awg_group = request->awg.group,
        .lan_source = request->lan.source, .wan_source = request->wan.source_address,
        .wan_gateway = request->wan.gateway, .awg_source = request->awg_source,
        .dns_listener = network->dns_listener, .lan_prefix = request->lan.prefix,
        .wan_prefix = request->wan.source_prefix, .endpoint = request->endpoint, .health_count = request->health_count,
        .jail_pid = (uint32_t)network->dns.jail_pid, .master_pid = (uint32_t)network->dns.master_pid,
        .jail_birth = network->dns.jail_start, .master_birth = network->dns.master_start,
    };
    memcpy(record.health, request->health, sizeof(record.health));
    memcpy(record.chains, nft->chains, sizeof(record.chains));
    memcpy(record.registry_sha, evidence->registry->sha256, sizeof(record.registry_sha));
    memcpy(record.nft_sha, nft->plan_sha, sizeof(record.nft_sha));

    size_t rendered;
    if (!evidence_matches(&record, evidence) ||
        !ianus_ipv4_runtime_render_ip(plan, scratch, scratch_capacity, &rendered) ||
        !digest(scratch, rendered, record.ip_sha)) return false;

    struct ianus_ipv4_runtime_plan rebuilt;
    if (record.health_count > 2u || !render_plan(&record, evidence, scratch, scratch_capacity, &rebuilt, record.dns_sha) ||
        !valid(&record) || !plan_matches(&record, &rebuilt, scratch, scratch_capacity)) return false;

    struct wire wire = {.output = payload,
        .size = capacity < IANUS_EXECUTOR_NATIVE_CHECKPOINT_LIMIT ? capacity : IANUS_EXECUTOR_NATIVE_CHECKPOINT_LIMIT};
    if (!transfer(&wire, &record)) return false;
    *size = wire.offset;
    return true;
}
