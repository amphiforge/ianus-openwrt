#define _POSIX_C_SOURCE 200809L

#include "ianus_network_activation_vnext.h"

#include <string.h>
#include <time.h>

struct activation_gate {
    struct ianus_network_activation *state;
    bool (*permit)(void *);
    void (*release)(void *);
    void *context;
    uint64_t deadline;
    bool require_health;
    enum ianus_network_activation_result refusal;
};

static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        (uint64_t)now.tv_sec > (UINT64_MAX - 999u) / 1000u) return 0u;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

static bool gate_permit(void *context)
{
    struct activation_gate *gate = context;
    gate->refusal = IANUS_NETWORK_ACTIVATION_REFUSED;
    if (!gate->permit(gate->context)) return false;
    const uint64_t now = monotonic_ms();
    if (now != 0u && now < gate->deadline) {
        if (!gate->require_health || ianus_awg_health_status(&gate->state->health, now).working) return true;
        gate->refusal = IANUS_NETWORK_ACTIVATION_HEALTH_UNCONFIRMED;
    } else {
        gate->refusal = now == 0u ? IANUS_NETWORK_ACTIVATION_UNKNOWN : IANUS_NETWORK_ACTIVATION_TIMEOUT;
    }
    gate->release(gate->context);
    return false;
}

static void gate_release(void *context)
{
    struct activation_gate *gate = context;
    gate->release(gate->context);
}

static bool same_link(const struct ianus_awg_instance *a, const struct ianus_awg_instance *b)
{
    return a->namespace_device == b->namespace_device && a->namespace_inode == b->namespace_inode &&
           a->group == b->group && memcmp(a->name, b->name, sizeof(a->name)) == 0;
}

static bool same_owner(const struct ianus_awg_instance *a, const struct ianus_awg_instance *b)
{
    return same_link(a, b) && a->ifindex == b->ifindex && !a->pending_child && !b->pending_child &&
           memcmp(a->public_peer, b->public_peer, sizeof(a->public_peer)) == 0;
}

static bool same_pool(const struct ianus_dns_runtime_pool *a, const struct ianus_dns_runtime_pool *b)
{
    return a->count <= IANUS_DNS_RUNTIME_POOL_LIMIT && a->count == b->count &&
           memcmp(a->addresses, b->addresses, a->count * sizeof(a->addresses[0])) == 0;
}

static bool wan_pool(const struct ianus_dns_runtime_pool *pool, const struct ianus_wan_readback_vnext *wan)
{
    return wan->dns_confirmed && wan->dns_count <= IANUS_WAN_DNS_LIMIT &&
           pool->count == wan->dns_count && memcmp(pool->addresses, wan->dns,
               wan->dns_count * sizeof(wan->dns[0])) == 0;
}

static size_t instance_size(const char *name)
{
    if (!name) return 0u;
    /* Stock adapter provisioning restricts this value to a UCI identifier. */
    for (size_t i = 0u; i <= 48u; ++i) {
        const char c = name[i];
        if (c == '\0') return i;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return 0u;
    }
    return 0u;
}

static bool canonical_plan(const struct ianus_ipv4_runtime_plan *in, struct ianus_ipv4_runtime_plan *out)
{
    struct ianus_ipv4_runtime_request request = in->request;
    request.overrides = &in->overrides;
    if (request.mode != IANUS_IPV4_MODE_SPLIT || !ianus_ipv4_runtime_plan(&request, out)) return false;
    const struct ianus_ipv4_runtime_census described = {
        .namespace_device = request.namespace_device, .namespace_inode = request.namespace_inode,
        .generation = request.generation, .complete = true, .route_count = in->route_count, .routes = in->routes,
        .rule_count = in->rule_count, .rules = in->rules,
    };
    return ianus_ipv4_runtime_check(out, &described) == IANUS_IPV4_RUNTIME_CENSUS_EXACT;
}

static bool start_shape(const struct ianus_network_activation_request *request,
    const struct ianus_ipv4_runtime_plan *plan, char *scratch, size_t capacity)
{
    const struct ianus_ipv4_runtime_request *native = &plan->request;
    const struct ianus_dns_runtime_policy *dns = request->guarded_dns;
    struct ianus_awg_instance reserved;
    if (native->generation != request->binding.evidence.attempt.intent_revision ||
        !same_owner(&native->awg, &request->binding.owner) ||
        !ianus_awg_runtime_reserve(request->binding.evidence.native_instance, &reserved) ||
        !same_link(&native->awg, &reserved) ||
        native->health_count == 0u || native->health_count > IANUS_AWG_HEALTH_ENDPOINTS ||
        !dns || dns->mode != IANUS_DNS_RUNTIME_GUARDED ||
        !dns->awg_device || strcmp(dns->awg_device, native->awg.name) != 0 ||
        !dns->wan_device || strcmp(dns->wan_device, native->wan.device) != 0 ||
        dns->awg_source != native->awg_source || dns->wan_source != native->wan.source_address) return false;
    size_t bound = 0u;
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        const struct ianus_awg_health_endpoint *endpoint = &request->endpoints[i];
        if (!endpoint->hostname || !endpoint->path || !endpoint->port) return false;
        if (!endpoint->address) continue;
        if (bound && endpoint->address == native->health[0].address && endpoint->port == native->health[0].port)
            continue;
        if (bound >= native->health_count || endpoint->address != native->health[bound].address ||
            endpoint->port != native->health[bound].port) return false;
        ++bound;
    }
    if (bound != native->health_count) return false;
    size_t size = 0u;
    struct ianus_dns_runtime_roles roles;
    return ianus_dns_runtime_render(dns, scratch, capacity, &size, &roles) &&
           same_pool(&roles.awg, &native->dns.awg) && same_pool(&roles.wan, &native->dns.wan) &&
           roles.awg_source == native->dns.awg_source && roles.wan_source == native->dns.wan_source &&
           (roles.wan.count == 0u || wan_pool(&roles.wan, &native->wan)) &&
           ianus_ipv4_runtime_render_nft(plan, scratch, capacity, &size) && size != 0u;
}

static enum ianus_network_activation_result finish(struct ianus_network_activation *state,
    enum ianus_network_activation_result result)
{
    state->result = result;
    return result;
}

static enum ianus_network_activation_result ip_result(const struct activation_gate *gate,
    enum ianus_ipv4_effect_result result)
{
    if (result == IANUS_IPV4_EFFECT_REFUSED) return gate->refusal;
    if (result == IANUS_IPV4_EFFECT_UNAVAILABLE) return IANUS_NETWORK_ACTIVATION_UNAVAILABLE;
    if (result == IANUS_IPV4_EFFECT_TIMEOUT) return IANUS_NETWORK_ACTIVATION_TIMEOUT;
    return IANUS_NETWORK_ACTIVATION_UNKNOWN;
}

static enum ianus_network_activation_result finish_ip(struct activation_gate *gate,
    enum ianus_ipv4_effect_result result)
{
    return finish(gate->state, ip_result(gate, result));
}

static enum ianus_network_activation_result finish_dns(struct activation_gate *gate,
    enum ianus_dns_runtime_result result)
{
    if (result == IANUS_DNS_RUNTIME_REFUSED) return finish(gate->state, gate->refusal);
    if (result == IANUS_DNS_RUNTIME_UNAVAILABLE) return finish(gate->state, IANUS_NETWORK_ACTIVATION_UNAVAILABLE);
    if (result == IANUS_DNS_RUNTIME_TIMEOUT) return finish(gate->state, IANUS_NETWORK_ACTIVATION_TIMEOUT);
    return finish(gate->state, IANUS_NETWORK_ACTIVATION_UNKNOWN);
}

static enum ianus_network_activation_result finish_awg(struct activation_gate *gate,
    enum ianus_awg_runtime_result result)
{
    if (result == IANUS_AWG_RUNTIME_REFUSED) return finish(gate->state, gate->refusal);
    if (result == IANUS_AWG_RUNTIME_UNAVAILABLE) return finish(gate->state, IANUS_NETWORK_ACTIVATION_UNAVAILABLE);
    if (result == IANUS_AWG_RUNTIME_TIMEOUT) return finish(gate->state, IANUS_NETWORK_ACTIVATION_TIMEOUT);
    return finish(gate->state, IANUS_NETWORK_ACTIVATION_UNKNOWN);
}

static enum ianus_network_activation_result finish_nft(struct activation_gate *gate,
    enum ianus_ipv4_nft_owner_result result)
{
    if (result == IANUS_IPV4_NFT_REFUSED) return finish(gate->state, gate->refusal);
    if (result == IANUS_IPV4_NFT_UNAVAILABLE) return finish(gate->state, IANUS_NETWORK_ACTIVATION_UNAVAILABLE);
    if (result == IANUS_IPV4_NFT_TIMEOUT) return finish(gate->state, IANUS_NETWORK_ACTIVATION_TIMEOUT);
    return finish(gate->state, IANUS_NETWORK_ACTIVATION_UNKNOWN);
}

static enum ianus_network_activation_result health_result(struct ianus_network_activation *state,
    const struct ianus_network_activation_request *request, uint64_t deadline)
{
    struct ianus_awg_health_ticket ticket;
    const uint64_t start = monotonic_ms();
    if (start == 0u) return IANUS_NETWORK_ACTIVATION_UNKNOWN;
    if (start >= deadline) return IANUS_NETWORK_ACTIVATION_TIMEOUT;
    if (!ianus_awg_health_begin(&state->health, start, deadline, &ticket) ||
        !ianus_awg_health_run(&ticket, request->endpoints, &state->round) ||
        !ianus_awg_health_complete(&state->health, &state->round)) return IANUS_NETWORK_ACTIVATION_UNKNOWN;
    const uint64_t now = monotonic_ms();
    if (now == 0u) return IANUS_NETWORK_ACTIVATION_UNKNOWN;
    if (now >= deadline) return IANUS_NETWORK_ACTIVATION_TIMEOUT;
    if (ianus_awg_health_status(&state->health, now).working) return IANUS_NETWORK_ACTIVATION_ACTIVE;
    if (state->round.handshake_sample_ms == 0u ||
        (request->require_known_failure && (state->round.endpoint[0] == IANUS_AWG_PROBE_UNKNOWN ||
                                        state->round.endpoint[1] == IANUS_AWG_PROBE_UNKNOWN)) ||
        (state->round.endpoint[0] == IANUS_AWG_PROBE_UNKNOWN && state->round.endpoint[1] == IANUS_AWG_PROBE_UNKNOWN))
        return IANUS_NETWORK_ACTIVATION_UNKNOWN;
    return IANUS_NETWORK_ACTIVATION_HEALTH_UNCONFIRMED;
}

enum ianus_network_activation_result ianus_network_activation_start(struct ianus_network_activation *state,
    const struct ianus_network_activation_request *request, char *scratch, size_t capacity,
    uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!state || state->started || !request || !request->plan ||
        request->direct_confirmed == request->recovery_confirmed ||
        !request->firewall_confirmed || !request->raise_awg ||
        !scratch || !permit || !release || deadline > UINT64_MAX - IANUS_AWG_HEALTH_CLEANUP_MS)
        return IANUS_NETWORK_ACTIVATION_REFUSED;
    struct activation_gate gate = { .state = state, .permit = permit, .release = release,
        .context = context, .deadline = deadline, .refusal = IANUS_NETWORK_ACTIVATION_REFUSED };
    struct ianus_ipv4_runtime_plan plan;
    const size_t name_size = instance_size(request->dns_instance);
    if (!name_size || !canonical_plan(request->plan, &plan) || !start_shape(request, &plan, scratch, capacity))
        return finish(state, IANUS_NETWORK_ACTIVATION_REFUSED);
    if (!gate_permit(&gate)) return finish(state, gate.refusal);
    gate_release(&gate);
    if (!ianus_awg_health_reset(&state->health, &request->binding, monotonic_ms(), request->baseline_marker))
        return finish(state, IANUS_NETWORK_ACTIVATION_REFUSED);
    memcpy(state->dns_instance, request->dns_instance, name_size + 1u);
    state->dns_listener = request->guarded_dns->local_listener;
    state->awg = request->binding.owner;
    state->started = true;
    state->stage = IANUS_NETWORK_STAGE_PREPARE_OUTER;
    enum ianus_ipv4_effect_result ip = ianus_ipv4_effect_prepare_outer(&state->ip, &plan, scratch, capacity, deadline,
        gate_permit, &gate, gate_release);
    if (ip != IANUS_IPV4_EFFECT_OUTER_PREPARED) return finish_ip(&gate, ip);

    state->stage = IANUS_NETWORK_STAGE_RAISE_AWG;
    const enum ianus_awg_runtime_result raised = request->raise_awg(&state->awg, deadline,
        gate_permit, &gate, gate_release);
    if (raised != IANUS_AWG_RUNTIME_APPLIED) return finish_awg(&gate, raised);
    if (!same_owner(&state->awg, &state->ip.plan.request.awg)) return finish(state, IANUS_NETWORK_ACTIVATION_UNKNOWN);

    state->stage = IANUS_NETWORK_STAGE_PREPARE_IP;
    ip = ianus_ipv4_effect_complete_ip(&state->ip, scratch, capacity, deadline, gate_permit, &gate, gate_release);
    if (ip != IANUS_IPV4_EFFECT_IP_PREPARED) return finish_ip(&gate, ip);

    state->stage = IANUS_NETWORK_STAGE_HEALTH;
    if (!gate_permit(&gate)) return finish(state, gate.refusal);
    gate_release(&gate);
    const enum ianus_network_activation_result healthy = health_result(state, request, deadline);
    if (healthy != IANUS_NETWORK_ACTIVATION_ACTIVE) return finish(state, healthy);
    gate.require_health = true;

    state->stage = IANUS_NETWORK_STAGE_GUARDED_DNS;
    const enum ianus_dns_runtime_result dns = ianus_dns_runtime_restart(&state->dns, state->dns_instance,
        request->guarded_dns, scratch, capacity, deadline, gate_permit, &gate, gate_release);
    if (dns != IANUS_DNS_RUNTIME_APPLIED) return finish_dns(&gate, dns);

    state->stage = IANUS_NETWORK_STAGE_COMMIT_NFT;
    ip = ianus_ipv4_effect_commit_nft(&state->ip, scratch, capacity, deadline, gate_permit, &gate, gate_release);
    if (ip != IANUS_IPV4_EFFECT_NFT_ACKNOWLEDGED) return finish_ip(&gate, ip);

    state->stage = IANUS_NETWORK_STAGE_ACQUIRE_NFT;
    const enum ianus_ipv4_nft_owner_result nft = ianus_ipv4_nft_owner_acquire(&state->nft, &state->ip,
        scratch, capacity, deadline);
    if (nft != IANUS_IPV4_NFT_ACQUIRED) return finish_nft(&gate, nft);
    if (ianus_ipv4_runtime_observe_ip(&state->ip.plan, deadline) != IANUS_IPV4_RUNTIME_CENSUS_EXACT)
        return finish(state, IANUS_NETWORK_ACTIVATION_UNKNOWN);
    if (!gate_permit(&gate)) return finish(state, gate.refusal);
    state->stage = IANUS_NETWORK_STAGE_ACTIVE;
    finish(state, IANUS_NETWORK_ACTIVATION_ACTIVE);
    gate_release(&gate);
    return IANUS_NETWORK_ACTIVATION_ACTIVE;
}

enum ianus_network_activation_result ianus_network_activation_abandon(struct ianus_network_activation *state,
    char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    if (!state || !state->started || state->abandon_started || state->off_started ||
        state->result == IANUS_NETWORK_ACTIVATION_IDLE || state->result == IANUS_NETWORK_ACTIVATION_ACTIVE ||
        state->stage < IANUS_NETWORK_STAGE_PREPARE_OUTER || state->stage > IANUS_NETWORK_STAGE_GUARDED_DNS ||
        state->dns.stage > IANUS_DNS_STAGE_DISPATCH || state->ip.nft_dispatched || state->nft.acquired ||
        !scratch || !permit || !release || deadline > UINT64_MAX - IANUS_AWG_HEALTH_CLEANUP_MS)
        return IANUS_NETWORK_ACTIVATION_REFUSED;
    if (state->ip.unresolved || state->ip.pending_child || state->dns.pending_child || state->nft.pending_child ||
        state->dns.unresolved_effect) return state->abandon_result = IANUS_NETWORK_ACTIVATION_UNKNOWN;
    if (!(state->ip.ip_dispatched ? state->ip.ip_confirmed : state->ip.outer_confirmed))
        return state->abandon_result = IANUS_NETWORK_ACTIVATION_REFUSED;
    if (!same_owner(&state->awg, &state->ip.plan.request.awg))
        return state->abandon_result = IANUS_NETWORK_ACTIVATION_UNKNOWN;
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS + 1u; ++i) {
        if (state->round.pending_child[i]) return state->abandon_result = IANUS_NETWORK_ACTIVATION_UNKNOWN;
    }

    struct activation_gate gate = { .state = state, .permit = permit, .release = release,
        .context = context, .deadline = deadline, .refusal = IANUS_NETWORK_ACTIVATION_REFUSED };
    state->abandon_started = true;
    if (!gate_permit(&gate)) return state->abandon_result = gate.refusal;
    gate_release(&gate);
    const enum ianus_awg_runtime_result awg = ianus_awg_runtime_inspect(&state->awg, deadline);
    if (awg != IANUS_AWG_RUNTIME_APPLIED)
        return state->abandon_result = awg == IANUS_AWG_RUNTIME_TIMEOUT ? IANUS_NETWORK_ACTIVATION_TIMEOUT :
            IANUS_NETWORK_ACTIVATION_UNKNOWN;

    const enum ianus_ipv4_effect_result ip = ianus_ipv4_effect_abandon_ip(&state->ip, scratch, capacity, deadline,
        gate_permit, &gate, gate_release);
    if (ip != IANUS_IPV4_EFFECT_IP_RETIRED || !state->ip.ip_retired)
        return state->abandon_result = ip_result(&gate, ip);
    if (!gate_permit(&gate)) return state->abandon_result = gate.refusal;
    state->abandon_result = IANUS_NETWORK_ACTIVATION_IP_ABANDONED;
    gate_release(&gate);
    return IANUS_NETWORK_ACTIVATION_IP_ABANDONED;
}

static enum ianus_network_activation_result withdraw_activation(struct ianus_network_activation *state,
    const char *dns_instance, const struct ianus_dns_runtime_policy *dns_policy, char *scratch, size_t capacity,
    uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *), bool outage)
{
    if (!state || state->result != IANUS_NETWORK_ACTIVATION_ACTIVE || state->off_started || !permit || !release ||
        state->nft.replace_dispatched ||
        deadline > UINT64_MAX - IANUS_AWG_HEALTH_CLEANUP_MS || !instance_size(dns_instance) ||
        strcmp(dns_instance, state->dns_instance) != 0 || !dns_policy ||
        (outage ? dns_policy->mode != IANUS_DNS_RUNTIME_NO_UPSTREAM :
            (dns_policy->mode != IANUS_DNS_RUNTIME_DIRECT && dns_policy->mode != IANUS_DNS_RUNTIME_RECOVERY)))
        return IANUS_NETWORK_ACTIVATION_REFUSED;
    const bool retire_health = state->ip.unresolved && state->ip.health_dispatched &&
        state->staged_nft_plan && state->nft.health_guard.count;
    if (state->ip.unresolved && (!retire_health || !ianus_ipv4_effect_reap(&state->ip)))
        return IANUS_NETWORK_ACTIVATION_UNKNOWN;
    const struct ianus_ipv4_runtime_plan *plan = &state->ip.plan;
    const struct ianus_wan_readback_vnext *wan = &plan->request.wan;
    size_t size = 0u;
    struct ianus_dns_runtime_roles roles;
    if (dns_policy->local_listener != state->dns_listener ||
        (!outage && (!dns_policy->wan_device || strcmp(dns_policy->wan_device, wan->device) != 0 ||
            dns_policy->wan_source != wan->source_address)) ||
        !ianus_dns_runtime_render(dns_policy, scratch, capacity, &size, &roles) ||
        (dns_policy->mode == IANUS_DNS_RUNTIME_DIRECT ? !wan_pool(&dns_policy->wan, wan) :
            (roles.wan.count && !wan_pool(&roles.wan, wan))))
        return IANUS_NETWORK_ACTIVATION_REFUSED;
    struct activation_gate gate = { .state = state, .permit = permit, .release = release,
        .context = context, .deadline = deadline, .refusal = IANUS_NETWORK_ACTIVATION_REFUSED };
    const bool normal_off = !outage && !retire_health && dns_policy->mode == IANUS_DNS_RUNTIME_DIRECT;
    const enum ianus_ipv4_runtime_census_result census = retire_health ?
        ianus_ipv4_effect_observe_health_retirement(&state->ip, outage, deadline) :
        (outage ? ianus_ipv4_runtime_observe_outage_ip(plan, deadline) :
            normal_off ? ianus_ipv4_runtime_observe_wan_default(plan, deadline) :
                ianus_ipv4_runtime_observe_ip(plan, deadline));
    if (census != IANUS_IPV4_RUNTIME_CENSUS_EXACT &&
        !((outage || normal_off) && census == IANUS_IPV4_RUNTIME_CENSUS_PARTIAL) &&
        !(outage && !retire_health && census == IANUS_IPV4_RUNTIME_CENSUS_EMPTY))
        return finish(state, IANUS_NETWORK_ACTIVATION_UNKNOWN);
    if (!gate_permit(&gate)) return gate.refusal;
    gate_release(&gate);
    state->off_started = true;

    state->stage = IANUS_NETWORK_STAGE_OFF_DNS;
    const enum ianus_dns_runtime_result dns = ianus_dns_runtime_restart(&state->dns, state->dns_instance,
        dns_policy, scratch, capacity, deadline, gate_permit, &gate, gate_release);
    if (dns != IANUS_DNS_RUNTIME_APPLIED) return finish_dns(&gate, dns);

    state->stage = IANUS_NETWORK_STAGE_RETIRE_NFT;
    const struct ianus_ipv4_runtime_plan *nft_plan = state->staged_nft_plan ? state->staged_nft_plan : plan;
    const enum ianus_ipv4_nft_owner_result nft = ianus_ipv4_nft_owner_retire(&state->nft,
        nft_plan, scratch, capacity, deadline, gate_permit, &gate, gate_release);
    if (nft != IANUS_IPV4_NFT_RETIRED || !state->nft.retired) return finish_nft(&gate, nft);

    state->stage = IANUS_NETWORK_STAGE_RETIRE_IP;
    const enum ianus_ipv4_effect_result ip = retire_health ?
        ianus_ipv4_effect_retire_health_ip(&state->ip, state->nft.retired, outage,
            scratch, capacity, deadline, gate_permit, &gate, gate_release) :
        (outage ? ianus_ipv4_effect_retire_outage_ip(&state->ip, state->nft.retired,
            scratch, capacity, deadline, gate_permit, &gate, gate_release) :
            normal_off ? ianus_ipv4_effect_retire_off_ip(&state->ip, state->nft.retired,
                scratch, capacity, deadline, gate_permit, &gate, gate_release) :
                ianus_ipv4_effect_retire_ip(&state->ip, state->nft.retired,
                    scratch, capacity, deadline, gate_permit, &gate, gate_release));
    if (ip != IANUS_IPV4_EFFECT_IP_RETIRED || !state->ip.ip_retired) return finish_ip(&gate, ip);
    if (!gate_permit(&gate)) return finish(state, gate.refusal);
    state->stage = IANUS_NETWORK_STAGE_IP_RETIRED;
    finish(state, IANUS_NETWORK_ACTIVATION_IP_RETIRED);
    gate_release(&gate);
    return IANUS_NETWORK_ACTIVATION_IP_RETIRED;
}

enum ianus_network_activation_result ianus_network_activation_off(struct ianus_network_activation *state,
    const char *dns_instance, const struct ianus_dns_runtime_policy *dns_policy, char *scratch, size_t capacity,
    uint64_t deadline, bool (*permit)(void *), void *context, void (*release)(void *))
{
    return withdraw_activation(state, dns_instance, dns_policy, scratch, capacity, deadline,
        permit, context, release, false);
}

enum ianus_network_activation_result ianus_network_activation_outage(struct ianus_network_activation *state,
    const char *dns_instance, char *scratch, size_t capacity, uint64_t deadline, bool (*permit)(void *),
    void *context, void (*release)(void *))
{
    const struct ianus_dns_runtime_policy policy = { .mode = IANUS_DNS_RUNTIME_NO_UPSTREAM,
        .local_listener = state ? state->dns_listener : 0u };
    return withdraw_activation(state, dns_instance, &policy, scratch, capacity, deadline,
        permit, context, release, true);
}
