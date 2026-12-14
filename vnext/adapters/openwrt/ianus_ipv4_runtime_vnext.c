#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "ianus_ipv4_runtime_vnext.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define TABLE "ip ianus_vnext_ru"
#define CLASSIFY "ianus_classify_v1"
#define FORWARD TABLE " ianus_forward_v1"
#define OUTPUT_NAME "ianus_output_v1"
#define OUTPUT TABLE " " OUTPUT_NAME
#define MARK_KEEP ((uint32_t)~IANUS_IPV4_RUNTIME_MARK_MASK)
#define ROUTE_SCOPE_GLOBAL 0u
#define ROUTE_SCOPE_LINK 253u

static bool device_name(const char name[16])
{
    for (size_t i = 0u; i < 16u; ++i) {
        const char c = name[i];
        if (c == '\0') return i != 0u && name[0] != '-';
        if ((c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') &&
            c != '_' && c != '-' && c != '.') return false;
    }
    return false;
}

static uint32_t prefix_mask(uint8_t prefix)
{
    return prefix ? UINT32_MAX << (32u - prefix) : 0u;
}

static bool endpoint(const struct ianus_ipv4_runtime_target *target)
{
    return target->address != 0u && target->port != 0u;
}

static bool pool(const struct ianus_dns_runtime_pool *dns, size_t max)
{
    if (dns->count > max) return false;
    for (size_t i = 0u; i < dns->count; ++i) {
        if (!dns->addresses[i]) return false;
        for (size_t prior = 0u; prior < i; ++prior) {
            if (dns->addresses[prior] == dns->addresses[i]) return false;
        }
    }
    return true;
}

static bool override_rules(const struct ianus_registry_overrides *overrides)
{
    if (!overrides || overrides->count > IANUS_REGISTRY_RULE_LIMIT) return false;
    for (size_t i = 0u; i < overrides->count; ++i) {
        const struct ianus_registry_rule *rule = &overrides->rules[i];
        if (rule->prefix > 32u || (rule->network & ~prefix_mask(rule->prefix)) != 0u ||
            (rule->route != IANUS_REGISTRY_ROUTE_AWG && rule->route != IANUS_REGISTRY_ROUTE_DIRECT))
            return false;
        for (size_t j = 0u; j < i; ++j) {
            const struct ianus_registry_rule *prior = &overrides->rules[j];
            if (prior->network == rule->network && prior->prefix == rule->prefix && prior->route != rule->route)
                return false;
        }
    }
    return true;
}

static bool split_shape(const struct ianus_ipv4_runtime_request *r)
{
    if (!r->ru_confirmed || !r->wan.dns_confirmed || !r->awg.ifindex || !device_name(r->awg.name) ||
        r->awg.namespace_device != r->namespace_device || r->awg.namespace_inode != r->namespace_inode ||
        !r->awg.group || !r->awg.public_peer[0] || r->awg.pending_child ||
        r->awg.ifindex == r->lan.ifindex || r->awg.ifindex == r->wan.ifindex ||
        strcmp(r->awg.name, r->lan.name) == 0 || strcmp(r->awg.name, r->wan.device) == 0 ||
        !r->awg_source || r->awg_source == r->wan.source_address || r->awg_source == r->lan.source ||
        !endpoint(&r->endpoint) || r->health_count > 2u || !override_rules(r->overrides) ||
        !r->dns.awg.count || !pool(&r->dns.awg, IANUS_DNS_RUNTIME_POOL_LIMIT) ||
        !pool(&r->dns.wan, IANUS_WAN_DNS_LIMIT) || r->dns.awg_source != r->awg_source ||
        (r->dns.wan.count && r->dns.wan_source != r->wan.source_address)) return false;
    for (size_t i = 0u; i < r->health_count; ++i) {
        if (!endpoint(&r->health[i]) || r->health[i].address == r->lan.source ||
            r->health[i].address == r->wan.source_address || r->health[i].address == r->awg_source) return false;
    }
    return true;
}

_Static_assert(3u + 2u * (IANUS_DNS_RUNTIME_POOL_LIMIT + IANUS_WAN_DNS_LIMIT) <=
    IANUS_IPV4_RUNTIME_HEALTH_RULE_FIRST - IANUS_IPV4_RUNTIME_RULE_FIRST, "ordinary priorities overlap health");

static void add_rule(struct ianus_ipv4_runtime_plan *plan, struct ianus_ipv4_runtime_rule rule, uint32_t priority)
{
    rule.priority = priority;
    rule.protocol = IANUS_IPV4_RUNTIME_PROTOCOL;
    rule.source_prefix = rule.source ? 32u : 0u;
    rule.destination_prefix = rule.destination ? 32u : 0u;
    plan->rules[plan->rule_count++] = rule;
}

static void dns_routes(struct ianus_ipv4_runtime_plan *plan, const struct ianus_dns_runtime_pool *servers,
    uint32_t source, uint32_t table, uint32_t *priority)
{
    for (size_t i = 0u; i < servers->count; ++i) {
        struct ianus_ipv4_runtime_rule rule = { .table = table, .source = source,
            .destination = servers->addresses[i], .destination_port = 53u, .ip_protocol = 17u };
        memcpy(rule.input, "lo", sizeof("lo"));
        add_rule(plan, rule, (*priority)++);
        rule.ip_protocol = 6u;
        add_rule(plan, rule, (*priority)++);
    }
}

static bool request_shape(const struct ianus_ipv4_runtime_request *r)
{
    if (!r->namespace_inode || !r->generation || !r->lan.ifindex || !r->lan.source ||
        !r->lan.prefix || r->lan.prefix > 32u || !device_name(r->lan.name) || r->wan.sample != IANUS_WAN_SAMPLE_UP ||
        !r->wan.observed_ms || !r->wan.ifindex || !r->wan.source_address || r->wan.source_prefix > 32u ||
        !device_name(r->wan.device) || r->wan.ifindex == r->lan.ifindex || r->wan.source_address == r->lan.source ||
        strcmp(r->wan.device, r->lan.name) == 0) return false;
    if (r->mode == IANUS_IPV4_MODE_SPLIT) return split_shape(r);
    return r->mode >= IANUS_IPV4_MODE_OFF && r->mode <= IANUS_IPV4_MODE_WAN_RECOVERY;
}

bool ianus_ipv4_runtime_plan(const struct ianus_ipv4_runtime_request *r, struct ianus_ipv4_runtime_plan *out)
{
    if (!r || !out || !request_shape(r)) return false;
    memset(out, 0, sizeof(*out));
    out->request = *r;
    out->request.overrides = NULL;
    if (r->mode != IANUS_IPV4_MODE_SPLIT) return true;
    out->overrides = *r->overrides;
    const uint32_t wan_table = IANUS_IPV4_RUNTIME_WAN_TABLE;
    const uint32_t awg_table = IANUS_IPV4_RUNTIME_AWG_TABLE;
    uint32_t priority = IANUS_IPV4_RUNTIME_RULE_FIRST;
    out->routes[0] = (struct ianus_ipv4_runtime_route){ .table = wan_table,
        .protocol = IANUS_IPV4_RUNTIME_PROTOCOL, .metric = 32767u, .unreachable = true };
    out->routes[1] = (struct ianus_ipv4_runtime_route){ .table = awg_table,
        .protocol = IANUS_IPV4_RUNTIME_PROTOCOL, .metric = 32767u, .unreachable = true };
    out->routes[2] = (struct ianus_ipv4_runtime_route){ .table = wan_table, .ifindex = r->wan.ifindex,
        .source = r->wan.source_address, .gateway = r->wan.gateway, .metric = 17u,
        .protocol = IANUS_IPV4_RUNTIME_PROTOCOL, .onlink = r->wan.gateway != 0u,
        .scope = r->wan.gateway ? ROUTE_SCOPE_GLOBAL : ROUTE_SCOPE_LINK };
    out->routes[3] = (struct ianus_ipv4_runtime_route){ .table = awg_table, .ifindex = r->awg.ifindex,
        .source = r->awg_source, .metric = 17u, .protocol = IANUS_IPV4_RUNTIME_PROTOCOL, .scope = ROUTE_SCOPE_LINK };
    out->route_count = 4u;

    struct ianus_ipv4_runtime_rule rule = { .table = wan_table, .mark = IANUS_IPV4_RUNTIME_MARK_OUTER,
        .mark_mask = IANUS_IPV4_RUNTIME_MARK_MASK, .destination = r->endpoint.address,
        .destination_port = r->endpoint.port, .ip_protocol = 17u, .input = "lo" };
    add_rule(out, rule, priority++);

    /* dnsmasq binds the declared source address; it does not require the
     * socket's initial routing lookup to specify an output interface. */
    dns_routes(out, &r->dns.awg, r->awg_source, awg_table, &priority);
    for (size_t i = 0u; i < r->health_count; ++i) {
        rule = (struct ianus_ipv4_runtime_rule){ .table = awg_table, .destination = r->health[i].address,
            .destination_port = r->health[i].port, .ip_protocol = 6u, .input = "lo" };
        memcpy(rule.output, r->awg.name, sizeof(rule.output));
        add_rule(out, rule, IANUS_IPV4_RUNTIME_HEALTH_RULE_FIRST + (uint32_t)i);
    }

    rule = (struct ianus_ipv4_runtime_rule){ .table = wan_table, .mark = IANUS_IPV4_RUNTIME_MARK_DIRECT,
        .mark_mask = IANUS_IPV4_RUNTIME_MARK_MASK };
    memcpy(rule.input, r->lan.name, sizeof(rule.input));
    add_rule(out, rule, priority++);
    rule.table = awg_table;
    rule.mark = IANUS_IPV4_RUNTIME_MARK_AWG;
    add_rule(out, rule, priority++);
    /* The optional WAN DNS selectors use a stable tail. Their exact local
     * source and port distinguish them from AWG DNS, health and LAN marks. */
    dns_routes(out, &r->dns.wan, r->wan.source_address, wan_table, &priority);
    return true;
}

struct text {
    char *start;
    size_t size;
    size_t limit;
};

static bool append(struct text *text, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static bool append(struct text *text, const char *fmt, ...)
{
    va_list arguments;
    va_start(arguments, fmt);
    const size_t rest = text->limit - text->size;
    const int wrote = vsnprintf(text->start + text->size, rest, fmt, arguments);
    va_end(arguments);
    if (wrote < 0 || (size_t)wrote >= rest) return false;
    text->size += (size_t)wrote;
    return true;
}

static void format_ip(char ip[16], uint32_t a)
{
    (void)snprintf(ip, 16, "%u.%u.%u.%u", (unsigned int)(a >> 24u), (unsigned int)((a >> 16u) & 255u),
        (unsigned int)((a >> 8u) & 255u), (unsigned int)(a & 255u));
}

static bool render_overrides(struct text *text, const char *chain, const struct ianus_registry_overrides *overrides)
{
    for (unsigned int prefix = 33u; prefix > 0u; --prefix) {
        for (size_t i = 0u; i < overrides->count; ++i) {
            const struct ianus_registry_rule *rule = &overrides->rules[i];
            if (rule->prefix != prefix - 1u) continue;
            char address[16];
            format_ip(address, rule->network);
            const uint32_t mark = rule->route == IANUS_REGISTRY_ROUTE_DIRECT ?
                IANUS_IPV4_RUNTIME_MARK_DIRECT : IANUS_IPV4_RUNTIME_MARK_AWG;
            if (!append(text, "add rule " TABLE " %s ip daddr %s/%u meta mark set meta mark & 0x%08" PRIx32
                " | 0x%08" PRIx32 " return\n", chain, address, (unsigned int)rule->prefix, MARK_KEEP, mark))
                return false;
        }
    }
    return true;
}

static bool render_dns(struct text *text, const struct ianus_dns_runtime_pool *servers,
    uint32_t source, uint32_t oif, bool allow)
{
    char origin[16];
    format_ip(origin, source);
    for (size_t i = 0u; i < servers->count; ++i) {
        char destination[16];
        format_ip(destination, servers->addresses[i]);
        const bool ok = allow ?
            append(text, "add rule " OUTPUT " ip saddr %s ip daddr %s meta l4proto { udp, tcp } "
                "th dport 53 meta oif %" PRIu32 " return\n", origin, destination, oif) :
            append(text, "add rule " OUTPUT " ip daddr %s meta l4proto { udp, tcp } th dport 53 drop\n", destination);
        if (!ok) return false;
    }
    return true;
}

static bool render_classifier(const struct ianus_ipv4_runtime_plan *plan, struct text *text,
    const char *chain, const char *client, unsigned int width)
{
    return append(text,
        "add rule " TABLE " %s meta iif != %" PRIu32 " return\n"
        "add rule " TABLE " %s meta mark set meta mark & 0x%08" PRIx32 "\n"
        "add rule " TABLE " %s fib daddr type { local, broadcast, multicast } return\n"
        "add rule " TABLE " %s ip daddr %s/%u return\n"
        "add rule " TABLE " %s ip saddr != %s/%u drop\n",
        chain, plan->request.lan.ifindex, chain, MARK_KEEP,
        chain, chain, client, width, chain, client, width) &&
        render_overrides(text, chain, &plan->overrides) &&
        append(text,
            "add rule " TABLE " %s ip daddr @ru meta mark set meta mark & 0x%08" PRIx32 " | 0x%08" PRIx32 " return\n"
            "add rule " TABLE " %s meta mark set meta mark & 0x%08" PRIx32 " | 0x%08" PRIx32 "\n",
            chain, MARK_KEEP, IANUS_IPV4_RUNTIME_MARK_DIRECT, chain, MARK_KEEP, IANUS_IPV4_RUNTIME_MARK_AWG);
}

static bool render_health_rules(const struct ianus_ipv4_runtime_request *r, struct text *text,
    const uint32_t *guard, size_t guard_count)
{
    char awg_source[16];
    format_ip(awg_source, r->awg_source);
    const size_t count = guard ? guard_count : r->health_count;
    for (size_t i = 0u; i < count; ++i) {
        char target[16];
        format_ip(target, guard ? guard[i] : r->health[i].address);
        if (!append(text, "add rule " OUTPUT " ip saddr %s ip daddr %s tcp dport %u meta oif != %" PRIu32 " drop\n",
                awg_source, target, guard ? 443u : (unsigned int)r->health[i].port, r->awg.ifindex)) return false;
    }
    return true;
}

static bool render_output(const struct ianus_ipv4_runtime_request *r, struct text *text,
    const uint32_t *guard, size_t guard_count)
{
    const uint32_t wan = r->wan.ifindex;
    const uint32_t awg = r->awg.ifindex;
    const uint32_t mask = IANUS_IPV4_RUNTIME_MARK_MASK;
    const uint32_t outer = IANUS_IPV4_RUNTIME_MARK_OUTER;
    char wan_source[16], outer_ip[16];
    format_ip(wan_source, r->wan.source_address);
    format_ip(outer_ip, r->endpoint.address);
    if (!append(text,
        "add rule " OUTPUT " meta mark & 0x%08" PRIx32 " == 0x%08" PRIx32
            " ip saddr %s ip daddr %s udp dport %u meta oif %" PRIu32 " return\n"
        "add rule " OUTPUT " meta mark & 0x%08" PRIx32 " == 0x%08" PRIx32 " drop\n",
        mask, outer, wan_source, outer_ip, (unsigned int)r->endpoint.port, wan, mask, outer) ||
        !render_dns(text, &r->dns.awg, r->awg_source, awg, true) ||
        !render_dns(text, &r->dns.wan, r->wan.source_address, wan, true) ||
        !render_dns(text, &r->dns.awg, r->awg_source, awg, false) ||
        !render_dns(text, &r->dns.wan, r->wan.source_address, wan, false)) return false;

    return render_health_rules(r, text, guard, guard_count);
}

static bool render_split(const struct ianus_ipv4_runtime_plan *plan, struct text *text,
    const uint32_t *guard, size_t guard_count)
{
    const struct ianus_ipv4_runtime_request *r = &plan->request;
    const uint32_t lan = r->lan.ifindex;
    const uint32_t wan = r->wan.ifindex;
    const uint32_t awg = r->awg.ifindex;
    const uint32_t mask = IANUS_IPV4_RUNTIME_MARK_MASK;
    const uint32_t direct = IANUS_IPV4_RUNTIME_MARK_DIRECT;
    const uint32_t tunnel = IANUS_IPV4_RUNTIME_MARK_AWG;
    const unsigned int width = r->lan.prefix;
    char client[16];
    format_ip(client, r->lan.source & prefix_mask(r->lan.prefix));
    return append(text,
        "create chain " TABLE " " CLASSIFY " { type filter hook prerouting priority mangle; policy accept; }\n"
        "create chain " FORWARD " { type filter hook forward priority filter; policy accept; }\n"
        "create chain " OUTPUT " { type filter hook output priority filter; policy accept; }\n") &&
        render_classifier(plan, text, CLASSIFY, client, width) &&
        append(text,
        "add rule " FORWARD " meta iif != %" PRIu32 " return\n"
        "add rule " FORWARD " fib daddr type { local, broadcast, multicast } return\n"
        "add rule " FORWARD " ip daddr %s/%u return\n"
        "add rule " FORWARD " ip saddr != %s/%u drop\n"
        "add rule " FORWARD " meta mark & 0x%08" PRIx32 " == 0x%08" PRIx32 " meta oif %" PRIu32 " return\n"
        "add rule " FORWARD " meta mark & 0x%08" PRIx32 " == 0x%08" PRIx32 " meta oif %" PRIu32 " return\n"
        "add rule " FORWARD " drop\n",
        lan, client, width, client, width, mask, direct, wan, mask, tunnel, awg) &&
        render_output(r, text, guard, guard_count);
}

static bool valid_health_guard(const struct ianus_ipv4_runtime_request *request,
    const uint32_t *guard, size_t count)
{
    if (!guard) return count == 0u;
    if (count == 0u || count > IANUS_IPV4_HEALTH_GUARD_LIMIT) return false;
    for (size_t i = 0u; i < count; ++i) {
        const struct ianus_ipv4_runtime_target target = {.address = guard[i], .port = 443u};
        if (!endpoint(&target)) return false;
        for (size_t j = 0u; j < i; ++j)
            if (guard[i] == guard[j]) return false;
    }
    for (size_t i = 0u; i < request->health_count; ++i) {
        size_t j = 0u;
        while (j < count && guard[j] != request->health[i].address) ++j;
        if (j == count || request->health[i].port != 443u) return false;
    }
    return true;
}

bool ianus_ipv4_runtime_render_health_nft(const struct ianus_ipv4_runtime_plan *plan,
    const uint32_t *guard, size_t guard_count, char *scratch, size_t capacity, size_t *size)
{
    if (!plan || !scratch || !size || capacity == 0u) return false;
    *size = 0u;
    scratch[0] = '\0';
    struct ianus_ipv4_runtime_request request = plan->request;
    request.overrides = &plan->overrides;
    if (!request_shape(&request)) return false;
    if (plan->request.mode != IANUS_IPV4_MODE_SPLIT)
        return guard == NULL && guard_count == 0u && plan->route_count == 0u && plan->rule_count == 0u;
    if (!valid_health_guard(&request, guard, guard_count)) return false;
    /* Accept a complete plan only. Bound all iterators before formatting. */
    if (plan->route_count != IANUS_IPV4_RUNTIME_ROUTE_LIMIT || plan->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT)
        return false;
    struct text text = { .start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_NFT_LIMIT ? capacity : IANUS_IPV4_RUNTIME_NFT_LIMIT };
    if (!render_split(plan, &text, guard, guard_count)) {
        scratch[0] = '\0';
        return false;
    }
    *size = text.size;
    return true;
}

bool ianus_ipv4_runtime_render_nft(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    return ianus_ipv4_runtime_render_health_nft(plan, NULL, 0u, scratch, capacity, size);
}

bool ianus_ipv4_runtime_render_recovery_nft(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    if (!plan || !scratch || !size || capacity == 0u) return false;
    *size = 0u;
    scratch[0] = '\0';
    struct ianus_ipv4_runtime_request request = plan->request;
    request.overrides = &plan->overrides;
    if (!request_shape(&request) || request.mode != IANUS_IPV4_MODE_SPLIT ||
        plan->route_count != IANUS_IPV4_RUNTIME_ROUTE_LIMIT || plan->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT)
        return false;

    struct text text = { .start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_NFT_LIMIT ? capacity : IANUS_IPV4_RUNTIME_NFT_LIMIT };
    char client[16];
    format_ip(client, request.lan.source & prefix_mask(request.lan.prefix));
    if (!append(&text,
            "create chain " TABLE " " IANUS_IPV4_RECOVERY_CLASSIFY
                " { type filter hook prerouting priority -149; policy accept; }\n"
            "create chain " TABLE " " IANUS_IPV4_RECOVERY_FORWARD
                " { type filter hook forward priority -1; policy accept; }\n") ||
        !render_classifier(plan, &text, IANUS_IPV4_RECOVERY_CLASSIFY, client, request.lan.prefix) ||
        !append(&text,
            "add rule " TABLE " " IANUS_IPV4_RECOVERY_FORWARD " meta iif %" PRIu32
                " meta mark & 0x%08" PRIx32 " == 0x%08" PRIx32 " drop\n",
            request.lan.ifindex, IANUS_IPV4_RUNTIME_MARK_MASK, IANUS_IPV4_RUNTIME_MARK_AWG)) {
        scratch[0] = '\0';
        return false;
    }
    *size = text.size;
    return true;
}

static bool allowed_table(uint32_t table)
{
    return table == IANUS_IPV4_RUNTIME_WAN_TABLE || table == IANUS_IPV4_RUNTIME_AWG_TABLE;
}

static bool render_route(const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_route *route,
    bool retire, struct text *text)
{
    if (!allowed_table(route->table) || route->network || route->prefix ||
        route->protocol != IANUS_IPV4_RUNTIME_PROTOCOL) return false;
    const char *verb = retire ? "del" : "add";
    if (route->unreachable)
        return !route->ifindex && !route->source && !route->gateway && !route->onlink && !route->scope &&
            append(text, "route %s unreachable default table %" PRIu32 " metric %" PRIu32 " proto %u%s\n",
                verb, route->table, route->metric, (unsigned int)route->protocol, retire ? " scope global" : "");
    const bool wan = route->table == IANUS_IPV4_RUNTIME_WAN_TABLE;
    const char *device = wan ? plan->request.wan.device : plan->request.awg.name;
    const uint32_t index = wan ? plan->request.wan.ifindex : plan->request.awg.ifindex;
    const uint32_t source = wan ? plan->request.wan.source_address : plan->request.awg_source;
    const uint32_t gateway = wan ? plan->request.wan.gateway : 0u;
    if (!route->ifindex || route->ifindex != index || !device_name(device) || !source || route->source != source ||
        route->gateway != gateway || route->onlink != (gateway != 0u) ||
        route->scope != (gateway ? ROUTE_SCOPE_GLOBAL : ROUTE_SCOPE_LINK)) return false;
    char src[16];
    format_ip(src, source);
    if (!append(text, "route %s default table %" PRIu32, verb, route->table)) return false;
    if (gateway) {
        char via[16];
        format_ip(via, gateway);
        if (!append(text, " via %s", via)) return false;
    }
    const char *scope = !retire ? "" : route->scope == ROUTE_SCOPE_LINK ? " scope link" : " scope global";
    return append(text, " dev %s src %s metric %" PRIu32 " proto %u%s%s\n",
        device, src, route->metric, (unsigned int)route->protocol, gateway ? " onlink" : "", scope);
}

static bool render_rule(const struct ianus_ipv4_runtime_rule *rule, bool retire, struct text *text)
{
    if (!allowed_table(rule->table) || rule->protocol != IANUS_IPV4_RUNTIME_PROTOCOL ||
        rule->priority < IANUS_IPV4_RUNTIME_RULE_FIRST ||
        rule->priority - IANUS_IPV4_RUNTIME_RULE_FIRST >= IANUS_IPV4_RUNTIME_RULE_LIMIT ||
        rule->source_prefix != (rule->source ? 32u : 0u) ||
        rule->destination_prefix != (rule->destination ? 32u : 0u) ||
        ((rule->mark == 0u) != (rule->mark_mask == 0u)) ||
        (rule->mark_mask != 0u && rule->mark_mask != IANUS_IPV4_RUNTIME_MARK_MASK) ||
        (rule->mark & ~rule->mark_mask) != 0u || !device_name(rule->input) ||
        (rule->output[0] && !device_name(rule->output))) return false;
    char src[16], dst[16];
    format_ip(src, rule->source);
    format_ip(dst, rule->destination);
    if (!append(text, "rule %s pref %" PRIu32 " iif %s", retire ? "del" : "add", rule->priority, rule->input) ||
        (rule->output[0] && !append(text, " oif %s", rule->output)) ||
        (rule->source && !append(text, " from %s/32", src)) ||
        (rule->destination && !append(text, " to %s/32", dst)) ||
        (rule->mark && !append(text, " fwmark 0x%08" PRIx32 "/0x%08" PRIx32, rule->mark, rule->mark_mask)))
        return false;
    if (rule->ip_protocol) {
        const char *protocol = rule->ip_protocol == 6u ? "tcp" : rule->ip_protocol == 17u ? "udp" : NULL;
        if (!protocol || !rule->destination_port ||
            !append(text, " ipproto %s dport %u", protocol, (unsigned int)rule->destination_port)) return false;
    } else if (rule->destination_port) return false;
    return append(text, " lookup %" PRIu32 " protocol %u\n", rule->table, (unsigned int)rule->protocol);
}

static bool outer_route(const struct ianus_ipv4_runtime_route *route)
{
    return route->table == IANUS_IPV4_RUNTIME_WAN_TABLE;
}

static bool outer_rule(const struct ianus_ipv4_runtime_rule *rule, const struct ianus_ipv4_runtime_plan *plan)
{
    static const char local[sizeof(rule->input)] = "lo";
    return rule->table == IANUS_IPV4_RUNTIME_WAN_TABLE && rule->mark == IANUS_IPV4_RUNTIME_MARK_OUTER &&
           rule->mark_mask == IANUS_IPV4_RUNTIME_MARK_MASK && rule->destination == plan->request.endpoint.address &&
           rule->destination_port == plan->request.endpoint.port && rule->ip_protocol == 17u &&
           !rule->source && !rule->output[0] && memcmp(rule->input, local, sizeof(local)) == 0;
}

bool ianus_ipv4_runtime_outer_plan(const struct ianus_ipv4_runtime_plan *plan,
    struct ianus_ipv4_runtime_plan *outer)
{
    if (!plan || !outer || plan == outer || plan->request.mode != IANUS_IPV4_MODE_SPLIT ||
        plan->route_count != IANUS_IPV4_RUNTIME_ROUTE_LIMIT || plan->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT)
        return false;
    *outer = (struct ianus_ipv4_runtime_plan){ .request = plan->request, .overrides = plan->overrides };
    for (size_t i = 0u; i < plan->route_count; ++i) {
        if (outer_route(&plan->routes[i])) outer->routes[outer->route_count++] = plan->routes[i];
    }
    for (size_t i = 0u; i < plan->rule_count; ++i) {
        if (outer_rule(&plan->rules[i], plan)) outer->rules[outer->rule_count++] = plan->rules[i];
    }
    return outer->route_count == 2u && outer->routes[0].unreachable && !outer->routes[1].unreachable &&
           outer->rule_count == 1u;
}

enum ip_batch {
    IP_BATCH_INSTALL,
    IP_BATCH_OUTER,
    IP_BATCH_AFTER_OUTER,
    IP_BATCH_RETIRE,
    IP_BATCH_RETIRE_OUTER,
};

static bool include_row(enum ip_batch batch, bool outer)
{
    if (batch == IP_BATCH_OUTER || batch == IP_BATCH_RETIRE_OUTER) return outer;
    if (batch == IP_BATCH_AFTER_OUTER) return !outer;
    return true;
}

struct ip_selection {
    bool routes[IANUS_IPV4_RUNTIME_ROUTE_LIMIT];
    bool rules[IANUS_IPV4_RUNTIME_RULE_LIMIT];
};

static bool render_ip_batch(const struct ianus_ipv4_runtime_plan *plan, enum ip_batch batch,
    const struct ip_selection *selection,
    char *scratch, size_t capacity, size_t *size)
{
    if (!plan || !scratch || !size || capacity == 0u) return false;
    *size = 0u;
    scratch[0] = '\0';
    struct ianus_ipv4_runtime_request request = plan->request;
    request.overrides = &plan->overrides;
    if (!request_shape(&request)) return false;
    if (plan->request.mode != IANUS_IPV4_MODE_SPLIT) return plan->route_count == 0u && plan->rule_count == 0u;
    if (plan->route_count != IANUS_IPV4_RUNTIME_ROUTE_LIMIT || plan->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT)
        return false;
    struct text text = { .start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_IP_LIMIT ? capacity : IANUS_IPV4_RUNTIME_IP_LIMIT };
    const bool retire = batch == IP_BATCH_RETIRE || batch == IP_BATCH_RETIRE_OUTER;
    if (!retire) {
        for (size_t i = 0u; i < plan->route_count; ++i) {
            if (!include_row(batch, outer_route(&plan->routes[i]))) continue;
            if (!render_route(plan, &plan->routes[i], false, &text)) {
                scratch[0] = '\0';
                return false;
            }
        }
    }
    for (size_t i = 0u; i < plan->rule_count; ++i) {
        if ((selection && !selection->rules[i]) || !include_row(batch, outer_rule(&plan->rules[i], plan)))
            continue;
        if (!render_rule(&plan->rules[i], retire, &text)) {
            scratch[0] = '\0';
            return false;
        }
    }
    if (retire) {
        for (size_t i = plan->route_count; i > 0u; --i) {
            if ((selection && !selection->routes[i - 1u]) || !include_row(batch, outer_route(&plan->routes[i - 1u])))
                continue;
            if (!render_route(plan, &plan->routes[i - 1u], true, &text)) {
                scratch[0] = '\0';
                return false;
            }
        }
    }
    *size = text.size;
    return true;
}

bool ianus_ipv4_runtime_render_ip(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    return render_ip_batch(plan, IP_BATCH_INSTALL, NULL, scratch, capacity, size);
}

bool ianus_ipv4_runtime_render_outer(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    return render_ip_batch(plan, IP_BATCH_OUTER, NULL, scratch, capacity, size);
}

bool ianus_ipv4_runtime_render_after_outer(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    return render_ip_batch(plan, IP_BATCH_AFTER_OUTER, NULL, scratch, capacity, size);
}

bool ianus_ipv4_runtime_render_ip_retirement(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    return render_ip_batch(plan, IP_BATCH_RETIRE, NULL, scratch, capacity, size);
}

bool ianus_ipv4_runtime_render_outer_retirement(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    return render_ip_batch(plan, IP_BATCH_RETIRE_OUTER, NULL, scratch, capacity, size);
}

static const struct ianus_ipv4_runtime_route *wan_default_route(const struct ianus_ipv4_runtime_plan *plan)
{
    if (!plan || plan->request.mode != IANUS_IPV4_MODE_SPLIT ||
        plan->route_count != IANUS_IPV4_RUNTIME_ROUTE_LIMIT) return NULL;
    for (size_t i = 0u; i < plan->route_count; ++i) {
        const struct ianus_ipv4_runtime_route *route = &plan->routes[i];
        if (route->table == IANUS_IPV4_RUNTIME_WAN_TABLE && !route->unreachable &&
            !route->network && !route->prefix && route->ifindex == plan->request.wan.ifindex)
            return route;
    }
    return NULL;
}

bool ianus_ipv4_runtime_render_wan_default_add(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !capacity || !size) return false;
    *size = 0u;
    scratch[0] = '\0';
    const struct ianus_ipv4_runtime_route *route = wan_default_route(plan);
    if (!route) return false;
    struct ianus_ipv4_runtime_request request = plan->request;
    request.overrides = &plan->overrides;
    struct text text = { .start = scratch, .limit = capacity };
    if (!request_shape(&request) || !render_route(plan, route, false, &text)) {
        scratch[0] = '\0';
        return false;
    }
    *size = text.size;
    return true;
}

static bool same_route(const struct ianus_ipv4_runtime_route *a, const struct ianus_ipv4_runtime_route *b)
{
    return a->table == b->table && a->ifindex == b->ifindex && a->source == b->source &&
        a->gateway == b->gateway && a->metric == b->metric && a->unreachable == b->unreachable &&
        a->network == b->network && a->prefix == b->prefix && a->protocol == b->protocol &&
        a->scope == b->scope && a->onlink == b->onlink;
}

static bool same_rule(const struct ianus_ipv4_runtime_rule *a, const struct ianus_ipv4_runtime_rule *b)
{
    return a->priority == b->priority && a->table == b->table && a->mark == b->mark && a->mark_mask == b->mark_mask &&
        a->source == b->source && a->destination == b->destination && a->destination_port == b->destination_port &&
        a->source_prefix == b->source_prefix && a->destination_prefix == b->destination_prefix &&
        a->protocol == b->protocol &&
        a->ip_protocol == b->ip_protocol && memcmp(a->input, b->input, sizeof(a->input)) == 0 &&
        memcmp(a->output, b->output, sizeof(a->output)) == 0;
}

static bool same_target(const struct ianus_ipv4_runtime_target *a, const struct ianus_ipv4_runtime_target *b)
{
    return a->address == b->address && a->port == b->port;
}

static bool same_pool(const struct ianus_dns_runtime_pool *a, const struct ianus_dns_runtime_pool *b)
{
    return a->count == b->count &&
        memcmp(a->addresses, b->addresses, a->count * sizeof(a->addresses[0])) == 0;
}

static bool same_non_health_dependencies(const struct ianus_ipv4_runtime_request *a,
    const struct ianus_ipv4_runtime_request *b)
{
    if (a->namespace_device != b->namespace_device || a->namespace_inode != b->namespace_inode ||
        a->generation != b->generation || a->lan.ifindex != b->lan.ifindex || a->lan.source != b->lan.source ||
        a->lan.prefix != b->lan.prefix || strcmp(a->lan.name, b->lan.name) != 0 ||
        a->wan.ifindex != b->wan.ifindex || a->wan.source_address != b->wan.source_address ||
        a->wan.source_prefix != b->wan.source_prefix || a->wan.gateway != b->wan.gateway ||
        strcmp(a->wan.device, b->wan.device) != 0 || a->wan.dns_count > IANUS_WAN_DNS_LIMIT ||
        a->wan.dns_count != b->wan.dns_count ||
        memcmp(a->wan.dns, b->wan.dns, a->wan.dns_count * sizeof(a->wan.dns[0])) != 0 ||
        a->awg.ifindex != b->awg.ifindex || a->awg.group != b->awg.group || strcmp(a->awg.name, b->awg.name) != 0 ||
        memcmp(a->awg.public_peer, b->awg.public_peer, sizeof(a->awg.public_peer)) != 0 ||
        a->awg.prepared_mark != b->awg.prepared_mark ||
        a->awg_source != b->awg_source || !same_target(&a->endpoint, &b->endpoint) ||
        a->dns.awg_source != b->dns.awg_source ||
        !same_pool(&a->dns.awg, &b->dns.awg)) return false;
    return true;
}

static bool same_health_targets(const struct ianus_ipv4_runtime_request *a,
    const struct ianus_ipv4_runtime_request *b)
{
    if (a->health_count != b->health_count) return false;
    for (size_t i = 0u; i < a->health_count; ++i)
        if (!same_target(&a->health[i], &b->health[i])) return false;
    return true;
}

static bool same_split_dependencies(const struct ianus_ipv4_runtime_request *a,
    const struct ianus_ipv4_runtime_request *b)
{
    return same_non_health_dependencies(a, b) && same_health_targets(a, b);
}

static bool delete_nft_rules(struct text *text, const char *chain, const uint64_t *handles, size_t count)
{
    for (size_t i = 0u; i < count; ++i) {
        if (handles[i] == 0u ||
            !append(text, "delete rule " TABLE " %s handle %" PRIu64 "\n", chain, handles[i]))
            return false;
    }
    return true;
}

bool ianus_ipv4_runtime_render_health_output(const struct ianus_ipv4_runtime_plan *plan,
    const uint32_t *guard, size_t guard_count, const uint64_t *handles, size_t count,
    char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !capacity || !size) return false;
    *size = 0u;
    scratch[0] = '\0';
    if (!plan || !handles || count == 0u || plan->request.mode != IANUS_IPV4_MODE_SPLIT) return false;
    struct ianus_ipv4_runtime_request request = plan->request;
    request.overrides = &plan->overrides;
    if (!request_shape(&request) || !valid_health_guard(&request, guard, guard_count) ||
        count > IANUS_IPV4_HEALTH_GUARD_LIMIT)
        return false;
    struct text text = {.start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_NFT_LIMIT ? capacity : IANUS_IPV4_RUNTIME_NFT_LIMIT};
    if (!delete_nft_rules(&text, OUTPUT_NAME, handles, count) ||
        !render_health_rules(&request, &text, guard, guard_count)) {
        scratch[0] = '\0';
        return false;
    }
    *size = text.size;
    return true;
}

bool ianus_ipv4_runtime_render_classifier_replace(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, const uint64_t *handles, size_t count,
    char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !capacity || !size) return false;
    *size = 0u;
    scratch[0] = '\0';
    if (!current || !successor || !handles ||
        current->request.mode != IANUS_IPV4_MODE_SPLIT || successor->request.mode != IANUS_IPV4_MODE_SPLIT ||
        current->route_count != IANUS_IPV4_RUNTIME_ROUTE_LIMIT || current->route_count != successor->route_count ||
        current->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT || current->rule_count != successor->rule_count)
        return false;
    struct ianus_ipv4_runtime_request old = current->request, next = successor->request;
    old.overrides = &current->overrides;
    next.overrides = &successor->overrides;
    /* Five prelude rules, the overrides, then the RU and NON-RU defaults. */
    if (!request_shape(&old) || !request_shape(&next) || count != 7u + current->overrides.count ||
        !same_split_dependencies(&old, &next) || old.dns.wan_source != next.dns.wan_source ||
        !same_pool(&old.dns.wan, &next.dns.wan)) return false;
    for (size_t i = 0u; i < current->route_count; ++i)
        if (!same_route(&current->routes[i], &successor->routes[i])) return false;
    for (size_t i = 0u; i < current->rule_count; ++i)
        if (!same_rule(&current->rules[i], &successor->rules[i])) return false;

    struct text text = {.start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_NFT_LIMIT ? capacity : IANUS_IPV4_RUNTIME_NFT_LIMIT};
    char client[16];
    format_ip(client, next.lan.source & prefix_mask(next.lan.prefix));
    if (!delete_nft_rules(&text, CLASSIFY, handles, count) ||
        !render_classifier(successor, &text, CLASSIFY, client, next.lan.prefix)) {
        scratch[0] = '\0';
        return false;
    }
    *size = text.size;
    return true;
}

static bool same_overrides(const struct ianus_registry_overrides *a, const struct ianus_registry_overrides *b)
{
    if (a->revision != b->revision || a->count != b->count) return false;
    for (size_t i = 0u; i < a->count; ++i) {
        if (a->rules[i].network != b->rules[i].network || a->rules[i].prefix != b->rules[i].prefix ||
            a->rules[i].route != b->rules[i].route) return false;
    }
    return true;
}

static bool exact_wan_pool(const struct ianus_ipv4_runtime_request *request)
{
    if (request->dns.wan_source != request->wan.source_address) return false;
    struct ianus_dns_runtime_pool confirmed = {0};
    for (size_t i = 0u; i < request->wan.dns_count; ++i) {
        const uint32_t address = request->wan.dns[i];
        size_t prior = 0u;
        while (prior < confirmed.count && confirmed.addresses[prior] != address) ++prior;
        if (prior == confirmed.count) confirmed.addresses[confirmed.count++] = address;
    }
    return same_pool(&confirmed, &request->dns.wan);
}

static bool canonical_rows(const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_request *request)
{
    struct ianus_ipv4_runtime_plan expected;
    if (!ianus_ipv4_runtime_plan(request, &expected) ||
        plan->route_count != expected.route_count || plan->rule_count != expected.rule_count) return false;
    for (size_t i = 0u; i < plan->route_count; ++i)
        if (!same_route(&plan->routes[i], &expected.routes[i])) return false;
    for (size_t i = 0u; i < plan->rule_count; ++i)
        if (!same_rule(&plan->rules[i], &expected.rules[i])) return false;
    return true;
}

bool ianus_ipv4_runtime_health_transition(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor)
{
    if (!current || !successor || current->request.mode != IANUS_IPV4_MODE_SPLIT ||
        successor->request.mode != IANUS_IPV4_MODE_SPLIT) return false;
    struct ianus_ipv4_runtime_request old = current->request, next = successor->request;
    old.overrides = &current->overrides;
    next.overrides = &successor->overrides;
    if (!request_shape(&old) || !request_shape(&next) || !old.health_count || !next.health_count ||
        same_health_targets(&old, &next) || !same_non_health_dependencies(&old, &next) ||
        !same_overrides(&current->overrides, &successor->overrides) || old.dns.wan_source != next.dns.wan_source ||
        !same_pool(&old.dns.wan, &next.dns.wan)) return false;
    for (size_t i = 0u; i < old.health_count; ++i)
        if (old.health[i].port != 443u) return false;
    for (size_t i = 0u; i < next.health_count; ++i)
        if (next.health[i].port != 443u) return false;
    return canonical_rows(current, &old) && canonical_rows(successor, &next);
}

struct health_edits {
    const struct ianus_ipv4_runtime_rule *removed[2];
    const struct ianus_ipv4_runtime_rule *added[2];
};

static struct health_edits health_edits(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor)
{
    const size_t first = 1u + 2u * current->request.dns.awg.count;
    struct health_edits edits = {0};
    for (size_t i = 0u; i < 2u; ++i) {
        const struct ianus_ipv4_runtime_rule *old =
            i < current->request.health_count ? &current->rules[first + i] : NULL;
        const struct ianus_ipv4_runtime_rule *next =
            i < successor->request.health_count ? &successor->rules[first + i] : NULL;
        if (old && next && same_rule(old, next)) continue;
        edits.removed[i] = old;
        edits.added[i] = next;
    }
    return edits;
}

bool ianus_ipv4_runtime_render_health_ip(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !capacity || !size) return false;
    *size = 0u;
    scratch[0] = '\0';
    if (!ianus_ipv4_runtime_health_transition(current, successor)) return false;

    const struct health_edits edits = health_edits(current, successor);
    struct text text = {.start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_IP_LIMIT ? capacity : IANUS_IPV4_RUNTIME_IP_LIMIT};
    for (size_t i = 0u; i < 2u; ++i) {
        if (edits.removed[i] && !render_rule(edits.removed[i], true, &text)) goto incomplete;
    }
    for (size_t i = 0u; i < 2u; ++i) {
        if (edits.added[i] && !render_rule(edits.added[i], false, &text)) goto incomplete;
    }
    *size = text.size;
    return true;
incomplete:
    scratch[0] = '\0';
    return false;
}

static bool wan_dns_transition(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor)
{
    if (!current || !successor ||
        current->request.mode != IANUS_IPV4_MODE_SPLIT || successor->request.mode != IANUS_IPV4_MODE_SPLIT ||
        (current->request.dns.wan.count == 0u) == (successor->request.dns.wan.count == 0u)) return false;
    struct ianus_ipv4_runtime_request old = current->request, next = successor->request;
    old.overrides = &current->overrides;
    next.overrides = &successor->overrides;
    const struct ianus_ipv4_runtime_request *empty = old.dns.wan.count ? &next : &old;
    const struct ianus_ipv4_runtime_request *full = old.dns.wan.count ? &old : &next;
    if (!request_shape(&old) || !request_shape(&next) || !same_split_dependencies(&old, &next) ||
        !same_overrides(&current->overrides, &successor->overrides) ||
        empty->dns.wan_source != 0u || !exact_wan_pool(full)) return false;
    for (size_t i = 0u; i < old.health_count; ++i)
        if (old.health[i].port == 53u) return false;
    return canonical_rows(current, &old) && canonical_rows(successor, &next);
}

bool ianus_ipv4_runtime_render_wan_dns_ip(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !capacity || !size) return false;
    *size = 0u;
    scratch[0] = '\0';
    if (!wan_dns_transition(current, successor)) return false;
    const bool removing = current->request.dns.wan.count != 0u;
    const struct ianus_ipv4_runtime_plan *full = removing ? current : successor;
    const struct ianus_ipv4_runtime_plan *empty = removing ? successor : current;
    struct text text = {.start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_IP_LIMIT ? capacity : IANUS_IPV4_RUNTIME_IP_LIMIT};
    for (size_t i = empty->rule_count; i < full->rule_count; ++i) {
        if (!render_rule(&full->rules[i], removing, &text)) {
            scratch[0] = '\0';
            return false;
        }
    }
    *size = text.size;
    return true;
}

bool ianus_ipv4_runtime_render_wan_dns_output(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, const uint64_t *handles, size_t count,
    char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !capacity || !size) return false;
    *size = 0u;
    scratch[0] = '\0';
    if (!handles || !wan_dns_transition(current, successor) ||
        count != 2u + 2u * (current->request.dns.awg.count + current->request.dns.wan.count) +
            current->request.health_count) return false;
    struct text text = {.start = scratch,
        .limit = capacity < IANUS_IPV4_RUNTIME_NFT_LIMIT ? capacity : IANUS_IPV4_RUNTIME_NFT_LIMIT};
    if (!delete_nft_rules(&text, OUTPUT_NAME, handles, count) || !render_output(&successor->request, &text, NULL, 0u)) {
        scratch[0] = '\0';
        return false;
    }
    *size = text.size;
    return true;
}

static enum ianus_ipv4_runtime_census_result check_ip(
    const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_census *observed,
    struct ip_selection *selection)
{
    if (!plan || !observed || !observed->complete || observed->namespace_device != plan->request.namespace_device ||
        observed->namespace_inode != plan->request.namespace_inode || observed->generation != plan->request.generation ||
        (observed->route_count && !observed->routes) || (observed->rule_count && !observed->rules) ||
        plan->route_count > IANUS_IPV4_RUNTIME_ROUTE_LIMIT || plan->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT)
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    if (observed->route_count > plan->route_count || observed->rule_count > plan->rule_count)
        return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
    for (size_t i = 0u; i < observed->route_count; ++i) {
        size_t j = 0u;
        while (j < plan->route_count && !same_route(&observed->routes[i], &plan->routes[j])) ++j;
        if (j == plan->route_count || selection->routes[j]) return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
        selection->routes[j] = true;
    }
    for (size_t i = 0u; i < observed->rule_count; ++i) {
        size_t j = 0u;
        while (j < plan->rule_count && !same_rule(&observed->rules[i], &plan->rules[j])) ++j;
        if (j == plan->rule_count || selection->rules[j]) return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
        selection->rules[j] = true;
    }
    if (!observed->route_count && !observed->rule_count) return IANUS_IPV4_RUNTIME_CENSUS_EMPTY;
    return observed->route_count == plan->route_count && observed->rule_count == plan->rule_count ?
        IANUS_IPV4_RUNTIME_CENSUS_EXACT : IANUS_IPV4_RUNTIME_CENSUS_PARTIAL;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_check(
    const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_census *observed)
{
    struct ip_selection selection = {0};
    return check_ip(plan, observed, &selection);
}

static enum ianus_ipv4_runtime_census_result check_wan_default(
    const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_census *observed,
    struct ip_selection *selection)
{
    const enum ianus_ipv4_runtime_census_result result = check_ip(plan, observed, selection);
    if (result != IANUS_IPV4_RUNTIME_CENSUS_PARTIAL) return result;
    const struct ianus_ipv4_runtime_route *route = wan_default_route(plan);
    if (!route || observed->route_count + 1u != plan->route_count || observed->rule_count != plan->rule_count ||
        selection->routes[route - plan->routes]) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    return IANUS_IPV4_RUNTIME_CENSUS_PARTIAL;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_check_wan_default(
    const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_census *observed)
{
    struct ip_selection selection = {0};
    return check_wan_default(plan, observed, &selection);
}

static bool same_health_slots(const struct ianus_ipv4_runtime_census *observed,
    const struct ianus_ipv4_runtime_rule *const slots[2])
{
    bool seen[2] = {0};
    for (size_t i = 0u; i < observed->rule_count; ++i) {
        const struct ianus_ipv4_runtime_rule *row = &observed->rules[i];
        if (row->priority < IANUS_IPV4_RUNTIME_HEALTH_RULE_FIRST ||
            row->priority - IANUS_IPV4_RUNTIME_HEALTH_RULE_FIRST >= 2u) continue;
        const size_t slot = row->priority - IANUS_IPV4_RUNTIME_HEALTH_RULE_FIRST;
        if (!slots[slot] || seen[slot] || !same_rule(slots[slot], row)) return false;
        seen[slot] = true;
    }
    return seen[0] == (slots[0] != NULL) && seen[1] == (slots[1] != NULL);
}

static bool match_health_prefix(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, const struct ianus_ipv4_runtime_census *observed,
    const struct ianus_ipv4_runtime_rule *slots[2])
{
    const size_t first = 1u + 2u * current->request.dns.awg.count;
    for (size_t i = 0u; i < current->request.health_count; ++i) slots[i] = &current->rules[first + i];
    if (same_health_slots(observed, slots)) return true;
    const struct health_edits edits = health_edits(current, successor);
    for (size_t i = 0u; i < 2u; ++i) {
        if (!edits.removed[i]) continue;
        slots[i] = NULL;
        if (same_health_slots(observed, slots)) return true;
    }
    for (size_t i = 0u; i < 2u; ++i) {
        if (!edits.added[i]) continue;
        slots[i] = edits.added[i];
        if (same_health_slots(observed, slots)) return true;
    }
    return false;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_health_remainder(
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    const struct ianus_ipv4_runtime_census *observed, bool outage, char *scratch, size_t capacity, size_t *size)
{
    if (scratch && (!capacity || !size)) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    if (scratch) scratch[0] = '\0';
    if (size) *size = 0u;
    if (!observed || !observed->complete || !ianus_ipv4_runtime_health_transition(current, successor) ||
        current->request.namespace_device != observed->namespace_device ||
        current->request.namespace_inode != observed->namespace_inode ||
        current->request.generation != observed->generation ||
        (observed->rule_count && !observed->rules) || (observed->route_count && !observed->routes))
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    if (observed->rule_count > IANUS_IPV4_RUNTIME_RULE_LIMIT) return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
    const struct ianus_ipv4_runtime_rule *slots[2] = {0};
    if (!match_health_prefix(current, successor, observed, slots)) return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;

    struct ianus_ipv4_runtime_plan remainder = *current;
    const size_t first = 1u + 2u * current->request.dns.awg.count;
    const size_t tail = first + current->request.health_count;
    remainder.rule_count = first;
    for (size_t i = 0u; i < 2u; ++i)
        if (slots[i]) remainder.rules[remainder.rule_count++] = *slots[i];
    memcpy(&remainder.rules[remainder.rule_count], &current->rules[tail],
        (current->rule_count - tail) * sizeof(current->rules[0]));
    remainder.rule_count += current->rule_count - tail;

    struct ip_selection selection = {0};
    const enum ianus_ipv4_runtime_census_result result = check_ip(&remainder, observed, &selection);
    if (result == IANUS_IPV4_RUNTIME_CENSUS_COLLISION || result == IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN)
        return result;
    if (observed->rule_count != remainder.rule_count) return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
    for (size_t i = 0u; i < remainder.route_count; ++i) {
        const struct ianus_ipv4_runtime_route *route = &remainder.routes[i];
        if (!selection.routes[i] && (!outage || route->ifindex != current->request.wan.ifindex ||
            route->table != IANUS_IPV4_RUNTIME_WAN_TABLE || route->unreachable))
            return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
    }
    if (scratch && !render_ip_batch(&remainder, IP_BATCH_RETIRE, &selection, scratch, capacity, size))
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    return result;
}

#if defined(__linux__)

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NETLINK_DATAGRAM_BYTES 16384u
#define NETLINK_DATAGRAM_LIMIT 128u
#define NETLINK_ATTRIBUTE_LIMIT 64u
/* Linux 6.18 can report this attribute even with an older build-time UAPI. */
#define IANUS_FRA_DPORT_MASK 29u

struct attributes {
    const struct rtattr *item[NETLINK_ATTRIBUTE_LIMIT];
    bool unfamiliar;
};

struct native_census {
    const struct ianus_ipv4_runtime_plan *plan;
    struct ianus_ipv4_runtime_census normalized;
    struct ianus_ipv4_runtime_route routes[IANUS_IPV4_RUNTIME_ROUTE_LIMIT];
    struct ianus_ipv4_runtime_rule rules[IANUS_IPV4_RUNTIME_RULE_LIMIT];
    bool outage;
    bool found_lan;
    bool found_wan;
    bool found_awg;
    bool found_local_rule;
    bool found_main_rule;
    bool main_default_seen;
    bool main_default_matches;
    bool main_default_tied;
    uint32_t main_default_metric;
    bool collision;
};

static size_t align_netlink(size_t n)
{
    return (n + 3u) & ~(size_t)3u;
}

static bool collect_attributes(const void *data, size_t bytes, struct attributes *result)
{
    memset(result, 0, sizeof(*result));
    const uint8_t *cursor = data;
    while (bytes >= sizeof(struct rtattr)) {
        const struct rtattr *attr = (const void *)cursor;
        const size_t raw = attr->rta_len;
        const size_t step = align_netlink(raw);
        if (raw < sizeof(*attr) || step > bytes) return false;
        if (attr->rta_type >= NETLINK_ATTRIBUTE_LIMIT) result->unfamiliar = true;
        else {
            if (result->item[attr->rta_type]) return false;
            result->item[attr->rta_type] = attr;
        }
        cursor += step;
        bytes -= step;
    }
    return bytes == 0u;
}

static bool attr_value(const struct attributes *attrs, unsigned int index, void *value, size_t size)
{
    const struct rtattr *attr = attrs->item[index];
    if (!attr) return true;
    if (attr->rta_len != sizeof(*attr) + size) return false;
    memcpy(value, (const uint8_t *)attr + sizeof(*attr), size);
    return true;
}

static bool attr_name(const struct attributes *attrs, unsigned int index, char buffer[16])
{
    const struct rtattr *attr = attrs->item[index];
    if (!attr) return true;
    const size_t size = attr->rta_len - sizeof(*attr);
    if (size < 2u || size > 16u) return false;
    const char *name = (const char *)attr + sizeof(*attr);
    if (name[size - 1u] != '\0' || memchr(name, '\0', size - 1u)) return false;
    memcpy(buffer, name, size);
    return device_name(buffer);
}


static bool record_route(struct native_census *census, const void *payload, size_t bytes)
{
    if (bytes < sizeof(struct rtmsg)) return false;
    const struct rtmsg *msg = payload;
    if (msg->rtm_family != AF_INET || msg->rtm_dst_len > 32u) return false;
    struct attributes attrs;
    if (!collect_attributes((const uint8_t *)payload + sizeof(*msg), bytes - sizeof(*msg), &attrs)) return false;
    struct ianus_ipv4_runtime_route row = { .table = msg->rtm_table, .prefix = msg->rtm_dst_len,
        .protocol = msg->rtm_protocol, .scope = msg->rtm_scope, .unreachable = msg->rtm_type == RTN_UNREACHABLE,
        .onlink = (msg->rtm_flags & RTNH_F_ONLINK) != 0u };
    if (!attr_value(&attrs, RTA_TABLE, &row.table, sizeof(row.table))) return false;
    const bool main_default = census->plan && !census->outage && row.table == RT_TABLE_MAIN && row.prefix == 0u;
    if (!allowed_table(row.table) && !main_default) return true;
    if (!attr_value(&attrs, RTA_DST, &row.network, sizeof(row.network)) ||
        !attr_value(&attrs, RTA_OIF, &row.ifindex, sizeof(row.ifindex)) ||
        !attr_value(&attrs, RTA_PREFSRC, &row.source, sizeof(row.source)) ||
        !attr_value(&attrs, RTA_GATEWAY, &row.gateway, sizeof(row.gateway)) ||
        !attr_value(&attrs, RTA_PRIORITY, &row.metric, sizeof(row.metric))) return false;
    row.network = ntohl(row.network);
    row.source = ntohl(row.source);
    row.gateway = ntohl(row.gateway);
    if (main_default) {
        if (census->main_default_seen && row.metric >= census->main_default_metric) {
            if (row.metric == census->main_default_metric) census->main_default_tied = true;
            return true;
        }
        const struct ianus_wan_readback_vnext *wan = &census->plan->request.wan;
        census->main_default_seen = true;
        census->main_default_tied = false;
        census->main_default_metric = row.metric;
        census->main_default_matches = msg->rtm_type == RTN_UNICAST && !msg->rtm_src_len && !msg->rtm_tos &&
            !attrs.unfamiliar && !attrs.item[RTA_MULTIPATH] && !attrs.item[RTA_NH_ID] &&
            row.ifindex == wan->ifindex && row.gateway == wan->gateway &&
            (!row.source || row.source == wan->source_address);
        return true;
    }
    uint32_t allowed_flags = RTNH_F_ONLINK;
    /* WAN carrier or device loss may leave these kernel nexthop flags on
     * the otherwise exact route until netifd withdraws it. */
    if (census->outage && row.table == IANUS_IPV4_RUNTIME_WAN_TABLE &&
        row.ifindex == census->plan->request.wan.ifindex && !row.unreachable)
        allowed_flags |= RTNH_F_LINKDOWN | RTNH_F_DEAD;
    if (attrs.unfamiliar || msg->rtm_src_len != 0u || msg->rtm_tos != 0u ||
        (msg->rtm_type != RTN_UNICAST && !row.unreachable) ||
        (msg->rtm_flags & ~allowed_flags) != 0u) census->collision = true;
    for (unsigned int i = 0u; i < NETLINK_ATTRIBUTE_LIMIT; ++i) {
        if (attrs.item[i] && i != RTA_TABLE && i != RTA_DST && i != RTA_OIF &&
            i != RTA_PREFSRC && i != RTA_GATEWAY && i != RTA_PRIORITY && i != RTA_CACHEINFO)
            census->collision = true;
    }
    if (census->normalized.route_count < IANUS_IPV4_RUNTIME_ROUTE_LIMIT)
        census->routes[census->normalized.route_count++] = row;
    else census->collision = true;
    return true;
}

static bool reserved_mark_collision(const struct ianus_ipv4_runtime_rule *row)
{
    const uint32_t intersection = row->mark_mask & IANUS_IPV4_RUNTIME_MARK_MASK;
    return intersection != 0u && ((row->mark & intersection) == (IANUS_IPV4_RUNTIME_MARK_DIRECT & intersection) ||
        (row->mark & intersection) == (IANUS_IPV4_RUNTIME_MARK_AWG & intersection) ||
        (row->mark & intersection) == (IANUS_IPV4_RUNTIME_MARK_OUTER & intersection));
}

static bool record_rule(struct native_census *census, const void *payload, size_t bytes)
{
    if (bytes < sizeof(struct fib_rule_hdr)) return false;
    const struct fib_rule_hdr *msg = payload;
    if (msg->family != AF_INET || msg->src_len > 32u || msg->dst_len > 32u) return false;
    struct attributes attrs;
    if (!collect_attributes((const uint8_t *)payload + sizeof(*msg), bytes - sizeof(*msg), &attrs)) return false;
    struct ianus_ipv4_runtime_rule row = { .table = msg->table, .source_prefix = msg->src_len,
        .destination_prefix = msg->dst_len };
    uint32_t suppress_prefix = UINT32_MAX;
    uint32_t suppress_group = UINT32_MAX;
    if (!attr_value(&attrs, FRA_PRIORITY, &row.priority, sizeof(row.priority)) ||
        !attr_value(&attrs, FRA_TABLE, &row.table, sizeof(row.table)) ||
        !attr_value(&attrs, FRA_FWMARK, &row.mark, sizeof(row.mark)) ||
        !attr_value(&attrs, FRA_FWMASK, &row.mark_mask, sizeof(row.mark_mask)) ||
        !attr_value(&attrs, FRA_SUPPRESS_PREFIXLEN, &suppress_prefix, sizeof(suppress_prefix)) ||
        !attr_value(&attrs, FRA_SUPPRESS_IFGROUP, &suppress_group, sizeof(suppress_group))) return false;
    /* Kernel dumps can explicitly serialize the disabled sentinel. Any
     * effective suppression changes the selector's route semantics. */
    const bool unsuppressed = suppress_prefix == UINT32_MAX && suppress_group == UINT32_MAX;
    if (attrs.item[FRA_FWMARK] && !attrs.item[FRA_FWMASK]) row.mark_mask = UINT32_MAX;
    const bool relevant = allowed_table(row.table) || (row.priority >= IANUS_IPV4_RUNTIME_RULE_FIRST &&
        row.priority - IANUS_IPV4_RUNTIME_RULE_FIRST < IANUS_IPV4_RUNTIME_RULE_LIMIT);
    if (!relevant) {
        bool stock = unsuppressed && !attrs.unfamiliar && !msg->src_len && !msg->dst_len && !msg->tos &&
            msg->action == FR_ACT_TO_TBL && (msg->flags & ~(uint32_t)FIB_RULE_PERMANENT) == 0u;
        for (unsigned int i = 0u; i < NETLINK_ATTRIBUTE_LIMIT && stock; ++i) {
            stock = !attrs.item[i] || i == FRA_TABLE || i == FRA_PRIORITY || i == FRA_PROTOCOL ||
                i == FRA_SUPPRESS_PREFIXLEN || i == FRA_SUPPRESS_IFGROUP;
        }
        const bool local = stock && row.priority == 0u && row.table == RT_TABLE_LOCAL;
        const bool main = stock && row.priority == 32766u && row.table == RT_TABLE_MAIN;
        if (local) {
            if (census->found_local_rule) census->collision = true;
            census->found_local_rule = true;
        }
        if (main) {
            if (census->found_main_rule) census->collision = true;
            census->found_main_rule = true;
        }
        if (reserved_mark_collision(&row) ||
            (!local && row.priority < IANUS_IPV4_RUNTIME_RULE_FIRST + IANUS_IPV4_RUNTIME_RULE_LIMIT))
            census->collision = true;
        return true;
    }
    struct fib_rule_port_range ports = {0};
    uint16_t port_mask = 0u;
    if (!attr_value(&attrs, FRA_SRC, &row.source, sizeof(row.source)) ||
        !attr_value(&attrs, FRA_DST, &row.destination, sizeof(row.destination)) ||
        !attr_value(&attrs, FRA_IP_PROTO, &row.ip_protocol, sizeof(row.ip_protocol)) ||
        !attr_value(&attrs, FRA_PROTOCOL, &row.protocol, sizeof(row.protocol)) ||
        !attr_value(&attrs, FRA_DPORT_RANGE, &ports, sizeof(ports)) ||
        !attr_value(&attrs, IANUS_FRA_DPORT_MASK, &port_mask, sizeof(port_mask)) ||
        !attr_name(&attrs, FRA_IIFNAME, row.input) || !attr_name(&attrs, FRA_OIFNAME, row.output)) return false;
    row.source = ntohl(row.source);
    row.destination = ntohl(row.destination);
    row.destination_port = ports.start;
    /* A full mask on one nonzero port preserves the exact selector. */
    const bool invalid_port_mask = attrs.item[IANUS_FRA_DPORT_MASK] &&
        (!attrs.item[FRA_DPORT_RANGE] || !ports.start || port_mask != UINT16_MAX);
    if (ports.start != ports.end || invalid_port_mask || !unsuppressed || attrs.unfamiliar || msg->tos || msg->flags ||
        msg->action != FR_ACT_TO_TBL)
        census->collision = true;
    for (unsigned int i = 0u; i < NETLINK_ATTRIBUTE_LIMIT; ++i) {
        if (attrs.item[i] && i != FRA_PRIORITY && i != FRA_TABLE && i != FRA_FWMARK && i != FRA_FWMASK &&
            i != FRA_SRC && i != FRA_DST && i != FRA_IP_PROTO && i != FRA_PROTOCOL && i != FRA_DPORT_RANGE &&
            i != IANUS_FRA_DPORT_MASK && i != FRA_IIFNAME && i != FRA_OIFNAME &&
            i != FRA_SUPPRESS_PREFIXLEN && i != FRA_SUPPRESS_IFGROUP)
            census->collision = true;
    }
    if (census->normalized.rule_count < IANUS_IPV4_RUNTIME_RULE_LIMIT)
        census->rules[census->normalized.rule_count++] = row;
    else census->collision = true;
    return true;
}

static bool record_address(struct native_census *census, const void *payload, size_t bytes)
{
    if (bytes < sizeof(struct ifaddrmsg)) return false;
    const struct ifaddrmsg *msg = payload;
    if (msg->ifa_family != AF_INET || msg->ifa_prefixlen > 32u) return false;
    const struct ianus_ipv4_runtime_request *r = &census->plan->request;
    if (msg->ifa_index != r->lan.ifindex && msg->ifa_index != r->awg.ifindex &&
        (census->outage || msg->ifa_index != r->wan.ifindex))
        return true;
    struct attributes attrs;
    if (!collect_attributes((const uint8_t *)payload + sizeof(*msg), bytes - sizeof(*msg), &attrs)) return false;
    uint32_t address = 0u;
    uint32_t flags = msg->ifa_flags;
    const unsigned int type = attrs.item[IFA_LOCAL] ? IFA_LOCAL : IFA_ADDRESS;
    if (!attr_value(&attrs, type, &address, sizeof(address)) ||
        !attr_value(&attrs, IFA_FLAGS, &flags, sizeof(flags))) return false;
    if (flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) return true;
    address = ntohl(address);
    if (msg->ifa_index == r->lan.ifindex && address == r->lan.source && msg->ifa_prefixlen == r->lan.prefix)
        census->found_lan = true;
    if (msg->ifa_index == r->wan.ifindex && address == r->wan.source_address && msg->ifa_prefixlen == r->wan.source_prefix)
        census->found_wan = true;
    if (msg->ifa_index == r->awg.ifindex && address == r->awg_source) census->found_awg = true;
    return true;
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 ||
        ts.tv_nsec >= 1000000000L || (uint64_t)ts.tv_sec > (UINT64_MAX - 1000u) / 1000u) return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static bool ready_read(int fd, uint64_t deadline)
{
    for (;;) {
        const uint64_t now = monotonic_ms();
        if (!now || now >= deadline) return false;
        const uint64_t left = deadline - now;
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        const int rc = poll(&pfd, 1u, (int)(left < (uint64_t)INT_MAX ? left : (uint64_t)INT_MAX));
        if (rc < 0 && errno == EINTR) continue;
        return rc == 1 && pfd.revents == POLLIN;
    }
}

typedef bool (*netlink_record)(struct native_census *, const void *, size_t);

static bool dump(int fd, uint32_t port, uint16_t request_type, uint16_t reply_type, uint32_t seq,
    struct native_census *census, netlink_record record, uint64_t deadline)
{
    struct {
        struct nlmsghdr header;
        union {
            struct rtmsg route;
            struct fib_rule_hdr rule;
            struct ifaddrmsg address;
        } message;
    } request = {0};
    size_t argument;
    switch (request_type) {
    case RTM_GETROUTE:
        argument = sizeof(request.message.route);
        request.message.route.rtm_family = AF_INET;
        break;
    case RTM_GETRULE:
        argument = sizeof(request.message.rule);
        request.message.rule.family = AF_INET;
        break;
    default:
        argument = sizeof(request.message.address);
        request.message.address.ifa_family = AF_INET;
        break;
    }
    const uint64_t now = monotonic_ms();
    if (!now || now >= deadline) return false;
    request.header = (struct nlmsghdr){ .nlmsg_len = (uint32_t)(sizeof(struct nlmsghdr) + argument),
        .nlmsg_type = request_type, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = seq, .nlmsg_pid = port };
    const struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    if (sendto(fd, &request, request.header.nlmsg_len, 0, (const struct sockaddr *)&kernel, sizeof(kernel)) !=
        (ssize_t)request.header.nlmsg_len) return false;

    for (size_t datagram = 0u; datagram < NETLINK_DATAGRAM_LIMIT; ++datagram) {
        if (!ready_read(fd, deadline)) return false;
        _Alignas(struct nlmsghdr) uint8_t buffer[NETLINK_DATAGRAM_BYTES];
        struct sockaddr_nl source = {0};
        struct iovec iov = { .iov_base = buffer, .iov_len = sizeof(buffer) };
        struct msghdr envelope = { .msg_name = &source, .msg_namelen = sizeof(source), .msg_iov = &iov, .msg_iovlen = 1u };
        const ssize_t got = recvmsg(fd, &envelope, 0);
        if (got <= 0 || (envelope.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
            envelope.msg_namelen != sizeof(source) || source.nl_family != AF_NETLINK || source.nl_pid ||
            source.nl_groups) return false;
        size_t bytes = (size_t)got;
        const uint8_t *cursor = buffer;
        while (bytes >= sizeof(struct nlmsghdr)) {
            const struct nlmsghdr *header = (const void *)cursor;
            const size_t raw = header->nlmsg_len;
            const size_t step = align_netlink(raw);
            if (raw < sizeof(*header) || step > bytes || header->nlmsg_seq != seq ||
                header->nlmsg_pid != port || (header->nlmsg_flags & NLM_F_DUMP_INTR)) return false;
            const void *payload = cursor + sizeof(*header);
            const size_t body = raw - sizeof(*header);
            if (header->nlmsg_type == NLMSG_DONE) {
                int error = 0;
                if (body) {
                    if (body != sizeof(error)) return false;
                    memcpy(&error, payload, sizeof(error));
                }
                const uint64_t finished = monotonic_ms();
                return error == 0 && step == bytes && finished != 0u && finished < deadline;
            }
            if (header->nlmsg_type != reply_type || !record(census, payload, body)) return false;
            cursor += step;
            bytes -= step;
        }
        if (bytes) return false;
    }
    return false;
}

static bool current_namespace(uint64_t device, uint64_t inode)
{
    struct stat ns;
    return inode && stat("/proc/self/ns/net", &ns) == 0 &&
        (uint64_t)ns.st_dev == device && (uint64_t)ns.st_ino == inode;
}

static bool native_interfaces(const struct ianus_ipv4_runtime_request *r, bool outage)
{
    return current_namespace(r->namespace_device, r->namespace_inode) &&
        if_nametoindex(r->lan.name) == r->lan.ifindex &&
        (outage || if_nametoindex(r->wan.device) == r->wan.ifindex) &&
        (r->mode != IANUS_IPV4_MODE_SPLIT || if_nametoindex(r->awg.name) == r->awg.ifindex);
}

static bool dump_ip_census(struct native_census *census, uint64_t deadline)
{
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return false;
    struct sockaddr_nl local = { .nl_family = AF_NETLINK };
    socklen_t length = sizeof(local);
    const bool read = bind(fd, (const struct sockaddr *)&local, sizeof(local)) == 0 &&
        getsockname(fd, (struct sockaddr *)&local, &length) == 0 && length == sizeof(local) && local.nl_pid != 0u &&
        (!census->plan || dump(fd, local.nl_pid, RTM_GETADDR, RTM_NEWADDR, 1u, census, record_address, deadline)) &&
        dump(fd, local.nl_pid, RTM_GETROUTE, RTM_NEWROUTE, 2u, census, record_route, deadline) &&
        dump(fd, local.nl_pid, RTM_GETRULE, RTM_NEWRULE, 3u, census, record_rule, deadline);
    return close(fd) == 0 && read;
}

static bool collision(const struct native_census *census)
{
    return census->collision || !census->found_local_rule || !census->found_main_rule;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_reservation_empty(
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline)
{
    struct native_census actual = {0};
    if (!current_namespace(namespace_device, namespace_inode) || !dump_ip_census(&actual, deadline) ||
        !current_namespace(namespace_device, namespace_inode)) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    const uint64_t finished = monotonic_ms();
    if (!finished || finished >= deadline) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    return collision(&actual) || actual.normalized.route_count || actual.normalized.rule_count ?
        IANUS_IPV4_RUNTIME_CENSUS_COLLISION : IANUS_IPV4_RUNTIME_CENSUS_EMPTY;
}

static enum ianus_ipv4_runtime_census_result collect_ip_census(const struct ianus_ipv4_runtime_plan *plan,
    uint64_t deadline, bool outage, struct native_census *actual)
{
    if (!plan) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    struct ianus_ipv4_runtime_request r = plan->request;
    r.overrides = &plan->overrides;
    if (!request_shape(&r) || !native_interfaces(&r, outage)) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    *actual = (struct native_census){ .plan = plan, .outage = outage };
    if (!dump_ip_census(actual, deadline) || !native_interfaces(&r, outage) || !actual->found_lan ||
        (r.mode == IANUS_IPV4_MODE_SPLIT && !actual->found_awg) ||
        (!outage && (!actual->found_wan || !actual->main_default_seen ||
            !actual->main_default_matches || actual->main_default_tied)))
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    if (collision(actual)) return IANUS_IPV4_RUNTIME_CENSUS_COLLISION;
    actual->normalized.namespace_device = r.namespace_device;
    actual->normalized.namespace_inode = r.namespace_inode;
    actual->normalized.generation = r.generation;
    actual->normalized.complete = true;
    actual->normalized.routes = actual->routes;
    actual->normalized.rules = actual->rules;
    return IANUS_IPV4_RUNTIME_CENSUS_EXACT;
}

enum ip_census_mode {
    IP_CENSUS_LIVE,
    IP_CENSUS_WAN_DEFAULT,
    IP_CENSUS_OUTAGE,
};

static enum ianus_ipv4_runtime_census_result observe_ip(const struct ianus_ipv4_runtime_plan *plan,
    uint64_t deadline, enum ip_census_mode mode, struct ip_selection *selection)
{
    struct native_census actual;
    const bool outage = mode == IP_CENSUS_OUTAGE;
    const enum ianus_ipv4_runtime_census_result collected = collect_ip_census(plan, deadline, outage, &actual);
    if (collected != IANUS_IPV4_RUNTIME_CENSUS_EXACT) return collected;
    const struct ianus_ipv4_runtime_request r = plan->request;
    if (mode == IP_CENSUS_WAN_DEFAULT) {
        const uint64_t finished = monotonic_ms();
        if (!finished || finished >= deadline) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
        return check_wan_default(plan, &actual.normalized, selection);
    }
    const enum ianus_ipv4_runtime_census_result result = check_ip(plan, &actual.normalized, selection);
    if (outage) {
        if (result == IANUS_IPV4_RUNTIME_CENSUS_PARTIAL || result == IANUS_IPV4_RUNTIME_CENSUS_EXACT) {
            for (size_t i = 0u; i < plan->route_count; ++i) {
                if (selection->routes[i] && plan->routes[i].ifindex == r.wan.ifindex &&
                    if_nametoindex(r.wan.device) != r.wan.ifindex) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
            }
        }
        const uint64_t finished = monotonic_ms();
        if (!finished || finished >= deadline) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    }
    return result;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_health_remainder(
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    bool outage, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    if (scratch && (!size || !capacity)) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    if (scratch) scratch[0] = '\0';
    if (size) *size = 0u;
    struct native_census actual;
    const enum ianus_ipv4_runtime_census_result collected = collect_ip_census(current, deadline, outage, &actual);
    if (collected != IANUS_IPV4_RUNTIME_CENSUS_EXACT) return collected;
    if (outage && if_nametoindex(current->request.wan.device) != current->request.wan.ifindex) {
        for (size_t i = 0u; i < actual.normalized.route_count; ++i)
            if (actual.routes[i].ifindex == current->request.wan.ifindex) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    }
    const uint64_t finished = monotonic_ms();
    if (!finished || finished >= deadline) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    return ianus_ipv4_runtime_health_remainder(current, successor, &actual.normalized, outage, scratch, capacity, size);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_ip(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline)
{
    struct ip_selection selection = {0};
    return observe_ip(plan, deadline, IP_CENSUS_LIVE, &selection);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_wan_default(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline)
{
    struct ip_selection selection = {0};
    return observe_ip(plan, deadline, IP_CENSUS_WAN_DEFAULT, &selection);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_outage_ip(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline)
{
    struct ip_selection selection = {0};
    return observe_ip(plan, deadline, IP_CENSUS_OUTAGE, &selection);
}

static enum ianus_ipv4_runtime_census_result render_retirement_remainder(const struct ianus_ipv4_runtime_plan *plan,
    uint64_t deadline, enum ip_census_mode mode, char *scratch, size_t capacity, size_t *size)
{
    if (!scratch || !size || !capacity) return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    *size = 0u;
    scratch[0] = '\0';
    struct ip_selection selection = {0};
    const enum ianus_ipv4_runtime_census_result result = observe_ip(plan, deadline, mode, &selection);
    if ((result == IANUS_IPV4_RUNTIME_CENSUS_PARTIAL || result == IANUS_IPV4_RUNTIME_CENSUS_EXACT) &&
        !render_ip_batch(plan, IP_BATCH_RETIRE, &selection, scratch, capacity, size))
        return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
    return result;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_render_off_retirement(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    return render_retirement_remainder(plan, deadline, IP_CENSUS_WAN_DEFAULT, scratch, capacity, size);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_render_outage_retirement(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    return render_retirement_remainder(plan, deadline, IP_CENSUS_OUTAGE, scratch, capacity, size);
}

#else

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_reservation_empty(
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline)
{
    (void)namespace_device;
    (void)namespace_inode;
    (void)deadline;
    return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_health_remainder(
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    bool outage, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    (void)current;
    (void)successor;
    (void)outage;
    (void)deadline;
    if (scratch && capacity) scratch[0] = '\0';
    if (size) *size = 0u;
    return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_ip(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline_ms)
{
    (void)plan;
    (void)deadline_ms;
    return IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN;
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_wan_default(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline)
{
    return ianus_ipv4_runtime_observe_ip(plan, deadline);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_outage_ip(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline)
{
    return ianus_ipv4_runtime_observe_ip(plan, deadline);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_render_outage_retirement(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    (void)scratch;
    (void)capacity;
    (void)size;
    return ianus_ipv4_runtime_observe_outage_ip(plan, deadline);
}

enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_render_off_retirement(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline, char *scratch, size_t capacity, size_t *size)
{
    if (scratch && capacity) scratch[0] = '\0';
    if (size) *size = 0u;
    return ianus_ipv4_runtime_observe_wan_default(plan, deadline);
}

#endif
