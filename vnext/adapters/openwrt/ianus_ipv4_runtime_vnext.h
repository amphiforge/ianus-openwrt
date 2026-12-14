#ifndef IANUS_IPV4_RUNTIME_VNEXT_H
#define IANUS_IPV4_RUNTIME_VNEXT_H

#include "ianus_awg_runtime_vnext.h"
#include "ianus_dns_runtime_vnext.h"
#include "ianus_ipv4_policy_vnext.h"
#include "ianus_wan_observer_vnext.h"

#define IANUS_IPV4_RUNTIME_MARK_MASK UINT32_C(0xffff000f)
#define IANUS_IPV4_RUNTIME_MARK_DIRECT UINT32_C(0x23110001)
#define IANUS_IPV4_RUNTIME_MARK_AWG UINT32_C(0x23110002)
#define IANUS_IPV4_RUNTIME_MARK_OUTER UINT32_C(0x23110003)
#define IANUS_IPV4_RUNTIME_WAN_TABLE 23111u
#define IANUS_IPV4_RUNTIME_AWG_TABLE 23112u
#define IANUS_IPV4_RUNTIME_RULE_FIRST 23110u
#define IANUS_IPV4_RUNTIME_RULE_LIMIT 44u
#define IANUS_IPV4_RUNTIME_HEALTH_RULE_FIRST (IANUS_IPV4_RUNTIME_RULE_FIRST + IANUS_IPV4_RUNTIME_RULE_LIMIT - 2u)
#define IANUS_IPV4_RUNTIME_ROUTE_LIMIT 4u
#define IANUS_IPV4_RUNTIME_NFT_LIMIT (96u * 1024u)
#define IANUS_IPV4_RUNTIME_IP_LIMIT (16u * 1024u)
#define IANUS_IPV4_RUNTIME_PROTOCOL 233u
#define IANUS_IPV4_RECOVERY_CLASSIFY "ianus_recovery_classify_v1"
#define IANUS_IPV4_RECOVERY_FORWARD "ianus_recovery_forward_v1"

struct ianus_ipv4_runtime_interface {
    uint32_t ifindex;
    uint32_t source;
    uint8_t prefix;
    char name[16];
};

struct ianus_ipv4_runtime_target {
    uint32_t address;
    uint16_t port;
};

struct ianus_ipv4_runtime_request {
    uint64_t namespace_device;
    uint64_t namespace_inode;
    uint64_t generation;
    enum ianus_ipv4_mode_vnext mode;
    struct ianus_ipv4_runtime_interface lan;
    struct ianus_wan_readback_vnext wan;
    struct ianus_awg_instance awg;
    uint32_t awg_source;
    struct ianus_ipv4_runtime_target endpoint;
    size_t health_count;
    struct ianus_ipv4_runtime_target health[2];
    struct ianus_dns_runtime_roles dns;
    const struct ianus_registry_overrides *overrides;
    /* Confirmed complete RU dataset readback in this namespace and dependency epoch. */
    bool ru_confirmed;
};

struct ianus_ipv4_runtime_route {
    uint32_t table;
    uint32_t ifindex;
    uint32_t source;
    uint32_t gateway;
    uint32_t metric;
    uint32_t network;
    uint8_t prefix;
    uint8_t protocol;
    uint8_t scope;
    bool unreachable;
    bool onlink;
};

struct ianus_ipv4_runtime_rule {
    uint32_t priority;
    uint32_t table;
    uint32_t mark;
    uint32_t mark_mask;
    uint32_t source;
    uint32_t destination;
    uint16_t destination_port;
    uint8_t ip_protocol;
    uint8_t source_prefix;
    uint8_t destination_prefix;
    uint8_t protocol;
    char input[16];
    char output[16];
};

struct ianus_ipv4_runtime_plan {
    struct ianus_ipv4_runtime_request request;
    struct ianus_registry_overrides overrides;
    size_t route_count;
    struct ianus_ipv4_runtime_route routes[IANUS_IPV4_RUNTIME_ROUTE_LIMIT];
    size_t rule_count;
    struct ianus_ipv4_runtime_rule rules[IANUS_IPV4_RUNTIME_RULE_LIMIT];
};

/* Prepare one complete borrowed intent. The resulting plan owns a copy of the
 * override rules. Numeric IPv4 values use 192.0.2.1 = 0xc0000201. The caller
 * holds the current WAN/namespace/firewall/AWG and single-writer proofs. */
bool ianus_ipv4_runtime_plan(const struct ianus_ipv4_runtime_request *request,
    struct ianus_ipv4_runtime_plan *out);

/* Render one create-only nft transaction with checked values. Open a fresh
 * admission before invoking nft; rule/table names and comments are not
 * ownership. Off and Direct plans have no Ianus split projection. */
bool ianus_ipv4_runtime_render_nft(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);

/* One atomic replacement batch. The caller must prove the current classifier
 * receipt and hold the exclusive writer through execution and readback. */
bool ianus_ipv4_runtime_render_classifier_replace(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, const uint64_t *handles, size_t count,
    char *scratch, size_t capacity, size_t *size);

/* A transitional OUTPUT guard can cover both sets of health addresses
 * without changing the request or its confirmed routing selectors. */
#define IANUS_IPV4_HEALTH_GUARD_LIMIT 4u
bool ianus_ipv4_runtime_render_health_nft(const struct ianus_ipv4_runtime_plan *plan,
    const uint32_t *guard, size_t guard_count, char *scratch, size_t capacity, size_t *size);
bool ianus_ipv4_runtime_render_health_output(const struct ianus_ipv4_runtime_plan *plan,
    const uint32_t *guard, size_t guard_count, const uint64_t *handles, size_t count,
    char *scratch, size_t capacity, size_t *size);

/* Render the exact empty/nonempty WAN DNS transition. No other native
 * dependency, rule, route or policy section may differ between the plans. */
bool ianus_ipv4_runtime_render_wan_dns_ip(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, size_t *size);
/* Both plans must be canonical split plans for the same native owner and
 * dependencies. Only the one or two exact local AWG HTTPS selectors change. */
bool ianus_ipv4_runtime_health_transition(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor);
bool ianus_ipv4_runtime_render_health_ip(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, char *scratch, size_t capacity, size_t *size);
bool ianus_ipv4_runtime_render_wan_dns_output(const struct ianus_ipv4_runtime_plan *current,
    const struct ianus_ipv4_runtime_plan *successor, const uint64_t *handles, size_t count,
    char *scratch, size_t capacity, size_t *size);

/* Keep the borrowed split classification and drop its AWG-class LAN
 * forwards through the replacement handoff. Writes only dedicated chains. */
bool ianus_ipv4_runtime_render_recovery_nft(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);

/* Render commands for pinned ip-full -4 -batch. Execute with an observed
 * empty reservation or reconcile each proven missing row separately.
 * ip batch is sequential: invalidate confirmation and retain partial work
 * on any uncertain outcome. Install the terminal routes before selectors. */
bool ianus_ipv4_runtime_render_ip(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);

/* For a prepared down AWG link, retain only the WAN terminal/default routes
 * and the exact marked UDP Endpoint rule. The other rows are installed after
 * the link is raised. Both batches derive from the same full typed plan. */
bool ianus_ipv4_runtime_outer_plan(const struct ianus_ipv4_runtime_plan *plan,
    struct ianus_ipv4_runtime_plan *outer);
bool ianus_ipv4_runtime_render_outer(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);
bool ianus_ipv4_runtime_render_after_outer(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);

/* Render exact deletions for a live creator plan. Requires a fresh exact
 * census and caller ownership before any dispatch. Delete selectors first
 * and keep terminal routes until the ordinary paths have been removed. */
bool ianus_ipv4_runtime_render_ip_retirement(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);
bool ianus_ipv4_runtime_render_outer_retirement(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);
/* Render only the original WAN unicast default as a create-only add. A
 * fresh scoped census and active ownership permit must precede dispatch. */
bool ianus_ipv4_runtime_render_wan_default_add(const struct ianus_ipv4_runtime_plan *plan,
    char *scratch, size_t capacity, size_t *size);

/* Readback input is a fresh, complete census of reserved objects, obtained
 * under the currently held namespace and epoch. Missing and collision are
 * distinct from a failed or stale census. The caller owns nft semantic census. */
enum ianus_ipv4_runtime_census_result {
    IANUS_IPV4_RUNTIME_CENSUS_UNKNOWN,
    IANUS_IPV4_RUNTIME_CENSUS_EMPTY,
    IANUS_IPV4_RUNTIME_CENSUS_PARTIAL,
    IANUS_IPV4_RUNTIME_CENSUS_EXACT,
    IANUS_IPV4_RUNTIME_CENSUS_COLLISION,
};

struct ianus_ipv4_runtime_census {
    uint64_t namespace_device;
    uint64_t namespace_inode;
    uint64_t generation;
    bool complete;
    size_t route_count;
    const struct ianus_ipv4_runtime_route *routes;
    size_t rule_count;
    const struct ianus_ipv4_runtime_rule *rules;
};

/* A matching census detects drift only. A separate creator ledger authorizes
 * effect ownership and dictates which surviving objects may be touched. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_check(
    const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_census *observed);
/* PARTIAL means the only missing row is the managed WAN unicast default.
 * Other partial reads are UNKNOWN. A mismatched or duplicate row is a collision. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_check_wan_default(
    const struct ianus_ipv4_runtime_plan *plan, const struct ianus_ipv4_runtime_census *observed);

/* Require the exact surviving prefix of the ordered health change. An outage
 * may additionally remove the old WAN device route. Write exact deletes only
 * for the observed authorized rows; NULL scratch makes this readback-only. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_health_remainder(
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    const struct ianus_ipv4_runtime_census *observed, bool outage, char *scratch, size_t capacity, size_t *size);
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_health_remainder(
    const struct ianus_ipv4_runtime_plan *current, const struct ianus_ipv4_runtime_plan *successor,
    bool outage, uint64_t deadline, char *scratch, size_t capacity, size_t *size);

/* Direct Linux rtnetlink readback of reserved RPDB and route rows and the
 * selected main-table WAN default, with live namespace/interface/source
 * checks. The caller confirms current intent and nft/fw4 semantics separately. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_ip(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline_ms);
/* Keep all normal live infrastructure checks and scope PARTIAL as above. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_wan_default(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline_ms);
/* Normal Off uses a fresh scoped census to render only owned survivors. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_render_off_retirement(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline_ms,
    char *scratch, size_t capacity, size_t *size);

/* Startup-only readback of Ianus IPv4 reservation and stock local/main RPDB
 * rules. No interface, addresses or main-table default are required. EMPTY
 * does not prove LAN, WAN, Direct or ownership. A reserved row or selector
 * conflict returns COLLISION. Incomplete or out-of-namespace reads are UNKNOWN. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_reservation_empty(
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline_ms);

/* Confirmed outage only. The retained creator plan may have lost WAN rows.
 * LAN/AWG identity and stock local/main rules are still required. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_observe_outage_ip(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline_ms);

/* Render exact deletes for the observed surviving subset under caller custody.
 * EMPTY has no batch. Unknown or colliding rows cannot be used for deletion. */
enum ianus_ipv4_runtime_census_result ianus_ipv4_runtime_render_outage_retirement(
    const struct ianus_ipv4_runtime_plan *plan, uint64_t deadline_ms,
    char *scratch, size_t capacity, size_t *size);

#endif
