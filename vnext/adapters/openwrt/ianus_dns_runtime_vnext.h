#ifndef IANUS_DNS_RUNTIME_VNEXT_H
#define IANUS_DNS_RUNTIME_VNEXT_H

#include "ianus_registry_codec_vnext.h"

#define IANUS_DNS_RUNTIME_PROFILE_LIMIT 8u
#define IANUS_DNS_RUNTIME_WAN_LIMIT 8u
#define IANUS_DNS_RUNTIME_POOL_LIMIT (IANUS_DNS_RUNTIME_PROFILE_LIMIT + 2u)
#define IANUS_DNS_RUNTIME_ENDPOINT_LIMIT 2u
#define IANUS_DNS_RUNTIME_CONFIG_LIMIT (640u * 1024u)
#define IANUS_DNS_RUNTIME_DIRECTORY "/tmp/ianus-vnext/dns.d"
#define IANUS_DNS_RUNTIME_FRAGMENT "policy.conf"

enum ianus_dns_runtime_mode {
    IANUS_DNS_RUNTIME_DIRECT,
    IANUS_DNS_RUNTIME_GUARDED,
    IANUS_DNS_RUNTIME_NO_UPSTREAM,
    IANUS_DNS_RUNTIME_RECOVERY,
};

struct ianus_dns_runtime_pool {
    size_t count;
    uint32_t addresses[IANUS_DNS_RUNTIME_POOL_LIMIT];
};

struct ianus_dns_runtime_policy {
    enum ianus_dns_runtime_mode mode;
    bool direct_public_fallback;
    const struct ianus_registry_dns *wan_suffixes;
    size_t endpoint_count;
    struct ianus_registry_dns_suffix endpoints[IANUS_DNS_RUNTIME_ENDPOINT_LIMIT];
    struct ianus_dns_runtime_pool profile;
    struct ianus_dns_runtime_pool wan;
    const char *awg_device;
    const char *wan_device;
    uint32_t awg_source;
    uint32_t wan_source;
    uint32_t local_listener;
};

struct ianus_dns_runtime_roles {
    struct ianus_dns_runtime_pool awg;
    struct ianus_dns_runtime_pool wan;
    uint32_t awg_source;
    uint32_t wan_source;
};

enum ianus_dns_runtime_result {
    IANUS_DNS_RUNTIME_APPLIED,
    IANUS_DNS_RUNTIME_REFUSED,
    IANUS_DNS_RUNTIME_TIMEOUT,
    IANUS_DNS_RUNTIME_UNKNOWN,
    IANUS_DNS_RUNTIME_UNAVAILABLE,
    IANUS_DNS_RUNTIME_WAITING,
};

enum ianus_dns_runtime_stage {
    IANUS_DNS_STAGE_NONE,
    IANUS_DNS_STAGE_POLICY,
    IANUS_DNS_STAGE_SERVICE,
    IANUS_DNS_STAGE_SYNTAX,
    IANUS_DNS_STAGE_DISPATCH,
    IANUS_DNS_STAGE_RETIREMENT,
    IANUS_DNS_STAGE_READBACK,
    IANUS_DNS_STAGE_COMPLETE,
};

struct ianus_dns_runtime {
    int pending_child; /* Process-local custody. Initialize the structure to zero. */
    enum ianus_dns_runtime_stage stage;
    bool unresolved_effect; /* Refreshing a configuration is barred after ambiguous dispatch. */
    int jail_pid;
    int master_pid;
    uint64_t jail_start;
    uint64_t master_start;
};

/* IPv4 fields use registry order (192.0.2.1 = 0xc0000201).
 * Device names and sources denote already authorized egress paths. Match
 * DNS traffic on source + destination + UDP/TCP port 53 and the required
 * egress role. The returned pools include the two public AWG addresses.
 * DIRECT may append a public WAN reserve when explicitly enabled. The flag
 * has no effect on any other mode.
 * RECOVERY allows only validated WAN masks and up to two approved endpoint
 * domains. It has no default upstream and requires empty AWG fields.
 * On refusal, discard scratch; size and roles are published only on success. */
bool ianus_dns_runtime_render(const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, size_t *size, struct ianus_dns_runtime_roles *roles);

/* The caller serializes use of each state and owns the sole managed directory.
 * Restart the one already-provisioned stock dnsmasq instance. APPLIED proves
 * old PID-namespace retirement and exact live configuration readback, while
 * the caller owns routing, client and current-generation publication checks.
 * The guard may retain short caller locks until release, immediately after
 * dispatch. Failed post-dispatch observation keeps the unresolved effect.
 * The deadline is an absolute CLOCK_MONOTONIC millisecond value. */
enum ianus_dns_runtime_result ianus_dns_runtime_restart(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Fresh, bounded readback of the same successful restart generation and
 * configuration. Disappearance, replacement or unreadable state is UNKNOWN. */
enum ianus_dns_runtime_result ianus_dns_runtime_observe(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline_ms);

/* Startup witness for an exact installed Direct or No Upstream policy.
 * Initialize state to zero. APPLIED publishes the observed stock jailed
 * generation as a COMPLETE state usable by observe(). WAITING identifies a
 * valid procd response in which the named service has yet to start.
 * On failure retain state so a later bounded call may reap a pending read-only helper.
 * This proves current DNS state and confers no authority to recover a
 * possibly interrupted network mutation. */
enum ianus_dns_runtime_result ianus_dns_runtime_vnext_observe_boot(struct ianus_dns_runtime *state,
    const char *instance, const struct ianus_dns_runtime_policy *policy,
    char *scratch, size_t capacity, uint64_t deadline_ms);

const char *ianus_dns_runtime_stage_name(enum ianus_dns_runtime_stage stage);

#endif
