#ifndef IANUS_WAN_OBSERVER_VNEXT_H
#define IANUS_WAN_OBSERVER_VNEXT_H

#include "ianus_wan_vnext.h"
#include "ianus_ipv4_policy_vnext.h"

#include <stddef.h>

#define IANUS_WAN_DEVICE_BYTES 16u
#define IANUS_WAN_DNS_LIMIT 8u

struct ianus_wan_observer_vnext {
    int pending_child; /* Exact process-local custody. Start zeroed. */
};

struct ianus_wan_readback_vnext {
    enum ianus_wan_sample_vnext sample;
    uint64_t observed_ms;
    unsigned int ifindex;
    char device[IANUS_WAN_DEVICE_BYTES];
    uint32_t source_address;
    uint32_t gateway;
    uint8_t source_prefix;
    bool dns_confirmed;
    size_t dns_count;
    uint32_t dns[IANUS_WAN_DNS_LIMIT];
};

/* Read the selected OpenWrt WAN. Up requires agreeing netifd and kernel facts.
 * A provider/schema/read error is unconfirmed, never an empty DNS list or a
 * new down event. The deadline is absolute CLOCK_MONOTONIC milliseconds. */
void ianus_wan_observer_vnext_read(struct ianus_wan_observer_vnext *reader, uint64_t deadline_ms,
    struct ianus_wan_readback_vnext *out);

/* A LAN snapshot is independently verified against netifd and the kernel.
 * It carries source, prefix and device only. */
bool ianus_lan_observer_vnext_read(struct ianus_wan_observer_vnext *reader, uint64_t deadline_ms,
    struct ianus_wan_readback_vnext *out);

/* Same-executable subprocess for the stock system DNS client. The parent
 * enforces the original monotonic deadline; the subprocess cannot publish. */
/* A nonzero required address must appear in the current answer. */
bool ianus_native_resolve_ipv4(struct ianus_wan_observer_vnext *reader, const char *hostname,
    uint32_t required, uint64_t deadline_ms, uint32_t *address);
/* Prefer a retained address in one answer without excluding new addresses. */
bool ianus_native_prefer_ipv4(struct ianus_wan_observer_vnext *reader, const char *hostname,
    uint32_t preferred, uint64_t deadline_ms, uint32_t *address);
int ianus_native_resolver_entry(const char *hostname, const char *required);
int ianus_native_resolver_prefer_entry(const char *hostname, const char *preferred);

/* One guarded startup adoption of the immutable installed RU dataset. A
 * native setup error is separate from a verified missing or corrupt asset. */
enum ianus_ipv4_input_vnext ianus_native_load_ru(struct ianus_wan_observer_vnext *reader,
    uint64_t deadline_ms);

/* Verify the installed RU set against the pinned asset without loading it. */
enum ianus_ipv4_input_vnext ianus_native_verify_ru(struct ianus_wan_observer_vnext *reader,
    uint64_t deadline_ms);

#endif
