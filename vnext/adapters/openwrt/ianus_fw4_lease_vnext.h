#ifndef IANUS_FW4_LEASE_VNEXT_H
#define IANUS_FW4_LEASE_VNEXT_H

#include "ianus_ipv4_runtime_vnext.h"

enum ianus_fw4_lease_result {
    IANUS_FW4_LEASE_EMPTY,
    IANUS_FW4_LEASE_ACTIVE,
    IANUS_FW4_LEASE_REFUSED,
    IANUS_FW4_LEASE_UNKNOWN,
    IANUS_FW4_LEASE_BUSY,
};

struct ianus_fw4_lease {
    uint64_t namespace_device;
    uint64_t namespace_inode;
    uint64_t table_handle;
    uint64_t set_handle;
    uint64_t forward_handle;
    uint64_t nat_handle;
    uint32_t lan_ifindex;
    uint32_t awg_ifindex;
    uint32_t wan_ifindex;
    char lan[16];
    char awg[16];
    char wan[16];
    int pending_child;
    int pending_lock;
    bool prepared;
    bool insert_dispatched;
    bool delete_dispatched;
    bool retired;
};

/* Keep the exclusive Ianus writer and exact AWG owner throughout. A zeroed
 * receipt may prepare only against a verified empty packaged set. Observe
 * compares the same native object identities and exact element contents. */
enum ianus_fw4_lease_result ianus_fw4_lease_prepare(struct ianus_fw4_lease *lease,
    const struct ianus_ipv4_runtime_request *request, uint64_t deadline_ms);
enum ianus_fw4_lease_result ianus_fw4_lease_observe(struct ianus_fw4_lease *lease, uint64_t deadline_ms);

/* Recheck a retained lease after WAN return. Under the native FW4 lock,
 * require the original table and set, exact live tuple and links, and a
 * complete valid graph. Call before_refresh before replacing changed rule
 * handles in the receipt. The callback must not reenter FW4. */
enum ianus_fw4_lease_result ianus_fw4_lease_revalidate(struct ianus_fw4_lease *lease, uint64_t deadline_ms,
    bool (*before_refresh)(void *), void *context);

/* Census under FW4's native lock. EMPTY means the dedicated package
 * set exists, is exact and has no element. Use a zeroed scratch receipt and
 * retain it until the bounded reader has been reaped. */
enum ianus_fw4_lease_result ianus_fw4_lease_absence(struct ianus_fw4_lease *probe,
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline_ms);

/* Initial attachment only. BUSY identifies contention on the verified FW4
 * lock before starting the census. The caller owns any bounded retry. */
enum ianus_fw4_lease_result ianus_fw4_lease_vnext_initial_absence(struct ianus_fw4_lease *probe,
    uint64_t namespace_device, uint64_t namespace_inode, uint64_t deadline_ms);

/* On exact ACTIVE readback, invoke publish once while holding FW4's native
 * lock. The synchronous callback checks its own intent and deadline and must
 * not reenter FW4. A declined publication returns REFUSED. */
enum ianus_fw4_lease_result ianus_fw4_lease_observe_then(struct ianus_fw4_lease *lease, uint64_t deadline_ms,
    bool (*publish)(void *), void *context);

/* Install only after exact classifier readback. It supplies the LAN subnet
 * scope and the reserved mark consumed by the packaged rules. Revoke before
 * classifier/IP/AWG retirement. Permit holds short intent locks through fork.
 * Unknown retains the receipt. Observe/revoke may settle an ambiguous add;
 * an ambiguous delete is never retried. */
enum ianus_fw4_lease_result ianus_fw4_lease_install(struct ianus_fw4_lease *lease,
    uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));
enum ianus_fw4_lease_result ianus_fw4_lease_revoke(struct ianus_fw4_lease *lease,
    uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* Reap a pending child and release its lock. Does not settle the receipt. */
bool ianus_fw4_lease_reap(struct ianus_fw4_lease *lease);

#endif
