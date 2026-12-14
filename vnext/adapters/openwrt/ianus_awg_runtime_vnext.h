#ifndef IANUS_AWG_RUNTIME_VNEXT_H
#define IANUS_AWG_RUNTIME_VNEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_AWG_RUNTIME_PEER_BYTES 44u

enum ianus_awg_runtime_stage {
    IANUS_AWG_STAGE_NONE,
    IANUS_AWG_STAGE_INPUT,
    IANUS_AWG_STAGE_IDENTITY,
    IANUS_AWG_STAGE_PRE_CREATE_READBACK,
    IANUS_AWG_STAGE_SEALED_INPUT,
    IANUS_AWG_STAGE_CREATE,
    IANUS_AWG_STAGE_CREATE_READBACK,
    IANUS_AWG_STAGE_SETCONF,
    IANUS_AWG_STAGE_PEER_READBACK,
    IANUS_AWG_STAGE_FINAL_READBACK,
    IANUS_AWG_STAGE_COMPLETE,
};

struct ianus_awg_instance {
    char name[16];
    uint64_t namespace_device;
    uint64_t namespace_inode;
    uint32_t group;
    uint32_t ifindex;
    uint8_t public_peer[IANUS_AWG_RUNTIME_PEER_BYTES]; /* Verified in this process only. */
    uint32_t prepared_mark;
    int pending_child; /* Process-local custody, never persist or import. */
    enum ianus_awg_runtime_stage stage; /* Process-local diagnosis, not ownership. */
};

enum ianus_awg_runtime_result {
    IANUS_AWG_RUNTIME_APPLIED,
    IANUS_AWG_RUNTIME_REFUSED,
    IANUS_AWG_RUNTIME_TIMEOUT,
    IANUS_AWG_RUNTIME_UNKNOWN,
    IANUS_AWG_RUNTIME_UNAVAILABLE,
};

/* Fixed stage labels contain no provider output or configuration data. */
const char *ianus_awg_runtime_stage_name(enum ianus_awg_runtime_stage stage);

/* Reserve the stable identity to persist before a native action. The caller
 * owns the namespace's Ianus link lifecycle and chooses a fresh nonzero lease.
 * An ifindex of zero is valid only for this pre-recorded name and group. */
bool ianus_awg_runtime_reserve(uint64_t lease, struct ianus_awg_instance *owned);

/* Apply to a new, down link after durable save. The projected bytes are already
 * validated for single-peer AWG and the current intent. The adapter provides
 * no address, routing, DNS, link-up, handshake, or traffic authority.
 * APPLIED returns the verified instance. UNKNOWN retains the recorded lease.
 * Other outcomes have no surviving candidate created by this call.
 * All deadlines are absolute CLOCK_MONOTONIC milliseconds. A separate bounded
 * cleanup reserve never extends the successful result window. */
enum ianus_awg_runtime_result ianus_awg_runtime_apply(const uint8_t *native, size_t size,
    uint64_t lease, uint64_t deadline_ms, struct ianus_awg_instance *owned);

/* Recheck current intent before creating a link and before launching setconf.
 * An aborted admission cannot be published; revalidate final intent when the
 * operation returns as well. A true permit may leave short controller locks
 * held. Release then runs immediately after submission or the fork attempt,
 * or if the deadline expires before either. A false permit leaves no locks held. */
enum ianus_awg_runtime_result ianus_awg_runtime_apply_guarded(const uint8_t *native, size_t size,
    uint64_t lease, uint64_t deadline_ms, struct ianus_awg_instance *owned,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Inspect returns APPLIED for the exact link identity, REFUSED for proved
 * absence. Other outcomes cannot establish ownership or absence.
 * Match additionally checks the expected public peer. A zero-index witness
 * establishes ownership for inspection/retirement, not a verified application.
 * The controller supplies persisted records only from its own protected store. */
enum ianus_awg_runtime_result ianus_awg_runtime_inspect(const struct ianus_awg_instance *owned,
    uint64_t deadline_ms);
enum ianus_awg_runtime_result ianus_awg_runtime_match(struct ianus_awg_instance *owned,
    const uint8_t *native, size_t size, uint64_t deadline_ms);

/* Observe the exact peer of the current native instance. The marker is a
 * provider value, including zero before a handshake. Only its change within
 * this instance is evidence; age and expiry must use monotonic observations. */
enum ianus_awg_runtime_result ianus_awg_runtime_handshake(struct ianus_awg_instance *owned,
    uint64_t deadline_ms, uint64_t *native_marker);

struct ianus_awg_network_vnext;

/* Read one exact owned peer's numeric IPv4 transport endpoint, including port.
 * No IPv4 projection is established for a missing or IPv6 provider endpoint. */
enum ianus_awg_runtime_result ianus_awg_runtime_endpoint_ipv4(struct ianus_awg_instance *owned,
    uint64_t deadline_ms, uint32_t *address, uint16_t *port);

/* Set the transport mark and validated addresses on an owned down link.
 * The address install avoids connected main-table routes. Failed or revoked
 * work may leave effects on this owned candidate, which remains held. */
enum ianus_awg_runtime_result ianus_awg_runtime_prepare_ipv4(struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, uint32_t transport_mark, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Raise a still-down, prepared owned link after the caller proves its guard. */
enum ianus_awg_runtime_result ianus_awg_runtime_raise_ipv4(struct ianus_awg_instance *owned,
    uint64_t deadline_ms, bool (*permit)(void *), void *context, void (*release)(void *));

/* Prepare and raise when a compatible guard has already been established. */
enum ianus_awg_runtime_result ianus_awg_runtime_start_ipv4(struct ianus_awg_instance *owned,
    const struct ianus_awg_network_vnext *network, uint32_t transport_mark, uint64_t deadline_ms,
    bool (*permit)(void *), void *context, void (*release)(void *));

/* Retire deletes by checked ifindex. APPLIED proves removal; REFUSED proves
 * prior absence in the right namespace. Both clear owned. UNKNOWN retains the
 * witness and any process-local child until scoped recovery can prove closure. */
enum ianus_awg_runtime_result ianus_awg_runtime_retire(struct ianus_awg_instance *owned,
    uint64_t deadline_ms);

#endif
