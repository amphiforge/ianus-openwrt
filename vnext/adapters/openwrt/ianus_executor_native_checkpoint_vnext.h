#ifndef IANUS_EXECUTOR_NATIVE_CHECKPOINT_VNEXT_H
#define IANUS_EXECUTOR_NATIVE_CHECKPOINT_VNEXT_H

#include "ianus_awg_ownership_vnext.h"
#include "ianus_awg_selection_vnext.h"
#include "ianus_fw4_lease_vnext.h"
#include "ianus_network_activation_vnext.h"
#include "ianus_registry_writer_vnext.h"

#define IANUS_EXECUTOR_NATIVE_CHECKPOINT_LIMIT 4096u
#define IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST 32u

/* In-memory decoded form only. The codec serializes explicit fields in
 * network byte order. No pointers, native padding or process-local custody. */
struct ianus_executor_native_checkpoint_vnext {
    struct ianus_awg_lease lease;
    struct ianus_awg_profile_ref profile;
    uint64_t registry_generation;
    uint64_t plan_generation;
    uint8_t registry_sha[IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST];
    uint8_t ip_sha[IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST];
    uint8_t nft_sha[IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST];
    uint8_t dns_sha[IANUS_EXECUTOR_NATIVE_CHECKPOINT_DIGEST];
    uint64_t nft_table;
    struct ianus_ipv4_nft_chain_receipt chains[IANUS_IPV4_NFT_CHAIN_LIMIT];
    uint64_t fw_table, fw_set, fw_forward, fw_nat;
    uint32_t lan_ifindex, wan_ifindex, awg_ifindex, awg_group;
    uint32_t lan_source, wan_source, wan_gateway, awg_source, dns_listener;
    uint8_t lan_prefix, wan_prefix;
    struct ianus_ipv4_runtime_target endpoint;
    size_t health_count;
    struct ianus_ipv4_runtime_target health[2];
    uint32_t jail_pid, master_pid;
    uint64_t jail_birth, master_birth;
};

struct ianus_executor_native_checkpoint_evidence_vnext {
    const struct ianus_registry_state *settings;
    const struct ianus_writer_fingerprint *registry;
    const struct ianus_awg_lease *live_lease;
    struct ianus_awg_profile_ref profile;
    const struct ianus_awg_instance *awg; /* Caller verifies the expected peer without exporting its bytes. */
    const struct ianus_ipv4_runtime_interface *lan;
    const struct ianus_wan_readback_vnext *wan;
    const struct ianus_dns_runtime_policy *dns; /* Rebuilt from verified inputs, never stored verbatim. */
};

/* Scratch must be disjoint and large enough for the existing DNS renderer.
 * Only the already-settled stock ianus DNS instance and Guarded split are
 * supported. The caller holds sole custody and must have observed all owners. */
bool ianus_executor_native_checkpoint_vnext_capture(
    const struct ianus_executor_native_checkpoint_evidence_vnext *,
    const struct ianus_network_activation *, const struct ianus_fw4_lease *,
    char *scratch, size_t scratch_capacity, uint8_t *payload, size_t capacity, size_t *size);

bool ianus_executor_native_checkpoint_vnext_decode(const uint8_t *payload, size_t size,
    struct ianus_executor_native_checkpoint_vnext *);

/* Output is a probe/cleanup witness. Before adopting or mutating anything,
 * the caller must match the journal boot/namespace, exact live AWG lease
 * and peer, fresh LAN/WAN/RU, and re-observe IP, nft, fw4 and DNS separately.
 * No health or traffic proof is inherited. Output changes only on success. */
bool ianus_executor_native_checkpoint_vnext_rebuild(
    const struct ianus_executor_native_checkpoint_vnext *,
    const struct ianus_executor_native_checkpoint_evidence_vnext *,
    char *scratch, size_t scratch_capacity, struct ianus_network_activation *, struct ianus_fw4_lease *);

#endif
