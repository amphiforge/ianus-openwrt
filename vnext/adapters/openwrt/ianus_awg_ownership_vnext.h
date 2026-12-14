#ifndef IANUS_AWG_OWNERSHIP_VNEXT_H
#define IANUS_AWG_OWNERSHIP_VNEXT_H

#include "ianus_registry_metadata_vnext.h"

struct ianus_awg_lease {
    uint64_t number;
    struct ianus_metadata_id original;
    uint64_t namespace_device;
    uint64_t namespace_inode;
};

enum ianus_awg_slot { IANUS_AWG_PROPOSED, IANUS_AWG_LIVE, IANUS_AWG_RETIRING };
enum ianus_awg_record { IANUS_AWG_RECORD_ABSENT, IANUS_AWG_RECORD_HELD, IANUS_AWG_RECORD_UNKNOWN };

/* This directory is a verified private run directory with a single held lock.
 * Records contain only public local identities and persist across controller
 * restart, within the lifetime of the kernel network namespace. */
enum ianus_awg_record ianus_awg_lease_read(int dir, enum ianus_awg_slot, struct ianus_awg_lease *);
bool ianus_awg_lease_create(int dir, const struct ianus_awg_lease *);
bool ianus_awg_lease_promote(int dir, const struct ianus_awg_lease *);
bool ianus_awg_lease_defer_live(int dir, const struct ianus_awg_lease *);
bool ianus_awg_lease_remove(int dir, enum ianus_awg_slot, const struct ianus_awg_lease *);

#endif
