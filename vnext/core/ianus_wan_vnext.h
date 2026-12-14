#ifndef IANUS_WAN_VNEXT_H
#define IANUS_WAN_VNEXT_H

#include <stdbool.h>
#include <stdint.h>

#define IANUS_WAN_DOWN_MS UINT64_C(30000)
#define IANUS_WAN_RECOVERY_MS UINT64_C(5000)

enum ianus_wan_sample_vnext {
    IANUS_WAN_SAMPLE_UNCONFIRMED,
    IANUS_WAN_SAMPLE_UP,
    IANUS_WAN_SAMPLE_DOWN,
};

enum ianus_wan_phase_vnext {
    IANUS_WAN_PHASE_UNCONFIRMED,
    IANUS_WAN_PHASE_UP,
    IANUS_WAN_PHASE_DEGRADED,
    IANUS_WAN_PHASE_OUTAGE,
    IANUS_WAN_PHASE_RECOVERING,
};

enum ianus_wan_transition_vnext {
    IANUS_WAN_TRANSITION_NONE,
    IANUS_WAN_TRANSITION_RETIRE_AWG,
    IANUS_WAN_TRANSITION_REBUILD_POLICY,
};

/* One zero-initialized observation record per controller run. The record is
 * volatile. Changes here do not confer authority to modify a network object. */
struct ianus_wan_vnext {
    enum ianus_wan_phase_vnext phase;
    uint64_t latest_ms;
    uint64_t since_ms;
    uint64_t down_since_ms;
    bool outage_confirmed;
};

/* Ingest a fresh authoritative census. A failed read cannot confirm either
 * timer. Only observed up cancels an armed down timer, while unsuccessful
 * reads interrupt the continuous up proof for recovery. */
enum ianus_wan_transition_vnext ianus_wan_vnext_observe(struct ianus_wan_vnext *wan,
    enum ianus_wan_sample_vnext sample, uint64_t observed_ms);

const char *ianus_wan_vnext_phase_name(enum ianus_wan_phase_vnext phase);

#endif
