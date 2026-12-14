#include "ianus_wan_vnext.h"

enum ianus_wan_transition_vnext ianus_wan_vnext_observe(struct ianus_wan_vnext *wan,
    enum ianus_wan_sample_vnext sample, uint64_t observed_ms)
{
    if (!wan || observed_ms <= wan->latest_ms ||
        (sample != IANUS_WAN_SAMPLE_UP && sample != IANUS_WAN_SAMPLE_DOWN &&
         sample != IANUS_WAN_SAMPLE_UNCONFIRMED))
        return IANUS_WAN_TRANSITION_NONE;

    enum ianus_wan_phase_vnext next;
    if (sample == IANUS_WAN_SAMPLE_UNCONFIRMED) next = IANUS_WAN_PHASE_UNCONFIRMED;
    else if (sample == IANUS_WAN_SAMPLE_DOWN)
        next = wan->outage_confirmed ? IANUS_WAN_PHASE_OUTAGE : IANUS_WAN_PHASE_DEGRADED;
    else
        next = wan->outage_confirmed ? IANUS_WAN_PHASE_RECOVERING : IANUS_WAN_PHASE_UP;

    wan->latest_ms = observed_ms;
    if (sample == IANUS_WAN_SAMPLE_UP) wan->down_since_ms = 0u;
    else if (sample == IANUS_WAN_SAMPLE_DOWN && wan->down_since_ms == 0u) wan->down_since_ms = observed_ms;
    if (wan->phase != next || wan->since_ms == 0u) {
        wan->phase = next;
        wan->since_ms = observed_ms;
    }

    const uint64_t elapsed = observed_ms - wan->since_ms;
    if (next == IANUS_WAN_PHASE_DEGRADED && observed_ms - wan->down_since_ms >= IANUS_WAN_DOWN_MS) {
        wan->phase = IANUS_WAN_PHASE_OUTAGE;
        wan->since_ms = observed_ms;
        wan->outage_confirmed = true;
        return IANUS_WAN_TRANSITION_RETIRE_AWG;
    }
    if (next == IANUS_WAN_PHASE_RECOVERING && elapsed >= IANUS_WAN_RECOVERY_MS) {
        wan->phase = IANUS_WAN_PHASE_UP;
        wan->since_ms = observed_ms;
        wan->outage_confirmed = false;
        return IANUS_WAN_TRANSITION_REBUILD_POLICY;
    }
    return IANUS_WAN_TRANSITION_NONE;
}

const char *ianus_wan_vnext_phase_name(enum ianus_wan_phase_vnext phase)
{
    switch (phase) {
    case IANUS_WAN_PHASE_UP: return "up";
    case IANUS_WAN_PHASE_DEGRADED: return "degraded";
    case IANUS_WAN_PHASE_OUTAGE: return "outage";
    case IANUS_WAN_PHASE_RECOVERING: return "recovering";
    case IANUS_WAN_PHASE_UNCONFIRMED: return "unconfirmed";
    }
    return "unconfirmed";
}
