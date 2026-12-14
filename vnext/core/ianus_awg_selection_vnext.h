#ifndef IANUS_AWG_SELECTION_VNEXT_H
#define IANUS_AWG_SELECTION_VNEXT_H

#include "ianus_registry_metadata_vnext.h"

#define IANUS_AWG_RECOVERY_ATTEMPTS 3u

struct ianus_awg_profile_ref {
    struct ianus_metadata_id id;
    uint64_t revision;
};

struct ianus_awg_attempt {
    struct ianus_awg_profile_ref profile;
    uint64_t intent_revision;
    uint64_t serial;
};

struct ianus_awg_evidence {
    struct ianus_awg_attempt attempt;
    uint64_t native_instance;
};

enum ianus_awg_trigger {
    IANUS_AWG_START,
    IANUS_AWG_MANUAL,
    IANUS_AWG_LOSS,
    IANUS_AWG_RETRY,
};

enum ianus_awg_completion {
    IANUS_AWG_CONFIRMED_WORKING,
    IANUS_AWG_FAILED,
    IANUS_AWG_RETAIN_WORKING,
    IANUS_AWG_UNKNOWN,
};

enum ianus_awg_selection_phase {
    IANUS_AWG_DISABLED,
    IANUS_AWG_SELECTING,
    IANUS_AWG_PENDING,
    IANUS_AWG_WORKING,
    IANUS_AWG_EXHAUSTED,
    IANUS_AWG_STALE,
};

/* One zero-initialized selector per controller epoch. Only the controller
 * serializes access, validates effect receipts, and owns the native leases. */
struct ianus_awg_selection {
    uint64_t intent_revision;
    uint64_t order_revision;
    uint64_t last_serial;
    enum ianus_awg_selection_phase phase;
    enum ianus_awg_trigger trigger;
    struct ianus_awg_profile_ref first;
    unsigned int first_attempts;
    size_t visited_count;
    struct ianus_metadata_id visited[IANUS_METADATA_PROFILE_LIMIT];
    struct ianus_awg_evidence pending;
    struct ianus_awg_evidence working;
    bool initialized;
    bool applied;
};

/* START visits profiles in registry order. The caller may supply one
 * preferred ID from runtime memory to try first at its current revision.
 * MANUAL tries only the exact current profile. LOSS requires the confirmed
 * lost working profile and may use the current intent revision. RETRY
 * requires an exhausted pass and a new authority revision.
 * Automatic passes bind the registry order revision at admission. */
bool ianus_awg_selection_start(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, uint64_t intent_revision,
    enum ianus_awg_trigger trigger, const struct ianus_awg_profile_ref *preferred);

/* Withdraw logical publication rights after a confirmed Off or supersession.
 * Native ownership and resource retirement remain with the controller. */
bool ianus_awg_selection_stop(struct ianus_awg_selection *selection, uint64_t intent_revision);

/* Returns at most one new attempt. While pending, repeated calls are inert.
 * A changed order closes an idle automatic pass before another attempt. */
bool ianus_awg_selection_next(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, uint64_t intent_revision,
    struct ianus_awg_attempt *attempt);

/* The caller supplies a verified application receipt from the owned native
 * instance. Application may be published independently of working evidence. */
bool ianus_awg_selection_applied(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, const struct ianus_awg_evidence *evidence);

/* Confirmed working requires fresh native health and the applied instance
 * within the applicable intent and order. FAILED closes a manual or stale pass
 * and advances an automatic pass after known settlement. RETAIN_WORKING
 * requires fresh proof that the former runtime still works. UNKNOWN keeps
 * the pending attempt even if its order revision changes. Evidence with
 * instance zero precedes identification of a native instance. */
bool ianus_awg_selection_complete(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, const struct ianus_awg_evidence *evidence,
    enum ianus_awg_completion completion);

#endif
