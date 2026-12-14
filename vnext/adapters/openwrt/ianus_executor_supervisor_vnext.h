#ifndef IANUS_EXECUTOR_SUPERVISOR_VNEXT_H
#define IANUS_EXECUTOR_SUPERVISOR_VNEXT_H

#include "ianus_controller_child_vnext.h"
#include "ianus_executor_ipc_vnext.h"
#include "ianus_openwrt_supervisor.h"

#define IANUS_EXECUTOR_MANAGER_ARGUMENT "--manager"

struct ianus_executor_supervisor_config_vnext {
    ianus_openwrt_supervisor_config_v1 i8; /* Driver supplies the child spawn port. */
    uint64_t boot_id;
    uint64_t initial_runtime_id;
    uint64_t initial_permit_id;
    const char *executable;
    char *const *argv;
    char *const *envp;
};

enum ianus_executor_supervisor_event_kind_vnext {
    IANUS_EXECUTOR_SUPERVISOR_NO_EVENT,
    IANUS_EXECUTOR_SUPERVISOR_STARTED,
    IANUS_EXECUTOR_SUPERVISOR_STOPPED,
    IANUS_EXECUTOR_SUPERVISOR_LAUNCH_FAILED,
    IANUS_EXECUTOR_SUPERVISOR_CHANNEL_FAILED,
    IANUS_EXECUTOR_SUPERVISOR_CUSTODY_LOST,
};

struct ianus_executor_supervisor_event_vnext {
    enum ianus_executor_supervisor_event_kind_vnext kind;
    ianus_normalized_spawn_fact_v1 fact;
    bool new_incident;
    bool terminal;
};

struct ianus_executor_supervisor_projection_vnext {
    ianus_supervisor_coordinator_projection_v1 i8;
    ianus_respawn_permit_v1 launch;
    pid_t child_pid;
    bool terminal;
    bool attached;
    bool ready;
};

struct ianus_executor_supervisor_proof_vnext {
    ianus_respawn_permit_v1 launch;
    ianus_monotonic_stamp verified_at;
    bool cleanup_confirmed;
    bool direct_baseline_confirmed;
    ianus_recovery_disposition_v1 disposition;
    ianus_generation_id generation;
    ianus_operation_id operation;
};

struct ianus_executor_supervisor_vnext {
    struct ianus_controller_child_vnext child;
    struct ianus_executor_ipc_vnext ipc;
    ianus_openwrt_supervisor_v1 *i8;
    ianus_normalized_spawn_fact_v1 last_stop;
    ianus_controller_recovery_ack_v1 pending_ack;
    uint64_t initial_runtime_id;
    uint64_t initial_permit_id;
    ianus_monotonic_stamp spawn_stamp;
    bool session_live;
    bool attached;
    bool ready;
    bool awaiting_ticket;
    bool new_incident;
    bool terminal;
    bool custody_reported;
};

/* Stable, serialized owner storage. Use with a trusted executable and stable
 * argv beginning with argv[0] and --manager. The driver appends the verified
 * supervisor identity. The owner keeps other descriptors CLOEXEC and never reaps the
 * child itself. TERMINAL_READ_SERVICE may return a usable read projection. */
ianus_openwrt_supervisor_result_v1 ianus_executor_supervisor_vnext_init(
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_supervisor_config_vnext *config);
bool ianus_executor_supervisor_vnext_destroy(struct ianus_executor_supervisor_vnext *driver);
bool ianus_executor_supervisor_vnext_start_initial(struct ianus_executor_supervisor_vnext *driver,
    bool cold_start_verified);
enum ianus_executor_supervisor_event_kind_vnext ianus_executor_supervisor_vnext_observe(
    struct ianus_executor_supervisor_vnext *driver, ianus_monotonic_stamp now,
    struct ianus_executor_supervisor_event_vnext *event);
ianus_openwrt_supervisor_result_v1 ianus_executor_supervisor_vnext_project(
    const struct ianus_executor_supervisor_vnext *driver, struct ianus_executor_supervisor_projection_vnext *projection);

/* Supply a fresh ticket from the executor's own cleanup and Direct proof.
 * The driver requires an exact preceding exit or known spawn failure. It
 * preserves the incident on a failed recovery attempt and opens a new one
 * after death of an ordinary or previously recovered manager. */
ianus_openwrt_supervisor_result_v1 ianus_executor_supervisor_vnext_restart(
    struct ianus_executor_supervisor_vnext *driver, const ianus_crash_safety_ticket_v1 *ticket);

/* Optional exact-child signal for owner shutdown or a failed channel. The
 * only terminal process evidence is the subsequent observe/wait result. */
bool ianus_executor_supervisor_vnext_signal(struct ianus_executor_supervisor_vnext *driver,
    const ianus_respawn_permit_v1 *launch, int signal_number);

/* Call attach only after the executor independently verifies the current
 * manager's store attachment and its own native prerequisites. In recovery
 * this only enables the acknowledgement path. Ordinary client handoff in
 * recovery waits for a separately verified RECOVERY_COMPLETE. */
bool ianus_executor_supervisor_vnext_attach(struct ianus_executor_supervisor_vnext *driver,
    const ianus_respawn_permit_v1 *launch, bool verified_attachment);
/* Use only as a borrowed poll descriptor. Do not close it or send/receive
 * directly. Recheck after every lifecycle observation. */
int ianus_executor_supervisor_vnext_channel(const struct ianus_executor_supervisor_vnext *driver);
enum ianus_executor_ipc_result_vnext ianus_executor_supervisor_vnext_send(
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline_ms);
enum ianus_executor_ipc_result_vnext ianus_executor_supervisor_vnext_receive(
    struct ianus_executor_supervisor_vnext *driver, struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline_ms);

/* Compare the received ACK with fresh, current executor evidence. For
 * SAFE_READY provide cleanup and Direct flags with disposition/IDs zero.
 * For RECOVERY_COMPLETE also supply the exact independently confirmed
 * disposition and IDs (zero IDs for confirmed saved-Off Direct). */
bool ianus_executor_supervisor_vnext_acknowledge(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_supervisor_proof_vnext *proof);

#endif
