#ifndef IANUS_EXECUTOR_ENTRY_VNEXT_H
#define IANUS_EXECUTOR_ENTRY_VNEXT_H

#include "ianus_executor_supervisor_vnext.h"

#define IANUS_EXECUTOR_ENTRY_STATUS_LIMIT 131072u

struct ianus_executor_entry_proof {
    ianus_generation_id generation;
    uint8_t registry_sha256[IANUS_EXECUTOR_IPC_SHA256_BYTES];
};

/* Hooks run on the manager reactor and must return promptly. Worker threads
 * can use an application mailbox; only entry owns the IPC session. */
struct ianus_executor_entry_manager_control {
    /* False closes the epoch after a worker detects transport uncertainty. */
    bool (*alive)(void *context);
    /* Accept the exact owner's intent revision, including zero, once per
     * launch before any client is admitted or recovery readiness is sent. */
    bool (*native_attached)(void *context, uint64_t intent_revision);
    /* Receives one authenticated client. True transfers exclusive custody. */
    bool (*admit_client)(void *context, int client_fd);
    /* GRANT, RESOLVED or BUSY. False terminates the exact manager session. */
    bool (*on_input)(void *context, const struct ianus_executor_ipc_message_vnext *message);
    /* Takes a queued PREPARE or OBSERVED. The deadline is for transport;
     * OBSERVED may report after the publication authorization expired. */
    bool (*next_output)(void *context, struct ianus_executor_ipc_message_vnext *message,
        uint64_t *send_deadline_ms);
    void (*outcome)(void *context, enum ianus_executor_ipc_result_vnext result, uint64_t ordinal);
    /* Called after channel close, before returning, to wake any waiters. */
    void (*closed)(void *context);
};

struct ianus_executor_entry_application {
    void *context;
    /* Independent read-only verification in each process. The executor must
     * also establish its ordinary startup prerequisites. Hooks are bounded
     * by the supplied absolute monotonic deadline. */
    bool (*attach)(void *context, uint64_t deadline_ms, struct ianus_executor_entry_proof *proof);
    /* A redacted JSON object with no terminating newline. Manager only. */
    bool (*status)(void *context, uint64_t deadline_ms, char *payload, size_t capacity, size_t *size);
    const struct ianus_executor_entry_manager_control *control; /* Optional, manager only. */
};

struct ianus_executor_entry_recovery {
    /* Fence the old epoch and independently settle cleanup and Direct.
     * Called after exact wait/reap or a classified launch failure only. */
    bool (*ticket)(void *context, const struct ianus_executor_supervisor_event_vnext *event,
        uint64_t deadline_ms, ianus_crash_safety_ticket_v1 *ticket);
    /* Called only after the new manager and executor agree on the registry. */
    bool (*reattach)(void *context, const ianus_respawn_permit_v1 *launch,
        const struct ianus_executor_entry_proof *registry, uint64_t deadline_ms);
    /* Independently verify native facts. COMPLETE is verified once for the
     * manager's STATUS request and again after its correlated ACK. Pass a
     * fresh proof, never copy fields from a received acknowledgment. */
    bool (*verify)(void *context, const ianus_respawn_permit_v1 *launch,
        ianus_controller_ack_kind_v1 kind, uint64_t deadline_ms,
        struct ianus_executor_supervisor_proof_vnext *proof);
    /* Read-only terminal status, redacted JSON. Do not assert Direct if its
     * evidence remains unresolved. */
    bool (*terminal_status)(void *context, uint64_t deadline_ms, char *payload,
        size_t capacity, size_t *size);
};

struct ianus_executor_entry_config {
    struct ianus_executor_supervisor_config_vnext supervisor;
    struct ianus_executor_entry_application application;
    int listener_fd; /* Borrowed, stable, listening AF_UNIX stream, CLOEXEC and nonblocking. */
    uid_t client_uid;
    const struct ianus_executor_entry_recovery *recovery; /* Optional. */
    bool (*stopping)(void *context);
    void (*observe)(void *context, const struct ianus_executor_supervisor_event_vnext *event);
    /* After native reattachment, read the current intent for this launch.
     * NATIVE_ATTACHED reuses operation.value for this revision only. An
     * attachment-only application without this hook sends revision zero. */
    bool (*native_intent)(void *context, const ianus_respawn_permit_v1 *launch,
        uint64_t deadline_ms, uint64_t *intent_revision);
    /* PREPARE or OBSERVED from the serving manager only. May send a reply
     * through driver on this reactor, without retaining driver or message.
     * False fences the session and initiates exact reap. */
    bool (*on_control)(void *context, struct ianus_executor_supervisor_vnext *driver,
        const struct ianus_executor_ipc_message_vnext *message, uint64_t deadline_ms);
    /* Nonblocking flush of exact native observations belonging to the serving epoch. */
    bool (*flush)(void *context, struct ianus_executor_supervisor_vnext *driver, uint64_t deadline_ms);
};

/* Bounded startup with optional supervisor recovery through independently verified
 * callbacks. Returns 0 after requested stop and exact reap, 1 on failure.
 * The caller retains the stable listener. */
int ianus_executor_entry_run(const struct ianus_executor_entry_config *config);
/* Called with the exact launch identity appended after the trusted --manager
 * and any configured application arguments. FD 3 is owned by this entry after parent authentication.
 * The manager admits clients of its own effective UID only. */
int ianus_executor_entry_manager(const char *launch_argument,
    const struct ianus_executor_entry_application *application);

#endif
