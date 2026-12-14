#ifndef IANUS_EXECUTOR_IPC_VNEXT_H
#define IANUS_EXECUTOR_IPC_VNEXT_H

#include "ianus_supervisor_coordinator.h"
#include "ianus_command_service_vnext.h"

enum ianus_executor_ipc_role_vnext {
    IANUS_EXECUTOR_IPC_EXECUTOR,
    IANUS_EXECUTOR_IPC_MANAGER,
};

enum ianus_executor_ipc_kind_vnext {
    IANUS_EXECUTOR_IPC_STATUS = 1,
    IANUS_EXECUTOR_IPC_TAKE_CLIENT,
    IANUS_EXECUTOR_IPC_MANAGER_ACK,
    IANUS_EXECUTOR_IPC_NATIVE_ATTACHED,
    IANUS_EXECUTOR_IPC_STATUS_RESULT,
    IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE,
    IANUS_EXECUTOR_IPC_PUBLICATION_GRANT,
    IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED,
    IANUS_EXECUTOR_IPC_MANAGER_ATTACHED,
    IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED,
    IANUS_EXECUTOR_IPC_PUBLICATION_BUSY,
    IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY,
    IANUS_EXECUTOR_IPC_NATIVE_APPLICATION,
};

#define IANUS_EXECUTOR_IPC_SHA256_BYTES 32u

enum ianus_executor_ipc_publication_outcome_vnext {
    IANUS_EXECUTOR_IPC_PUBLICATION_NONE,
    IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED,
    IANUS_EXECUTOR_IPC_PUBLICATION_ABORTED,
    IANUS_EXECUTOR_IPC_PUBLICATION_UNCERTAIN,
};

struct ianus_executor_ipc_publication_vnext {
    enum ianus_command_kind command;
    struct ianus_metadata_id target; /* CONNECT, DELETE or CAPTURE_REPLACE. */
    uint64_t target_revision;
    uint64_t command_sequence; /* Manager's public command sequence. May precede another publication. */
    uint64_t prior_generation;
    uint64_t candidate_generation;
    uint64_t prior_intent;
    uint64_t candidate_intent;
    uint64_t expires_ms;
    uint8_t prior_sha256[IANUS_EXECUTOR_IPC_SHA256_BYTES];
    uint8_t candidate_sha256[IANUS_EXECUTOR_IPC_SHA256_BYTES];
    enum ianus_executor_ipc_publication_outcome_vnext outcome;
};

enum ianus_executor_ipc_result_vnext {
    IANUS_EXECUTOR_IPC_OK,
    IANUS_EXECUTOR_IPC_AGAIN,
    IANUS_EXECUTOR_IPC_EXPIRED,
    IANUS_EXECUTOR_IPC_REFUSED,
    IANUS_EXECUTOR_IPC_CLOSED,
    IANUS_EXECUTOR_IPC_SYSTEM,
};

struct ianus_executor_ipc_message_vnext {
    enum ianus_executor_ipc_kind_vnext kind;
    int client; /* TAKE_CLIENT and NATIVE_STATUS_QUERY only. Otherwise -1. */
    ianus_controller_ack_kind_v1 ack_kind; /* MANAGER_ACK only, zero otherwise. */
    ianus_recovery_disposition_v1 disposition;
    enum ianus_command_application application; /* RESOLVED and NATIVE_APPLICATION only. */
    /* Absolute deadline for NATIVE_STATUS_QUERY, intent revision for NATIVE_APPLICATION. */
    ianus_monotonic_stamp stamp;
    ianus_generation_id generation;
    ianus_operation_id operation; /* NATIVE_ATTACHED carries the verified owner intent revision here. */
    uint64_t response_to; /* STATUS_RESULT, GRANT, OBSERVED and RESOLVED echo the received ordinal. */
    uint64_t ordinal; /* Filled by receive. Send assigns the next ordinal. */
    struct ianus_executor_ipc_publication_vnext publication;
    uint8_t registry_sha256[IANUS_EXECUTOR_IPC_SHA256_BYTES]; /* MANAGER_ATTACHED only. */
};

/* MANAGER_ATTACHED reports the manager's attached registry generation,
 * SHA-256 and monotonic stamp. The executor independently verifies current
 * storage and startup evidence before authorizing work. */

/* PREPARE and OBSERVED originate from the manager; GRANT and RESOLVED from the executor.
 * The operation is its nonzero sequence on this launch. PREPARE has no
 * response_to, GRANT refers to PREPARE, and OBSERVED refers to GRANT.
 * BUSY is an exact PREPARE response that ends the exchange before GRANT.
 * RESOLVED refers to the exact OBSERVED ordinal and echoes its operation,
 * transition, expiry and committed/aborted outcome. Correlate PREPARE and
 * GRANT at the caller. Send RESOLVED only after independent terminal proof.
 * Expiry bounds authority, and transport never proves durability. */

struct ianus_executor_ipc_vnext {
    ianus_respawn_permit_v1 identity;
    int channel;
    enum ianus_executor_ipc_role_vnext role;
    uint64_t sent;
    uint64_t received;
    uint64_t last_prepare_operation;
    struct ianus_executor_ipc_message_vnext pending_prepare;
    struct ianus_executor_ipc_message_vnext pending_grant;
    uint64_t observed_ordinal;
    uint64_t observed_operation;
    struct ianus_executor_ipc_publication_vnext observed_publication;
    bool failed;
};

/* Both peers receive the same trusted launch identity out of band. Ordinary
 * startup uses attempt and incident zero with fresh nonzero runtime/permit
 * IDs. Recovery uses the exact permit charged by the supervisor. This single-threaded
 * session borrows one private connected AF_UNIX SOCK_SEQPACKET endpoint.
 * Init makes the inherited child endpoint close-on-exec. The owner closes it. */
bool ianus_executor_ipc_vnext_init(struct ianus_executor_ipc_vnext *session, int channel,
    enum ianus_executor_ipc_role_vnext role, const ianus_respawn_permit_v1 *identity);

/* Nonblocking. Deadlines are absolute CLOCK_MONOTONIC milliseconds. AGAIN
 * indicates no progress. OK from send means the record was submitted, not
 * accepted or applied. TAKE_CLIENT borrows the sender's fd, which the caller
 * closes after successful submission. Never replay an already submitted item.
 * For STATUS_RESULT the manager checks response_to against its pending STATUS. */
enum ianus_executor_ipc_result_vnext ianus_executor_ipc_vnext_send(
    struct ianus_executor_ipc_vnext *session, const struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline_ms);

/* Successful TAKE_CLIENT transfers one connected, CLOEXEC AF_UNIX stream to
 * the caller, which still verifies the original client's credentials and
 * command at admission. A malformed record poisons the session and releases
 * any received FDs. Failure never changes message. ACK and native attachment
 * are transport facts. The caller verifies child spawn and native evidence
 * independently before granting any readiness, publication or recovery. */
enum ianus_executor_ipc_result_vnext ianus_executor_ipc_vnext_receive(
    struct ianus_executor_ipc_vnext *session, struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline_ms);

#endif
