#ifndef IANUS_MANAGER_PUBLICATION_VNEXT_H
#define IANUS_MANAGER_PUBLICATION_VNEXT_H

#include "ianus_executor_ipc_vnext.h"
#include "ianus_registry_store_vnext.h"

struct ianus_manager_publication_vnext {
    uint64_t operation;
    uint64_t last_prepare;
    uint64_t last_grant;
    uint64_t prepare;
    uint64_t grant;
    enum ianus_executor_ipc_publication_outcome_vnext outcome;
    bool pending;
    bool running;
};

struct ianus_manager_publication_request_vnext {
    const struct ianus_registry_state *current;
    const struct ianus_registry_state *candidate; /* NULL for a volatile intent change. */
    struct ianus_writer_bytes original;
    uint8_t *encoded;
    size_t capacity;
    uint64_t operation;
    uint64_t command_sequence;
    uint64_t prior_intent;
    uint64_t candidate_intent;
    uint64_t expires_ms;
    uint64_t observation_deadline_ms;
    enum ianus_command_kind command;
    struct ianus_metadata_id target; /* CONNECT, DELETE or CAPTURE_REPLACE. */
    uint64_t target_revision;
};

struct ianus_manager_publication_port_vnext {
    void *context;
    /* Use the single authenticated IPC session of this launch. Report the
     * submitted PREPARE ordinal even if no GRANT returns. Zero with a failure
     * means proven unsent. Transport uncertainty must keep the launch fenced. */
    enum ianus_executor_ipc_result_vnext (*claim)(void *context,
        const struct ianus_executor_ipc_message_vnext *prepare, uint64_t *prepare_ordinal,
        struct ianus_executor_ipc_message_vnext *grant);
    enum ianus_executor_ipc_result_vnext (*observe)(void *context,
        const struct ianus_executor_ipc_message_vnext *observed, uint64_t deadline_ms);
};

struct ianus_manager_publication_result_vnext {
    enum ianus_writer_outcome writer_outcome; /* Meaningful when writer_called. */
    enum ianus_executor_ipc_publication_outcome_vnext outcome;
    uint64_t prepare_ordinal;
    uint64_t grant_ordinal;
    bool writer_called;
    bool denied_busy; /* Exact BUSY response; no writer or observation, ready for the next command. */
    bool intent_only;
    bool observation_submitted;
};

/* Initialize transaction state to zero once per verified manager launch.
 * The manager holds the existing exclusive writer reservation from before
 * this call through publishing the command ledger/current registry state.
 * Run borrows all buffers only synchronously. The port carries exclusively
 * the typed metadata and fingerprints. An OBSERVED submission grants no
 * native authority and a lost receipt cannot undo a known durable commit. */
struct ianus_manager_publication_result_vnext ianus_manager_publication_vnext_run(
    struct ianus_manager_publication_vnext *publication, struct ianus_registry_store *store,
    struct ianus_registry_writer *writer, const struct ianus_manager_publication_request_vnext *request,
    const struct ianus_manager_publication_port_vnext *port);

/* Call only after independently confirmed executor resolution of exactly
 * this transaction. grant=0 represents a verified ungranted abort.
 * This does not resolve uncertain writer durability or substitute for the
 * executor's native effect admission. Never reset pending state on timeout. */
bool ianus_manager_publication_vnext_confirm(struct ianus_manager_publication_vnext *publication,
    uint64_t operation, uint64_t prepare, uint64_t grant,
    enum ianus_executor_ipc_publication_outcome_vnext outcome);

#endif
