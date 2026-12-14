#define _POSIX_C_SOURCE 200809L
#include "ianus_executor_supervisor_vnext.h"

#include <signal.h>
#include <string.h>

static bool same_launch(const ianus_respawn_permit_v1 *a, const ianus_respawn_permit_v1 *b)
{
    return a && b && a->contract_version == b->contract_version && a->boot_id == b->boot_id &&
        a->incident_id == b->incident_id && a->attempt == b->attempt &&
        a->runtime_id == b->runtime_id && a->permit_id == b->permit_id;
}

static void clear_session(struct ianus_executor_supervisor_vnext *driver)
{
    driver->session_live = false;
    driver->attached = false;
    driver->ready = false;
    driver->pending_ack = (ianus_controller_recovery_ack_v1){0};
    driver->ipc = (struct ianus_executor_ipc_vnext){.channel = -1};
}

ianus_openwrt_supervisor_result_v1 ianus_executor_supervisor_vnext_init(
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_supervisor_config_vnext *config)
{
    if (!driver || !config || !config->argv || !config->argv[0] || !config->argv[1] ||
        strcmp(config->argv[1], IANUS_EXECUTOR_MANAGER_ARGUMENT) != 0 || !config->initial_runtime_id ||
        !config->initial_permit_id || config->initial_runtime_id >= config->i8.first_runtime_id ||
        config->initial_permit_id >= config->i8.first_permit_id)
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    *driver = (struct ianus_executor_supervisor_vnext){
        .initial_runtime_id = config->initial_runtime_id, .initial_permit_id = config->initial_permit_id,
    };
    clear_session(driver);
    if (!ianus_controller_child_vnext_init(&driver->child, config->boot_id,
            config->executable, config->argv, config->envp) ||
        !ianus_controller_child_vnext_enable_identity_argument(&driver->child))
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    ianus_openwrt_supervisor_config_v1 i8 = config->i8;
    i8.spawn = ianus_controller_child_vnext_port(&driver->child);
    const ianus_openwrt_supervisor_result_v1 result =
        ianus_openwrt_supervisor_v1_create(&i8, config->boot_id, &driver->i8);
    driver->terminal = result == IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE;
    return result;
}

bool ianus_executor_supervisor_vnext_destroy(struct ianus_executor_supervisor_vnext *driver)
{
    if (!driver || driver->child.pid > 0 || driver->child.pending || driver->child.reserved ||
        driver->child.custody_lost) return false;
    if (driver->i8) ianus_openwrt_supervisor_v1_destroy(driver->i8);
    *driver = (struct ianus_executor_supervisor_vnext){0};
    return true;
}

ianus_openwrt_supervisor_result_v1 ianus_executor_supervisor_vnext_project(
    const struct ianus_executor_supervisor_vnext *driver, struct ianus_executor_supervisor_projection_vnext *projection)
{
    if (!driver || !driver->i8 || !projection) return IANUS_OPENWRT_SUPERVISOR_INVALID;
    struct ianus_executor_supervisor_projection_vnext next = {
        .launch = driver->child.permit, .child_pid = driver->child.custody_lost ? 0 : driver->child.pid,
        .attached = driver->attached, .ready = driver->ready,
    };
    const ianus_openwrt_supervisor_result_v1 result = ianus_openwrt_supervisor_v1_project(driver->i8, &next.i8);
    if (result != IANUS_OPENWRT_SUPERVISOR_OK && result != IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE)
        return result;
    next.terminal = driver->terminal || next.i8.phase == IANUS_SUPERVISOR_COORDINATOR_TERMINAL ||
        result == IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE;
    if (next.terminal) {
        next.ready = false;
        next.attached = false;
    }
    *projection = next;
    return next.terminal ? IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE : IANUS_OPENWRT_SUPERVISOR_OK;
}

bool ianus_executor_supervisor_vnext_start_initial(struct ianus_executor_supervisor_vnext *driver,
    bool cold_start_verified)
{
    struct ianus_executor_supervisor_projection_vnext state;
    return cold_start_verified &&
        ianus_executor_supervisor_vnext_project(driver, &state) == IANUS_OPENWRT_SUPERVISOR_OK &&
        state.i8.ledger.phase == IANUS_SUPERVISOR_PHASE_IDLE && !state.i8.ledger.incident_present &&
        ianus_controller_child_vnext_start_initial(&driver->child, driver->initial_runtime_id,
            driver->initial_permit_id);
}

static void observe_stop(struct ianus_executor_supervisor_vnext *driver,
    struct ianus_executor_supervisor_event_vnext *event)
{
    clear_session(driver);
    driver->last_stop = event->fact;
    struct ianus_executor_supervisor_projection_vnext state;
    const ianus_openwrt_supervisor_result_v1 result = ianus_executor_supervisor_vnext_project(driver, &state);
    driver->awaiting_ticket = true;
    driver->new_incident = event->fact.attempt == 0u;
    if (result != IANUS_OPENWRT_SUPERVISOR_OK) {
        driver->terminal = true;
    } else if (event->fact.attempt != 0u) {
        if (state.i8.phase == IANUS_SUPERVISOR_COORDINATOR_RECOVERED) {
            driver->new_incident = true;
        } else if (ianus_openwrt_supervisor_v1_observe_spawn(driver->i8, &event->fact) != IANUS_OPENWRT_SUPERVISOR_OK) {
            driver->terminal = true;
        }
    }
    event->new_incident = driver->new_incident;
    event->terminal = driver->terminal;
}

enum ianus_executor_supervisor_event_kind_vnext ianus_executor_supervisor_vnext_observe(
    struct ianus_executor_supervisor_vnext *driver, ianus_monotonic_stamp now,
    struct ianus_executor_supervisor_event_vnext *event)
{
    if (!driver || !driver->i8 || !event) return IANUS_EXECUTOR_SUPERVISOR_NO_EVENT;
    *event = (struct ianus_executor_supervisor_event_vnext){.terminal = driver->terminal};
    const enum ianus_controller_child_observation_vnext observed =
        ianus_controller_child_vnext_observe(&driver->child, now, &event->fact);
    if (observed == IANUS_CONTROLLER_CHILD_NO_FACT) return IANUS_EXECUTOR_SUPERVISOR_NO_EVENT;
    if (observed == IANUS_CONTROLLER_CHILD_CUSTODY_LOST) {
        clear_session(driver);
        driver->terminal = true;
        event->terminal = true;
        if (driver->custody_reported) return IANUS_EXECUTOR_SUPERVISOR_NO_EVENT;
        driver->custody_reported = true;
        return event->kind = IANUS_EXECUTOR_SUPERVISOR_CUSTODY_LOST;
    }
    if (event->fact.kind == IANUS_SPAWN_STARTED) {
        const ianus_respawn_permit_v1 *launch = &driver->child.permit;
        if (event->fact.attempt != 0u &&
            ianus_openwrt_supervisor_v1_observe_spawn(driver->i8, &event->fact) != IANUS_OPENWRT_SUPERVISOR_OK)
            driver->terminal = true;
        driver->spawn_stamp = event->fact.observation_stamp;
        const int channel = ianus_controller_child_vnext_channel(&driver->child, launch);
        driver->session_live = !driver->terminal &&
            ianus_executor_ipc_vnext_init(&driver->ipc, channel, IANUS_EXECUTOR_IPC_EXECUTOR, launch);
        event->terminal = driver->terminal;
        return event->kind = driver->session_live ? IANUS_EXECUTOR_SUPERVISOR_STARTED :
            IANUS_EXECUTOR_SUPERVISOR_CHANNEL_FAILED;
    }
    event->kind = event->fact.kind == IANUS_SPAWN_FAILED ?
        IANUS_EXECUTOR_SUPERVISOR_LAUNCH_FAILED : IANUS_EXECUTOR_SUPERVISOR_STOPPED;
    observe_stop(driver, event);
    return event->kind;
}

ianus_openwrt_supervisor_result_v1 ianus_executor_supervisor_vnext_restart(
    struct ianus_executor_supervisor_vnext *driver, const ianus_crash_safety_ticket_v1 *ticket)
{
    struct ianus_executor_supervisor_projection_vnext state;
    const ianus_openwrt_supervisor_result_v1 active = ianus_executor_supervisor_vnext_project(driver, &state);
    if (active != IANUS_OPENWRT_SUPERVISOR_OK) return active;
    if (!ticket || !driver->awaiting_ticket || driver->child.pid != 0 || driver->child.pending ||
        ticket->contract_version != IANUS_SUPERVISOR_COORDINATOR_V1_VERSION || ticket->boot_id != driver->child.boot_id ||
        ticket->incident_id == 0u || ticket->ticket_id == 0u || ticket->target_contract_id == 0u ||
        ticket->crash_stamp.value != driver->last_stop.observation_stamp.value ||
        ticket->direct_safe_confirmation_stamp.value < ticket->crash_stamp.value ||
        (driver->new_incident ? ticket->incident_id <= state.i8.ledger.incident_id :
            ticket->incident_id != driver->last_stop.incident_id))
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    ianus_respawn_permit_v1 permit;
    const ianus_openwrt_supervisor_result_v1 result =
        ianus_openwrt_supervisor_v1_begin_after_direct_safe(driver->i8, ticket, &permit);
    if (result != IANUS_OPENWRT_SUPERVISOR_OK) {
        /* The wrapper cannot reissue an already begun ticket if reserve
         * fails. Leave the ledger intact and stop granting launch authority. */
        driver->terminal = true;
        return IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE;
    }
    driver->awaiting_ticket = false;
    return result;
}

bool ianus_executor_supervisor_vnext_signal(struct ianus_executor_supervisor_vnext *driver,
    const ianus_respawn_permit_v1 *launch, int signal_number)
{
    return driver && !driver->child.custody_lost && driver->child.pid > 0 &&
        same_launch(launch, &driver->child.permit) && (signal_number == SIGTERM || signal_number == SIGKILL) &&
        kill(driver->child.pid, signal_number) == 0;
}

int ianus_executor_supervisor_vnext_channel(const struct ianus_executor_supervisor_vnext *driver)
{
    if (!driver || !driver->session_live || driver->terminal || driver->ipc.failed) return -1;
    const int channel = ianus_controller_child_vnext_channel(&driver->child, &driver->ipc.identity);
    return channel == driver->ipc.channel ? channel : -1;
}

bool ianus_executor_supervisor_vnext_attach(struct ianus_executor_supervisor_vnext *driver,
    const ianus_respawn_permit_v1 *launch, bool verified_attachment)
{
    if (!verified_attachment || ianus_executor_supervisor_vnext_channel(driver) < 0 ||
        !same_launch(launch, &driver->ipc.identity)) return false;
    driver->attached = true;
    if (launch->attempt == 0u) driver->ready = true;
    return true;
}

enum ianus_executor_ipc_result_vnext ianus_executor_supervisor_vnext_send(
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline)
{
    if (ianus_executor_supervisor_vnext_channel(driver) < 0 || !message ||
        ((message->kind == IANUS_EXECUTOR_IPC_TAKE_CLIENT ||
          message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_GRANT) && !driver->ready) ||
        (message->kind == IANUS_EXECUTOR_IPC_NATIVE_ATTACHED && !driver->attached))
        return IANUS_EXECUTOR_IPC_REFUSED;
    const enum ianus_executor_ipc_result_vnext result = ianus_executor_ipc_vnext_send(&driver->ipc, message, deadline);
    if (driver->ipc.failed) clear_session(driver);
    return result;
}

enum ianus_executor_ipc_result_vnext ianus_executor_supervisor_vnext_receive(
    struct ianus_executor_supervisor_vnext *driver, struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline)
{
    if (ianus_executor_supervisor_vnext_channel(driver) < 0 || !message) return IANUS_EXECUTOR_IPC_REFUSED;
    struct ianus_executor_ipc_message_vnext next;
    const enum ianus_executor_ipc_result_vnext result = ianus_executor_ipc_vnext_receive(&driver->ipc, &next, deadline);
    if (driver->ipc.failed) clear_session(driver);
    if (result != IANUS_EXECUTOR_IPC_OK) return result;
    if ((next.kind == IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE ||
         next.kind == IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED) && !driver->ready) {
        clear_session(driver);
        return IANUS_EXECUTOR_IPC_REFUSED;
    }
    if (next.kind == IANUS_EXECUTOR_IPC_MANAGER_ACK) {
        struct ianus_executor_supervisor_projection_vnext state;
        const ianus_supervisor_coordinator_phase_v1 expected = next.ack_kind == IANUS_CONTROLLER_ACK_SAFE_READY ?
            IANUS_SUPERVISOR_COORDINATOR_AWAITING_SAFE_READY :
            IANUS_SUPERVISOR_COORDINATOR_AWAITING_RECOVERY_COMPLETE;
        if (!driver->attached || driver->pending_ack.confirmation_stamp.value ||
            next.stamp.value < driver->spawn_stamp.value ||
            ianus_executor_supervisor_vnext_project(driver, &state) != IANUS_OPENWRT_SUPERVISOR_OK ||
            state.i8.phase != expected || next.stamp.value < state.i8.safe_ready_stamp.value) {
            clear_session(driver);
            return IANUS_EXECUTOR_IPC_REFUSED;
        }
        const ianus_respawn_permit_v1 *launch = &driver->ipc.identity;
        driver->pending_ack = (ianus_controller_recovery_ack_v1){
            .contract_version = launch->contract_version, .boot_id = launch->boot_id, .incident_id = launch->incident_id,
            .attempt = launch->attempt, .runtime_id = launch->runtime_id, .permit_id = launch->permit_id,
            .kind = next.ack_kind, .confirmation_stamp = next.stamp, .disposition = next.disposition,
            .generation = next.generation, .operation = next.operation,
        };
    }
    *message = next;
    return result;
}

bool ianus_executor_supervisor_vnext_acknowledge(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_supervisor_proof_vnext *proof)
{
    if (ianus_executor_supervisor_vnext_channel(driver) < 0 || !driver->attached ||
        !proof || !same_launch(&proof->launch, &driver->ipc.identity)) return false;
    const ianus_controller_recovery_ack_v1 ack = driver->pending_ack;
    if (!ack.confirmation_stamp.value || proof->verified_at.value < ack.confirmation_stamp.value ||
        !proof->cleanup_confirmed || !proof->direct_baseline_confirmed ||
        proof->disposition != ack.disposition || proof->generation.value != ack.generation.value ||
        proof->operation.value != ack.operation.value) return false;
    struct ianus_executor_supervisor_projection_vnext state;
    if (ianus_executor_supervisor_vnext_project(driver, &state) != IANUS_OPENWRT_SUPERVISOR_OK ||
        (ack.kind == IANUS_CONTROLLER_ACK_SAFE_READY ?
            state.i8.phase != IANUS_SUPERVISOR_COORDINATOR_AWAITING_SAFE_READY :
            state.i8.phase != IANUS_SUPERVISOR_COORDINATOR_AWAITING_RECOVERY_COMPLETE)) return false;
    if (!ianus_openwrt_supervisor_v1_ack_write_only(driver->i8, &ack)) {
        if (ianus_executor_supervisor_vnext_project(driver, &state) == IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE) {
            driver->terminal = true;
            clear_session(driver);
        }
        return false;
    }
    driver->pending_ack = (ianus_controller_recovery_ack_v1){0};
    if (ack.kind == IANUS_CONTROLLER_ACK_RECOVERY_COMPLETE) driver->ready = true;
    return true;
}
