#ifndef IANUS_OPENWRT_SUPERVISOR_H
#define IANUS_OPENWRT_SUPERVISOR_H

#include "ianus_supervisor_coordinator.h"

#include <stdbool.h>
#include <stdint.h>

#define IANUS_OPENWRT_SUPERVISOR_DIR "/tmp/ianus-vnext/supervisor"
#define IANUS_OPENWRT_BOOT_MARKER_PATH "/tmp/ianus-vnext/supervisor/boot.v1"
#define IANUS_OPENWRT_LEDGER_PATH "/tmp/ianus-vnext/supervisor/ledger.v1"

enum {
    IANUS_OPENWRT_PROCD_RESPAWN_THRESHOLD = 3600,
    IANUS_OPENWRT_PROCD_RESPAWN_TIMEOUT = 5,
    IANUS_OPENWRT_PROCD_RESPAWN_RETRY = 4,
    IANUS_OPENWRT_PROCD_TERM_TIMEOUT = 5
};

typedef enum {
    IANUS_OPENWRT_MARKER_READ_OK = 0,
    IANUS_OPENWRT_MARKER_READ_MISSING,
    IANUS_OPENWRT_MARKER_READ_FAILURE,
    IANUS_OPENWRT_MARKER_READ_UNCERTAIN,
    IANUS_OPENWRT_MARKER_READ_INVALID,
    IANUS_OPENWRT_MARKER_READ_RESULT_COUNT
} ianus_openwrt_marker_read_result_v1;

typedef struct {
    void *context;
    ianus_openwrt_marker_read_result_v1 (*read)(void *context,
                                                 uint64_t *boot_id);
    ianus_supervisor_store_commit_result_v1 (*commit)(void *context,
                                                       uint64_t boot_id);
} ianus_openwrt_boot_marker_port_v1;

typedef struct ianus_openwrt_supervisor_v1 ianus_openwrt_supervisor_v1;

typedef struct {
    const ianus_allocator *allocator;
    ianus_supervisor_ledger_store_v1 ledger_store; /* sole ledger owner */
    ianus_openwrt_boot_marker_port_v1 boot_marker;
    ianus_supervisor_spawn_port_v1 spawn;
    uint64_t first_runtime_id;
    uint64_t first_permit_id;
} ianus_openwrt_supervisor_config_v1;

typedef enum {
    IANUS_OPENWRT_SUPERVISOR_OK = 0,
    IANUS_OPENWRT_SUPERVISOR_INVALID,
    IANUS_OPENWRT_SUPERVISOR_ALLOCATION_FAILURE,
    IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE,
    IANUS_OPENWRT_SUPERVISOR_CORE_FAILURE,
    IANUS_OPENWRT_SUPERVISOR_RESULT_COUNT
} ianus_openwrt_supervisor_result_v1;

bool ianus_openwrt_boot_id_v1_parse(const char *uuid, uint64_t *boot_id);
ianus_openwrt_supervisor_result_v1 ianus_openwrt_supervisor_v1_create(
    const ianus_openwrt_supervisor_config_v1 *config, uint64_t boot_id,
    ianus_openwrt_supervisor_v1 **supervisor);
void ianus_openwrt_supervisor_v1_destroy(
    ianus_openwrt_supervisor_v1 *supervisor);
ianus_openwrt_supervisor_result_v1
ianus_openwrt_supervisor_v1_begin_after_direct_safe(
    ianus_openwrt_supervisor_v1 *supervisor,
    const ianus_crash_safety_ticket_v1 *ticket,
    ianus_respawn_permit_v1 *permit);
ianus_openwrt_supervisor_result_v1 ianus_openwrt_supervisor_v1_observe_spawn(
    ianus_openwrt_supervisor_v1 *supervisor,
    const ianus_normalized_spawn_fact_v1 *fact);
bool ianus_openwrt_supervisor_v1_ack_write_only(
    void *context,
    const ianus_controller_recovery_ack_v1 *acknowledgement);
ianus_openwrt_supervisor_result_v1 ianus_openwrt_supervisor_v1_project(
    const ianus_openwrt_supervisor_v1 *supervisor,
    ianus_supervisor_coordinator_projection_v1 *projection);

/* POSIX target ports only; host tests inject deterministic ports. */
bool ianus_openwrt_supervisor_posix_ports_v1(
    ianus_supervisor_ledger_store_v1 *ledger_store,
    ianus_openwrt_boot_marker_port_v1 *boot_marker);

#endif
