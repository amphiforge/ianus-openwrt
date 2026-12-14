#ifndef IANUS_CONTROLLER_CHILD_VNEXT_H
#define IANUS_CONTROLLER_CHILD_VNEXT_H

#include "ianus_supervisor_coordinator.h"

#include <spawn.h>
#include <sys/types.h>

enum { IANUS_CONTROLLER_CHILD_CHANNEL_FD = 3 };

struct ianus_controller_child_vnext {
    uint64_t boot_id;
    const char *executable;
    char *const *argv;
    char *const *envp;
    ianus_respawn_permit_v1 permit;
    posix_spawn_file_actions_t actions;
    int channel;
    int child_channel;
    pid_t pid;
    ianus_spawn_fact_kind_v1 pending_kind;
    size_t identity_argv_count;
    bool reserved;
    bool pending;
    bool custody_lost;
    bool initial_requested;
};

enum ianus_controller_child_observation_vnext {
    IANUS_CONTROLLER_CHILD_NO_FACT,
    IANUS_CONTROLLER_CHILD_FACT,
    IANUS_CONTROLLER_CHILD_CUSTODY_LOST,
};

/* Initialize once in the single supervisor owner. All other owned descriptors
 * except stdio must be CLOEXEC. The executable, argv and envp are trusted,
 * remain valid for the owner lifetime and select the child entry point.
 * No other code may reap this child or change SIGCHLD to auto-reap. */
bool ianus_controller_child_vnext_init(struct ianus_controller_child_vnext *child,
    uint64_t boot_id, const char *executable, char *const argv[], char *const envp[]);

/* Optional launch argument for a child entry point that implements identity
 * parsing. Enable before any launch. Existing argv and envp stay unchanged,
 * with one non-secret identity token appended to argv for each spawn. */
bool ianus_controller_child_vnext_enable_identity_argument(struct ianus_controller_child_vnext *child);
bool ianus_controller_child_vnext_parse_identity_argument(const char *token, ianus_respawn_permit_v1 *identity);

/* Consume one ordinary initial launch request using reserved nonzero IDs.
 * True means the request was consumed, including a known setup/spawn failure
 * reported through observe. Initial facts use incident and attempt zero;
 * only the supervisor consumes them. No coordinator attempt is charged. */
bool ianus_controller_child_vnext_start_initial(struct ianus_controller_child_vnext *child,
    uint64_t runtime_id, uint64_t permit_id);

ianus_supervisor_spawn_port_v1 ianus_controller_child_vnext_port(
    struct ianus_controller_child_vnext *child);

/* Call after initial launch or permit publication returns. A recovery spawn
 * fact must reach the coordinator before accepting IPC. A lost wait identity is latched and
 * produces no terminal spawn fact or subsequent launch authority. */
enum ianus_controller_child_observation_vnext ianus_controller_child_vnext_observe(
    struct ianus_controller_child_vnext *child, ianus_monotonic_stamp now,
    ianus_normalized_spawn_fact_v1 *fact);

/* Borrowed nonblocking private channel for the exact current permit; do not
 * close/cache it or use it after a new observation without revalidating. */
int ianus_controller_child_vnext_channel(const struct ianus_controller_child_vnext *child,
    const ianus_respawn_permit_v1 *permit);

#endif
