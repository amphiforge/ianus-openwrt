#define _GNU_SOURCE
#include "ianus_openwrt_supervisor.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { MARKER_SIZE = 24 };

struct ianus_openwrt_supervisor_v1 {
    ianus_allocator allocator;
    ianus_supervisor_recovery_v1 *recovery;
    ianus_supervisor_coordinator_v1 *coordinator;
    bool terminal_fence;
};

static void put64(unsigned char *bytes, uint64_t value)
{
    unsigned index;
    for (index = 0U; index < 8U; ++index)
        bytes[index] = (unsigned char)(value >> (56U - index * 8U));
}

static uint64_t get64(const unsigned char *bytes)
{
    unsigned index;
    uint64_t value = 0U;
    for (index = 0U; index < 8U; ++index) value = (value << 8U) | bytes[index];
    return value;
}

static uint64_t integrity(const unsigned char *bytes, size_t size)
{
    size_t index;
    uint64_t value = UINT64_C(1469598103934665603);
    for (index = 0U; index < size; ++index) {
        value ^= bytes[index];
        value *= UINT64_C(1099511628211);
    }
    return value;
}

static bool complete_write(int fd, const unsigned char *bytes, size_t size)
{
    size_t offset = 0U;
    while (offset < size) {
        ssize_t count = write(fd, bytes + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        offset += (size_t)count;
    }
    return true;
}

static bool complete_read(int fd, unsigned char *bytes, size_t size)
{
    size_t offset = 0U;
    while (offset < size) {
        ssize_t count = read(fd, bytes + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        offset += (size_t)count;
    }
    return true;
}

static int supervisor_directory(bool create)
{
    int tmp_fd;
    int root_fd;
    int supervisor_fd;
    struct stat status;
    tmp_fd = open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (tmp_fd < 0) return -1;
    if (create && mkdirat(tmp_fd, "ianus-vnext", 0700) != 0 && errno != EEXIST) {
        (void)close(tmp_fd);
        return -1;
    }
    root_fd = openat(tmp_fd, "ianus-vnext",
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    (void)close(tmp_fd);
    if (root_fd < 0) return -1;
    if (fstat(root_fd, &status) != 0 || !S_ISDIR(status.st_mode) ||
        (status.st_mode & 0777U) != 0700U) {
        (void)close(root_fd);
        return -1;
    }
    if (create && mkdirat(root_fd, "supervisor", 0700) != 0 && errno != EEXIST) {
        (void)close(root_fd);
        return -1;
    }
    supervisor_fd = openat(root_fd, "supervisor",
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    (void)close(root_fd);
    if (supervisor_fd < 0 || fstat(supervisor_fd, &status) != 0 ||
        !S_ISDIR(status.st_mode) || (status.st_mode & 0777U) != 0700U) {
        if (supervisor_fd >= 0) (void)close(supervisor_fd);
        return -1;
    }
    return supervisor_fd;
}

static ianus_supervisor_store_read_result_v1 read_ledger(
    void *context, unsigned char *bytes, size_t capacity, size_t *size)
{
    int directory_fd;
    int file_fd;
    struct stat status;
    unsigned char extra;
    ssize_t extra_size;
    (void)context;
    if (bytes == NULL || size == NULL ||
        capacity < IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE)
        return IANUS_SUPERVISOR_STORE_READ_FAILURE;
    *size = 0U;
    directory_fd = supervisor_directory(false);
    if (directory_fd < 0)
        return errno == ENOENT ? IANUS_SUPERVISOR_STORE_READ_MISSING
                              : IANUS_SUPERVISOR_STORE_READ_FAILURE;
    file_fd = openat(directory_fd, "ledger.v1",
                     O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    (void)close(directory_fd);
    if (file_fd < 0)
        return errno == ENOENT ? IANUS_SUPERVISOR_STORE_READ_MISSING
                              : IANUS_SUPERVISOR_STORE_READ_FAILURE;
    if (fstat(file_fd, &status) != 0 || !S_ISREG(status.st_mode) ||
        (status.st_mode & 0777U) != 0600U ||
        status.st_size != IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE ||
        !complete_read(file_fd, bytes,
                       IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE)) {
        (void)close(file_fd);
        return IANUS_SUPERVISOR_STORE_READ_FAILURE;
    }
    extra_size = read(file_fd, &extra, 1U);
    if (extra_size != 0) {
        (void)close(file_fd);
        return IANUS_SUPERVISOR_STORE_READ_FAILURE;
    }
    (void)close(file_fd);
    *size = IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE;
    return IANUS_SUPERVISOR_STORE_READ_OK;
}

static ianus_supervisor_store_commit_result_v1 atomic_record(
    const char *name, const unsigned char *bytes, size_t size)
{
    char temporary[48];
    int directory_fd;
    int file_fd = -1;
    int length;
    bool renamed = false;
    directory_fd = supervisor_directory(true);
    if (directory_fd < 0) return IANUS_SUPERVISOR_STORE_NOT_COMMITTED;
    length = snprintf(temporary, sizeof(temporary), ".%s.%ld.tmp", name,
                      (long)getpid());
    if (length <= 0 || (size_t)length >= sizeof(temporary)) goto failed;
    (void)unlinkat(directory_fd, temporary, 0);
    file_fd = openat(directory_fd, temporary,
                     O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                     0600);
    if (file_fd < 0) goto failed;
    if (!complete_write(file_fd, bytes, size) || fsync(file_fd) != 0 ||
        close(file_fd) != 0) {
        file_fd = -1;
        goto failed;
    }
    file_fd = -1;
    if (renameat(directory_fd, temporary, directory_fd, name) != 0) goto failed;
    renamed = true;
    if (fsync(directory_fd) != 0) goto failed;
    (void)close(directory_fd);
    return IANUS_SUPERVISOR_STORE_COMMITTED;
failed:
    if (file_fd >= 0) (void)close(file_fd);
    if (!renamed && length > 0 && (size_t)length < sizeof(temporary))
        (void)unlinkat(directory_fd, temporary, 0);
    (void)close(directory_fd);
    return renamed ? IANUS_SUPERVISOR_STORE_COMMIT_UNCERTAIN
                   : IANUS_SUPERVISOR_STORE_NOT_COMMITTED;
}

static ianus_supervisor_store_commit_result_v1 commit_ledger(
    void *context, const unsigned char *bytes, size_t size)
{
    (void)context;
    if (bytes == NULL || size != IANUS_SUPERVISOR_LEDGER_V1_ENCODED_SIZE)
        return IANUS_SUPERVISOR_STORE_NOT_COMMITTED;
    return atomic_record("ledger.v1", bytes, size);
}

static ianus_openwrt_marker_read_result_v1 read_marker(void *context,
                                                        uint64_t *boot_id)
{
    unsigned char bytes[MARKER_SIZE];
    int directory_fd;
    int file_fd;
    struct stat status;
    (void)context;
    if (boot_id == NULL) return IANUS_OPENWRT_MARKER_READ_FAILURE;
    *boot_id = 0U;
    directory_fd = supervisor_directory(false);
    if (directory_fd < 0)
        return errno == ENOENT ? IANUS_OPENWRT_MARKER_READ_MISSING
                              : IANUS_OPENWRT_MARKER_READ_FAILURE;
    file_fd = openat(directory_fd, "boot.v1",
                     O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    (void)close(directory_fd);
    if (file_fd < 0)
        return errno == ENOENT ? IANUS_OPENWRT_MARKER_READ_MISSING
                              : IANUS_OPENWRT_MARKER_READ_FAILURE;
    if (fstat(file_fd, &status) != 0 || !S_ISREG(status.st_mode) ||
        (status.st_mode & 0777U) != 0600U || status.st_size != MARKER_SIZE ||
        !complete_read(file_fd, bytes, sizeof(bytes))) {
        (void)close(file_fd);
        return IANUS_OPENWRT_MARKER_READ_INVALID;
    }
    (void)close(file_fd);
    if (memcmp(bytes, "IANUSB01", 8U) != 0 ||
        get64(bytes + 16U) != integrity(bytes, 16U) ||
        get64(bytes + 8U) == 0U)
        return IANUS_OPENWRT_MARKER_READ_INVALID;
    *boot_id = get64(bytes + 8U);
    return IANUS_OPENWRT_MARKER_READ_OK;
}

static ianus_supervisor_store_commit_result_v1 commit_marker(void *context,
                                                              uint64_t boot_id)
{
    unsigned char bytes[MARKER_SIZE];
    (void)context;
    if (boot_id == 0U) return IANUS_SUPERVISOR_STORE_NOT_COMMITTED;
    (void)memcpy(bytes, "IANUSB01", 8U);
    put64(bytes + 8U, boot_id);
    put64(bytes + 16U, integrity(bytes, 16U));
    return atomic_record("boot.v1", bytes, sizeof(bytes));
}

bool ianus_openwrt_supervisor_posix_ports_v1(
    ianus_supervisor_ledger_store_v1 *ledger_store,
    ianus_openwrt_boot_marker_port_v1 *boot_marker)
{
    if (ledger_store == NULL || boot_marker == NULL) return false;
    ledger_store->context = NULL;
    ledger_store->read = read_ledger;
    ledger_store->commit = commit_ledger;
    boot_marker->context = NULL;
    boot_marker->read = read_marker;
    boot_marker->commit = commit_marker;
    return true;
}

static int hex_value(char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool ianus_openwrt_boot_id_v1_parse(const char *uuid, uint64_t *boot_id)
{
    size_t index;
    size_t digits = 0U;
    uint64_t value = 0U;
    if (uuid == NULL || boot_id == NULL || strlen(uuid) != 36U) return false;
    for (index = 0U; index < 36U; ++index) {
        int hex;
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (uuid[index] != '-') return false;
            continue;
        }
        hex = hex_value(uuid[index]);
        if (hex < 0) return false;
        if (digits < 16U) value = (value << 4U) | (uint64_t)(unsigned)hex;
        ++digits;
    }
    if (digits != 32U || value == 0U) return false;
    *boot_id = value;
    return true;
}

static bool config_valid(const ianus_openwrt_supervisor_config_v1 *config)
{
    return config != NULL && config->allocator != NULL &&
           config->allocator->allocate != NULL &&
           config->allocator->deallocate != NULL &&
           config->ledger_store.read != NULL &&
           config->ledger_store.commit != NULL &&
           config->boot_marker.read != NULL &&
           config->boot_marker.commit != NULL &&
           config->spawn.reserve != NULL && config->spawn.abort_reserved != NULL &&
           config->spawn.publish_reserved != NULL &&
           config->first_runtime_id != 0U && config->first_permit_id != 0U;
}

static ianus_openwrt_supervisor_result_v1 core_result(
    ianus_supervisor_coordinator_result_v1 result)
{
    if (result == IANUS_SUPERVISOR_COORDINATOR_OK)
        return IANUS_OPENWRT_SUPERVISOR_OK;
    if (result == IANUS_SUPERVISOR_COORDINATOR_ALLOCATION_FAILURE)
        return IANUS_OPENWRT_SUPERVISOR_ALLOCATION_FAILURE;
    return IANUS_OPENWRT_SUPERVISOR_CORE_FAILURE;
}

ianus_openwrt_supervisor_result_v1 ianus_openwrt_supervisor_v1_create(
    const ianus_openwrt_supervisor_config_v1 *config, uint64_t boot_id,
    ianus_openwrt_supervisor_v1 **supervisor)
{
    ianus_openwrt_supervisor_v1 *created;
    ianus_openwrt_marker_read_result_v1 marker_result;
    ianus_supervisor_recovery_result_v1 recovery_result;
    ianus_supervisor_coordinator_result_v1 coordinator_result;
    ianus_supervisor_recovery_projection_v1 ledger;
    uint64_t marker_boot = 0U;
    bool successor = false;
    if (supervisor != NULL) *supervisor = NULL;
    if (!config_valid(config) || boot_id == 0U || supervisor == NULL)
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    created = config->allocator->allocate(config->allocator->context,
                                          sizeof(*created));
    if (created == NULL) return IANUS_OPENWRT_SUPERVISOR_ALLOCATION_FAILURE;
    (void)memset(created, 0, sizeof(*created));
    created->allocator = *config->allocator;
    recovery_result = ianus_supervisor_recovery_v1_create(
        config->allocator, &config->ledger_store, &created->recovery);
    if (recovery_result != IANUS_SUPERVISOR_RECOVERY_OK) goto allocation_failed;

    marker_result = config->boot_marker.read(config->boot_marker.context,
                                             &marker_boot);
    if (marker_result == IANUS_OPENWRT_MARKER_READ_OK && marker_boot == boot_id) {
        recovery_result = ianus_supervisor_recovery_v1_adopt_current_boot(
            created->recovery, boot_id);
        if (recovery_result == IANUS_SUPERVISOR_RECOVERY_OK &&
            ianus_supervisor_recovery_v1_project(created->recovery, &ledger) ==
                IANUS_SUPERVISOR_RECOVERY_OK &&
            ledger.phase == IANUS_SUPERVISOR_PHASE_RECOVERING &&
            ledger.reason == IANUS_SUPERVISOR_REASON_ATTEMPT_COMMITTED)
            successor = true;
        if (recovery_result != IANUS_SUPERVISOR_RECOVERY_OK)
            created->terminal_fence = true;
    } else if (marker_result == IANUS_OPENWRT_MARKER_READ_MISSING ||
               (marker_result == IANUS_OPENWRT_MARKER_READ_OK &&
                marker_boot != boot_id)) {
        if (config->boot_marker.commit(config->boot_marker.context, boot_id) !=
            IANUS_SUPERVISOR_STORE_COMMITTED) {
            (void)ianus_supervisor_recovery_v1_adopt_current_boot(
                created->recovery, boot_id);
            created->terminal_fence = true;
        } else {
            recovery_result =
                ianus_supervisor_recovery_v1_trusted_boot_initialize(
                    created->recovery, boot_id);
            if (recovery_result != IANUS_SUPERVISOR_RECOVERY_OK)
                created->terminal_fence = true;
        }
    } else {
        (void)ianus_supervisor_recovery_v1_adopt_current_boot(created->recovery,
                                                              boot_id);
        created->terminal_fence = true;
    }

    if (successor && !created->terminal_fence)
        coordinator_result = ianus_supervisor_coordinator_v1_create_successor(
            config->allocator, created->recovery, &config->spawn,
            config->first_runtime_id, config->first_permit_id,
            &created->coordinator);
    else
        coordinator_result = ianus_supervisor_coordinator_v1_create(
            config->allocator, created->recovery, &config->spawn,
            config->first_runtime_id, config->first_permit_id,
            &created->coordinator);
    if (coordinator_result != IANUS_SUPERVISOR_COORDINATOR_OK) {
        ianus_supervisor_recovery_v1_destroy(created->recovery);
        created->allocator.deallocate(created->allocator.context, created);
        return core_result(coordinator_result);
    }
    *supervisor = created;
    if (created->terminal_fence ||
        (ianus_supervisor_recovery_v1_project(created->recovery, &ledger) ==
             IANUS_SUPERVISOR_RECOVERY_OK &&
         ledger.phase == IANUS_SUPERVISOR_PHASE_TERMINAL))
        return IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE;
    return IANUS_OPENWRT_SUPERVISOR_OK;

allocation_failed:
    created->allocator.deallocate(created->allocator.context, created);
    return recovery_result == IANUS_SUPERVISOR_RECOVERY_ALLOCATION_FAILURE
               ? IANUS_OPENWRT_SUPERVISOR_ALLOCATION_FAILURE
               : IANUS_OPENWRT_SUPERVISOR_CORE_FAILURE;
}

void ianus_openwrt_supervisor_v1_destroy(
    ianus_openwrt_supervisor_v1 *supervisor)
{
    ianus_allocator allocator;
    if (supervisor == NULL) return;
    allocator = supervisor->allocator;
    ianus_supervisor_coordinator_v1_destroy(supervisor->coordinator);
    ianus_supervisor_recovery_v1_destroy(supervisor->recovery);
    (void)memset(supervisor, 0, sizeof(*supervisor));
    allocator.deallocate(allocator.context, supervisor);
}

ianus_openwrt_supervisor_result_v1
ianus_openwrt_supervisor_v1_begin_after_direct_safe(
    ianus_openwrt_supervisor_v1 *supervisor,
    const ianus_crash_safety_ticket_v1 *ticket,
    ianus_respawn_permit_v1 *permit)
{
    ianus_supervisor_coordinator_result_v1 result;
    if (supervisor == NULL || ticket == NULL || permit == NULL ||
        supervisor->terminal_fence)
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    result = ianus_supervisor_coordinator_v1_begin_incident(
        supervisor->coordinator, ticket);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) return core_result(result);
    return core_result(ianus_supervisor_coordinator_v1_issue_permit(
        supervisor->coordinator, ticket, permit));
}

ianus_openwrt_supervisor_result_v1 ianus_openwrt_supervisor_v1_observe_spawn(
    ianus_openwrt_supervisor_v1 *supervisor,
    const ianus_normalized_spawn_fact_v1 *fact)
{
    if (supervisor == NULL || fact == NULL || supervisor->terminal_fence)
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    return core_result(ianus_supervisor_coordinator_v1_observe_spawn(
        supervisor->coordinator, fact));
}

bool ianus_openwrt_supervisor_v1_ack_write_only(
    void *context,
    const ianus_controller_recovery_ack_v1 *acknowledgement)
{
    ianus_openwrt_supervisor_v1 *supervisor = context;
    return supervisor != NULL && acknowledgement != NULL &&
           !supervisor->terminal_fence &&
           ianus_supervisor_coordinator_v1_acknowledge(
               supervisor->coordinator, acknowledgement) ==
               IANUS_SUPERVISOR_COORDINATOR_OK;
}

ianus_openwrt_supervisor_result_v1 ianus_openwrt_supervisor_v1_project(
    const ianus_openwrt_supervisor_v1 *supervisor,
    ianus_supervisor_coordinator_projection_v1 *projection)
{
    ianus_supervisor_coordinator_result_v1 result;
    if (supervisor == NULL || projection == NULL)
        return IANUS_OPENWRT_SUPERVISOR_INVALID;
    result = ianus_supervisor_coordinator_v1_project(supervisor->coordinator,
                                                      projection);
    if (result != IANUS_SUPERVISOR_COORDINATOR_OK) return core_result(result);
    if (supervisor->terminal_fence) {
        projection->phase = IANUS_SUPERVISOR_COORDINATOR_TERMINAL;
        projection->active_present = false;
        projection->active_attempt = 0U;
        projection->active_runtime_id = 0U;
        projection->active_permit_id = 0U;
    }
    return supervisor->terminal_fence
               ? IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE
               : IANUS_OPENWRT_SUPERVISOR_OK;
}
