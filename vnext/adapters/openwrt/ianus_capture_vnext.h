#ifndef IANUS_CAPTURE_VNEXT_H
#define IANUS_CAPTURE_VNEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define IANUS_CAPTURE_LIMIT 131072u

struct ianus_capture_request {
    char selector[65];
    uint32_t size;
    uint8_t sha256[32];
};

enum ianus_capture_result {
    IANUS_CAPTURE_OK,
    IANUS_CAPTURE_INVALID,
    IANUS_CAPTURE_DENIED,
    IANUS_CAPTURE_MISMATCH,
    IANUS_CAPTURE_TIMEOUT,
    IANUS_CAPTURE_UNAVAILABLE,
    IANUS_CAPTURE_UNKNOWN,
};

/* A basename of 1 to 64 ASCII bytes, starting with an alphanumeric. */
bool ianus_capture_selector_valid(const char selector[65]);

/*
 * Linux. Borrow two distinct, verified and stable 0700 directory FDs with
 * CLOEXEC. The effective owner also owns the 0600 input and the private dir.
 * The admitted worker serializes use and exclusively controls all mutable
 * capabilities for the private directory and its capture inode. It never
 * forks or passes a writable capture FD. The inbox remains admin-owned.
 *
 * The absolute CLOCK_MONOTONIC deadline in milliseconds is checked between
 * syscalls. The supervisor bounds waits and holds ownership while a worker
 * or syscall is unresolved. UNKNOWN retains the reservation and any private
 * remnant for identity-bound recovery. A collision is never removed here.
 *
 * Only OK sets sealed_fd to a caller-owned read-only CLOEXEC descriptor of an
 * unlinked inode at offset zero. The caller closes it once after consuming
 * it. The function leaves the source name, permissions and bytes alone.
 */
enum ianus_capture_result ianus_capture_seal(int inbox_fd, int private_fd, uid_t owner,
                                             const struct ianus_capture_request *request,
                                             uint64_t deadline_ms, int *sealed_fd);

/* Stages authenticated upload bytes in an anonymous, immutable inode. As
 * above, success returns a read-only CLOEXEC descriptor at offset zero. */
enum ianus_capture_result ianus_capture_seal_upload(const uint8_t *bytes, size_t size, uid_t owner,
                                                     uint64_t deadline_ms, uint8_t sha256[32], int *sealed_fd);

#endif
