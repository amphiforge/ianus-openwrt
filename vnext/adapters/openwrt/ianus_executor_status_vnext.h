#ifndef IANUS_EXECUTOR_STATUS_VNEXT_H
#define IANUS_EXECUTOR_STATUS_VNEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_EXECUTOR_STATUS_VNEXT_LIMIT 131072u

/* One frame over a fresh private connected stream. The FD is borrowed.
 * Deadline is absolute CLOCK_MONOTONIC milliseconds. The caller closes the
 * writer after releasing its admission slot. Read requires EOF and returns
 * bytes without a NUL terminator. Discard partial reads. */
bool ianus_executor_status_vnext_write(int fd, uint64_t deadline_ms, const char *payload, size_t size);
bool ianus_executor_status_vnext_read(int fd, uint64_t deadline_ms, char *payload, size_t capacity, size_t *size);

/* Manager must supply its local STATUS with unconfirmed native defaults.
 * Missing, invalid, oversized or mismatched native STATUS retains those
 * defaults. Revalidate manager scope at the call site after receiving native
 * bytes. Release the returned string with free(). NULL means no usable reply. */
char *ianus_executor_status_vnext_compose(const char *manager, size_t manager_size,
    const char *native, size_t native_size);

#endif
