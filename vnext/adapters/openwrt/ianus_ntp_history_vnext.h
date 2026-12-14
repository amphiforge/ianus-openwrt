#ifndef IANUS_NTP_HISTORY_VNEXT_H
#define IANUS_NTP_HISTORY_VNEXT_H

#include <stdbool.h>
#include <stdint.h>
#include <poll.h>

#define IANUS_NTP_HISTORY_SOCKET "/tmp/ianus-ntp/history.sock"

enum ianus_ntp_history_source {
    IANUS_NTP_HISTORY_NONE = 0,
    IANUS_NTP_HISTORY_STEP = 1,
    IANUS_NTP_HISTORY_CORRECTION = 2
};

struct ianus_ntp_history_vnext {
    int64_t wall_seconds;
    uint32_t wall_nanoseconds;
    enum ianus_ntp_history_source source;
    uint64_t observed_mono_ms; /* CLOCK_MONOTONIC at the recorded event. */
};

/* Absolute CLOCK_MONOTONIC milliseconds. Every false return clears the output. */
bool ianus_ntp_history_vnext_read(uint64_t deadline_ms, struct ianus_ntp_history_vnext *out);

/* Absolute CLOCK_MONOTONIC deadline. Acknowledges delivery, including a no-op. */
bool ianus_ntp_history_vnext_wan_ready(uint64_t deadline_ms);

/* The BusyBox ntpd owner calls these synchronously from its normal run and poll
 * loop. The caller reserves one extra poll slot. A control-only wake must be
 * reconciled against the original native due condition before running timers. */
enum { IANUS_NTP_HISTORY_CONTROL_ONLY = -2 };
void ianus_ntp_history_provider_start(void);
void ianus_ntp_history_provider_enable_wan_ready(void);
bool ianus_ntp_history_provider_take_wan_ready(void);
void ianus_ntp_history_provider_note(enum ianus_ntp_history_source source, int rc, int64_t status);
void ianus_ntp_history_provider_begin_poll(void);
int ianus_ntp_history_provider_poll(struct pollfd *fds, nfds_t count, int timeout_ms);

#endif
