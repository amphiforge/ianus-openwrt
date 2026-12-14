#ifndef IANUS_EVENT_JOURNAL_VNEXT_H
#define IANUS_EVENT_JOURNAL_VNEXT_H

#include "ianus_command_service_vnext.h"
#include "ianus_dns_runtime_vnext.h"
#include "ianus_wan_vnext.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_EVENT_JOURNAL_PAGE_CAP 8192u

enum ianus_event_kind_vnext {
    IANUS_EVENT_SERVICE_STARTED,
    IANUS_EVENT_WAN_CHANGED,
    IANUS_EVENT_DNS_STARTED,
    IANUS_EVENT_DNS_FINISHED,
    IANUS_EVENT_AWG_COMMAND,
};

enum ianus_awg_event_stage {
    IANUS_AWG_EVENT_STAGE_ADMISSION,
    IANUS_AWG_EVENT_STAGE_PUBLICATION,
    IANUS_AWG_EVENT_STAGE_PREREQUISITES,
    IANUS_AWG_EVENT_STAGE_PROFILE,
    IANUS_AWG_EVENT_STAGE_NATIVE,
    IANUS_AWG_EVENT_STAGE_OUTER,
    IANUS_AWG_EVENT_STAGE_GUARD,
    IANUS_AWG_EVENT_STAGE_HANDSHAKE,
    IANUS_AWG_EVENT_STAGE_HEALTH,
    IANUS_AWG_EVENT_STAGE_DNS,
    IANUS_AWG_EVENT_STAGE_POLICY,
    IANUS_AWG_EVENT_STAGE_RETIREMENT,
    IANUS_AWG_EVENT_STAGE_COMPLETE,
};

enum ianus_awg_event_reason {
    IANUS_AWG_EVENT_REASON_NONE,
    IANUS_AWG_EVENT_REASON_COMMAND_IN_PROGRESS,
    IANUS_AWG_EVENT_REASON_TRACKING_BUSY,
    IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY,
    IANUS_AWG_EVENT_REASON_STALE,
    IANUS_AWG_EVENT_REASON_REJECTED,
    IANUS_AWG_EVENT_REASON_WAN_UNAVAILABLE,
    IANUS_AWG_EVENT_REASON_PROFILE_UNAVAILABLE,
    IANUS_AWG_EVENT_REASON_PROFILE_INVALID,
    IANUS_AWG_EVENT_REASON_NATIVE_REFUSED,
    IANUS_AWG_EVENT_REASON_ENDPOINT_UNAVAILABLE,
    IANUS_AWG_EVENT_REASON_ROUTING_REFUSED,
    IANUS_AWG_EVENT_REASON_GUARD_REFUSED,
    IANUS_AWG_EVENT_REASON_HANDSHAKE_UNCONFIRMED,
    IANUS_AWG_EVENT_REASON_HEALTH_UNCONFIRMED,
    IANUS_AWG_EVENT_REASON_DNS_REFUSED,
    IANUS_AWG_EVENT_REASON_POLICY_REFUSED,
    IANUS_AWG_EVENT_REASON_CLEANUP_UNCONFIRMED,
    IANUS_AWG_EVENT_REASON_DEADLINE,
    IANUS_AWG_EVENT_REASON_UNCONFIRMED,
    IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED,
    IANUS_AWG_EVENT_REASON_WAN_CHANGED,
    IANUS_AWG_EVENT_REASON_RESOURCE_UNAVAILABLE,
    IANUS_AWG_EVENT_REASON_PUBLICATION_REBOOT_REQUIRED,
    IANUS_AWG_EVENT_REASON_PUBLICATION_TARGET_CHANGED,
    IANUS_AWG_EVENT_REASON_PUBLICATION_RUNTIME_UNKNOWN,
    IANUS_AWG_EVENT_REASON_PUBLICATION_WAN_RETIREMENT,
    IANUS_AWG_EVENT_REASON_PUBLICATION_AWG_ACTIVE,
    IANUS_AWG_EVENT_REASON_PUBLICATION_AWG_PENDING,
    IANUS_AWG_EVENT_REASON_PUBLICATION_DNS_PENDING,
    IANUS_AWG_EVENT_REASON_PUBLICATION_PROVIDER_ACTIVE,
};

struct ianus_event_vnext {
    enum ianus_event_kind_vnext kind;
    /* AWG command payload. These fields use the alignment gap before time_ms. */
    uint8_t command;
    uint8_t awg_stage;
    uint8_t awg_reason;
    uint8_t outcome;
    uint64_t time_ms;
    uint64_t wan_revision;
    uint64_t attempt; /* DNS attempt or boot-local AWG operation sequence. */
    enum ianus_wan_phase_vnext wan_phase;
    enum ianus_dns_runtime_mode dns_mode;
    enum ianus_dns_runtime_stage dns_stage;
    enum ianus_command_application application;
    uint8_t resolver_count;
    bool path_changed;
    bool dns_changed;
    bool dns_confirmed;
    bool public_fallback;
};

struct ianus_event_journal_vnext;

/* run_fd is the existing private runtime directory. The caller serializes
 * start/stop and stops producers before stop. NULL is a degraded journal. */
struct ianus_event_journal_vnext *ianus_event_journal_vnext_start(int run_fd);
void ianus_event_journal_vnext_stop(struct ianus_event_journal_vnext *journal);

/* Copies a typed record into a fixed queue. Does not wait or perform I/O.
 * A disabled journal and invalid records cannot affect a network decision. */
void ianus_event_journal_vnext_offer(struct ianus_event_journal_vnext *journal,
    const struct ianus_event_vnext *event);

/* Attribute diagnostics lost before they reached the queue. Counted without
 * waiting for the writer and persisted with a subsequent batch. */
void ianus_event_journal_vnext_note_loss(struct ianus_event_journal_vnext *journal, unsigned int lost);

/* Newest first; before is exclusive and zero selects the newest page.
 * Returns length without the final NUL, or zero when no snapshot is available. */
size_t ianus_event_journal_vnext_page(int run_fd, uint64_t before, char *out, size_t capacity);

#endif
