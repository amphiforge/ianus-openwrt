#define _GNU_SOURCE
#include "ianus_event_journal_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define EVENT_FILE "events.v1"
#define GROW_FILE EVENT_FILE ".grow"
#define HISTORY_LIMIT (64u * 1024u)
#define LEGACY_SLOTS 256u
#define PAGE_SLOTS 16u
#define QUEUE_SLOTS 16u
#define WRITER_STACK_BYTES (64u * 1024u)
#define SLOT_BYTES 56u
#define LEGACY_HEADER_BYTES 24u
#define FLOOR_BYTES 16u
#define HEADER_BYTES (LEGACY_HEADER_BYTES + FLOOR_BYTES)
#define HISTORY_SLOTS ((HISTORY_LIMIT - HEADER_BYTES) / (PAGE_SLOTS * SLOT_BYTES) * PAGE_SLOTS)
#define FILE_BYTES (HEADER_BYTES + HISTORY_SLOTS * SLOT_BYTES)
#define LEGACY_FILE_BYTES (LEGACY_HEADER_BYTES + LEGACY_SLOTS * SLOT_BYTES)
#define BUSY_WINDOW_MS UINT64_C(300000)
#define COUNT(names) (sizeof(names) / sizeof((names)[0]))

_Static_assert(FILE_BYTES <= HISTORY_LIMIT, "journal storage budget");
_Static_assert(HISTORY_SLOTS % PAGE_SLOTS == 0u, "scan uses complete pages");
_Static_assert(sizeof(struct ianus_event_vnext) <= SLOT_BYTES, "journal queue record budget");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2 && ATOMIC_BOOL_LOCK_FREE == 2,
    "event producer needs lock-free loss counter");

/* Encoding is boot-local but explicit. The checksum lets a reader skip a slot
 * interrupted by a writer exit without misreading it as a valid event. */
static const unsigned char magic[8] = { 'I', 'A', 'N', 'U', 'S', 'E', 'V', '1' };
static const char *const kinds[] = {
    [IANUS_EVENT_SERVICE_STARTED] = "service_started",
    [IANUS_EVENT_WAN_CHANGED] = "wan_changed",
    [IANUS_EVENT_DNS_STARTED] = "dns_started",
    [IANUS_EVENT_DNS_FINISHED] = "dns_finished",
    [IANUS_EVENT_AWG_COMMAND] = "awg_command",
};
static const char *const phases[] = {
    [IANUS_WAN_PHASE_UNCONFIRMED] = "unconfirmed",
    [IANUS_WAN_PHASE_UP] = "up",
    [IANUS_WAN_PHASE_DEGRADED] = "degraded",
    [IANUS_WAN_PHASE_OUTAGE] = "outage",
    [IANUS_WAN_PHASE_RECOVERING] = "recovering",
};
static const char *const modes[] = {
    [IANUS_DNS_RUNTIME_DIRECT] = "direct",
    [IANUS_DNS_RUNTIME_GUARDED] = "guarded",
    [IANUS_DNS_RUNTIME_NO_UPSTREAM] = "no-upstream",
    [IANUS_DNS_RUNTIME_RECOVERY] = "recovery",
};
static const char *const stages[] = {
    [IANUS_DNS_STAGE_NONE] = "none",
    [IANUS_DNS_STAGE_POLICY] = "policy",
    [IANUS_DNS_STAGE_SERVICE] = "service",
    [IANUS_DNS_STAGE_SYNTAX] = "syntax",
    [IANUS_DNS_STAGE_DISPATCH] = "dispatch",
    [IANUS_DNS_STAGE_RETIREMENT] = "retirement",
    [IANUS_DNS_STAGE_READBACK] = "readback",
    [IANUS_DNS_STAGE_COMPLETE] = "complete",
};
static const char *const applications[] = {
    [IANUS_APPLICATION_UNCHECKED] = "unchecked",
    [IANUS_APPLICATION_PENDING] = "pending",
    [IANUS_APPLICATION_CONFIRMED] = "applied",
    [IANUS_APPLICATION_REFUSED] = "refused",
    [IANUS_APPLICATION_TIMEOUT] = "timeout",
    [IANUS_APPLICATION_UNKNOWN] = "unknown",
    [IANUS_APPLICATION_SUPERSEDED] = "superseded",
};
static const char *const commands[] = {
    [IANUS_COMMAND_RENAME] = "rename",
    [IANUS_COMMAND_REORDER] = "reorder",
    [IANUS_COMMAND_DELETE] = "delete",
    [IANUS_COMMAND_OFF] = "off",
    [IANUS_COMMAND_ENABLE] = "enable",
    [IANUS_COMMAND_CONNECT] = "connect",
    [IANUS_COMMAND_DNS] = "dns",
    [IANUS_COMMAND_OVERRIDES] = "overrides",
    [IANUS_COMMAND_CAPTURE_ADD] = "capture_add",
    [IANUS_COMMAND_CAPTURE_REPLACE] = "capture_replace",
};
static const char *const outcomes[] = {
    [IANUS_COMMAND_BUSY] = "busy",
    [IANUS_COMMAND_INVALID] = "invalid",
    [IANUS_COMMAND_STALE] = "stale",
    [IANUS_COMMAND_NOT_SAVED] = "not_saved",
    [IANUS_COMMAND_UNKNOWN] = "unknown",
    [IANUS_COMMAND_SAVED] = "saved",
    [IANUS_COMMAND_INTENT] = "intent",
    [IANUS_COMMAND_CAPTURED] = "captured",
    [IANUS_COMMAND_INPUT_MISMATCH] = "input_mismatch",
    [IANUS_COMMAND_TIMEOUT] = "timeout",
    [IANUS_COMMAND_UNAVAILABLE] = "unavailable",
    [IANUS_COMMAND_IN_PROGRESS] = "in_progress",
};
static const char *const awg_stages[] = {
    [IANUS_AWG_EVENT_STAGE_ADMISSION] = "admission",
    [IANUS_AWG_EVENT_STAGE_PUBLICATION] = "publication",
    [IANUS_AWG_EVENT_STAGE_PREREQUISITES] = "prerequisites",
    [IANUS_AWG_EVENT_STAGE_PROFILE] = "profile",
    [IANUS_AWG_EVENT_STAGE_NATIVE] = "native",
    [IANUS_AWG_EVENT_STAGE_OUTER] = "outer",
    [IANUS_AWG_EVENT_STAGE_GUARD] = "guard",
    [IANUS_AWG_EVENT_STAGE_HANDSHAKE] = "handshake",
    [IANUS_AWG_EVENT_STAGE_HEALTH] = "health",
    [IANUS_AWG_EVENT_STAGE_DNS] = "dns",
    [IANUS_AWG_EVENT_STAGE_POLICY] = "policy",
    [IANUS_AWG_EVENT_STAGE_RETIREMENT] = "retirement",
    [IANUS_AWG_EVENT_STAGE_COMPLETE] = "complete",
};
static const char *const awg_reasons[] = {
    [IANUS_AWG_EVENT_REASON_NONE] = "none",
    [IANUS_AWG_EVENT_REASON_COMMAND_IN_PROGRESS] = "command_in_progress",
    [IANUS_AWG_EVENT_REASON_TRACKING_BUSY] = "tracking_busy",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY] = "publication_busy",
    [IANUS_AWG_EVENT_REASON_STALE] = "stale",
    [IANUS_AWG_EVENT_REASON_REJECTED] = "rejected",
    [IANUS_AWG_EVENT_REASON_WAN_UNAVAILABLE] = "wan_unavailable",
    [IANUS_AWG_EVENT_REASON_PROFILE_UNAVAILABLE] = "profile_unavailable",
    [IANUS_AWG_EVENT_REASON_PROFILE_INVALID] = "profile_invalid",
    [IANUS_AWG_EVENT_REASON_NATIVE_REFUSED] = "native_refused",
    [IANUS_AWG_EVENT_REASON_ENDPOINT_UNAVAILABLE] = "endpoint_unavailable",
    [IANUS_AWG_EVENT_REASON_ROUTING_REFUSED] = "routing_refused",
    [IANUS_AWG_EVENT_REASON_GUARD_REFUSED] = "guard_refused",
    [IANUS_AWG_EVENT_REASON_HANDSHAKE_UNCONFIRMED] = "handshake_unconfirmed",
    [IANUS_AWG_EVENT_REASON_HEALTH_UNCONFIRMED] = "health_unconfirmed",
    [IANUS_AWG_EVENT_REASON_DNS_REFUSED] = "dns_refused",
    [IANUS_AWG_EVENT_REASON_POLICY_REFUSED] = "policy_refused",
    [IANUS_AWG_EVENT_REASON_CLEANUP_UNCONFIRMED] = "cleanup_unconfirmed",
    [IANUS_AWG_EVENT_REASON_DEADLINE] = "deadline",
    [IANUS_AWG_EVENT_REASON_UNCONFIRMED] = "unconfirmed",
    [IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED] = "dns_baseline_unconfirmed",
    [IANUS_AWG_EVENT_REASON_WAN_CHANGED] = "wan_changed",
    [IANUS_AWG_EVENT_REASON_RESOURCE_UNAVAILABLE] = "resource_unavailable",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_REBOOT_REQUIRED] = "publication_reboot_required",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_TARGET_CHANGED] = "publication_target_changed",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_RUNTIME_UNKNOWN] = "publication_runtime_unknown",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_WAN_RETIREMENT] = "publication_wan_retirement",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_AWG_ACTIVE] = "publication_awg_active",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_AWG_PENDING] = "publication_awg_pending",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_DNS_PENDING] = "publication_dns_pending",
    [IANUS_AWG_EVENT_REASON_PUBLICATION_PROVIDER_ACTIVE] = "publication_provider_active",
};

struct ianus_event_journal_vnext {
    pthread_t writer;
    pthread_mutex_t lock;
    pthread_cond_t ready;
    struct ianus_event_vnext queue[QUEUE_SLOTS];
    size_t count;
    atomic_uint missed;
    atomic_bool missed_overflow;
    bool stopping;
    int file;
    uint64_t latest;
    uint64_t run;
    uint64_t dropped;
};

struct page_state {
    uint64_t latest;
    uint64_t dropped;
    uint64_t damaged;
    uint64_t eviction_floor;
};

struct journal_layout {
    size_t slots;
    size_t header_bytes;
    off_t file_bytes;
};

static const struct journal_layout current_layout = { HISTORY_SLOTS, HEADER_BYTES, FILE_BYTES };
static const struct journal_layout legacy_layout = { LEGACY_SLOTS, LEGACY_HEADER_BYTES, LEGACY_FILE_BYTES };

static bool known(const char *const names[], size_t count, unsigned int value)
{
    return value < count && names[value] != NULL;
}

static bool valid_common(unsigned int kind, unsigned int phase, unsigned int application)
{
    return known(kinds, COUNT(kinds), kind) && known(phases, COUNT(phases), phase) &&
        known(applications, COUNT(applications), application);
}

static bool valid_dns(unsigned int mode, unsigned int stage, unsigned int count)
{
    return known(modes, COUNT(modes), mode) && known(stages, COUNT(stages), stage) &&
        count <= IANUS_DNS_RUNTIME_WAN_LIMIT;
}

static bool valid_awg(unsigned int command, unsigned int stage, unsigned int reason, unsigned int outcome)
{
    return known(commands, COUNT(commands), command) && known(awg_stages, COUNT(awg_stages), stage) &&
        known(awg_reasons, COUNT(awg_reasons), reason) && known(outcomes, COUNT(outcomes), outcome);
}

static bool valid_event(const struct ianus_event_vnext *event)
{
    if (!valid_common(event->kind, event->wan_phase, event->application)) return false;
    if (event->kind == IANUS_EVENT_AWG_COMMAND)
        return valid_awg(event->command, event->awg_stage, event->awg_reason, event->outcome);
    return valid_dns(event->dns_mode, event->dns_stage, event->resolver_count);
}

static uint64_t read_u64(const unsigned char *in)
{
    uint64_t result = 0u;
    for (size_t i = 0u; i < 8u; ++i)
        result = (result << 8u) | in[i];
    return result;
}

static void write_u64(unsigned char *out, uint64_t value)
{
    for (size_t i = 8u; i != 0u; --i) {
        out[i - 1u] = (unsigned char)value;
        value >>= 8u;
    }
}

static uint64_t checksum(const unsigned char *bytes, size_t count)
{
    uint64_t value = UINT64_C(14695981039346656037);
    for (size_t i = 0u; i < count; ++i)
        value = (value ^ bytes[i]) * UINT64_C(1099511628211);
    return value;
}

static uint64_t saturating_add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

void ianus_event_journal_vnext_note_loss(struct ianus_event_journal_vnext *journal, unsigned int count)
{
    if (journal == NULL || count == 0u) return;
    const unsigned int previous = atomic_fetch_add_explicit(&journal->missed, count, memory_order_relaxed);
    if (count > UINT_MAX - previous)
        atomic_store_explicit(&journal->missed_overflow, true, memory_order_relaxed);
}

static unsigned char flags(const struct ianus_event_vnext *event)
{
    return (unsigned char)((event->path_changed ? 1u : 0u) |
        (event->dns_changed ? 2u : 0u) | (event->dns_confirmed ? 4u : 0u) |
        (event->public_fallback ? 8u : 0u));
}

static off_t slot_offset(const struct journal_layout *layout, uint64_t sequence)
{
    return (off_t)(layout->header_bytes + ((sequence - 1u) % layout->slots) * SLOT_BYTES);
}

static void encode_slot(unsigned char *slot, uint64_t sequence, uint64_t run,
    const struct ianus_event_vnext *event)
{
    write_u64(slot, sequence);
    write_u64(slot + 8u, run);
    write_u64(slot + 16u, event->time_ms);
    write_u64(slot + 24u, event->wan_revision);
    write_u64(slot + 32u, event->attempt);
    slot[40] = (unsigned char)event->kind;
    slot[41] = (unsigned char)event->wan_phase;
    slot[44] = (unsigned char)event->application;
    if (event->kind == IANUS_EVENT_AWG_COMMAND) {
        slot[42] = event->command;
        slot[43] = event->awg_stage;
        slot[45] = event->awg_reason;
        slot[46] = event->outcome;
        slot[47] = 1u;
    } else {
        slot[42] = (unsigned char)event->dns_mode;
        slot[43] = (unsigned char)event->dns_stage;
        slot[45] = event->resolver_count;
        slot[46] = flags(event);
        slot[47] = 0u;
    }
    write_u64(slot + 48u, checksum(slot, 48u));
}

static bool valid_slot_payload(const unsigned char *slot)
{
    if (slot[40] == IANUS_EVENT_AWG_COMMAND)
        return valid_awg(slot[42], slot[43], slot[45], slot[46]) &&
            (slot[47] == 1u ||
             (slot[47] > 1u && slot[46] == IANUS_COMMAND_BUSY && read_u64(slot + 32u) == 0u));
    return slot[46] <= 15u && slot[47] == 0u && valid_dns(slot[42], slot[43], slot[45]);
}

static uint64_t valid_sequence(const struct journal_layout *layout, const unsigned char *slot, off_t offset)
{
    const uint64_t sequence = read_u64(slot);
    const uint64_t run = read_u64(slot + 8u);
    if (sequence == 0u || run == 0u || run > sequence || slot_offset(layout, sequence) != offset ||
        !valid_common(slot[40], slot[41], slot[44]) || !valid_slot_payload(slot) ||
        read_u64(slot + 48u) != checksum(slot, 48u)) return 0u;
    return sequence;
}

static bool write_header(int file, uint64_t dropped)
{
    /* Updates to the loss counter leave the checked eviction floor intact. */
    unsigned char header[LEGACY_HEADER_BYTES];
    memcpy(header, magic, sizeof(magic));
    write_u64(header + 8u, dropped);
    write_u64(header + 16u, checksum(header, 16u));
    return pwrite(file, header, sizeof(header), 0) == (ssize_t)sizeof(header);
}

static bool initialize_file(int file, uint64_t dropped, uint64_t eviction_floor)
{
    unsigned char floor[FLOOR_BYTES];
    write_u64(floor, eviction_floor);
    write_u64(floor + 8u, checksum(floor, 8u));
    return ftruncate(file, current_layout.file_bytes) == 0 && write_header(file, dropped) &&
        pwrite(file, floor, sizeof(floor), LEGACY_HEADER_BYTES) == (ssize_t)sizeof(floor);
}

static bool scan(int file, const struct journal_layout *layout, struct page_state *state)
{
    unsigned char header[LEGACY_HEADER_BYTES];
    if (pread(file, header, sizeof(header), 0) != (ssize_t)sizeof(header) ||
        memcmp(header, magic, sizeof(magic)) != 0) return false;
    /* A torn counter update cannot invalidate otherwise complete records. */
    if (read_u64(header + 16u) == checksum(header, 16u))
        state->dropped = read_u64(header + 8u);
    else
        state->damaged = 1u;
    if (layout == &current_layout) {
        unsigned char floor[FLOOR_BYTES];
        if (pread(file, floor, sizeof(floor), LEGACY_HEADER_BYTES) != (ssize_t)sizeof(floor) ||
            read_u64(floor + 8u) != checksum(floor, 8u)) return false;
        state->eviction_floor = read_u64(floor);
        state->latest = state->eviction_floor;
    }

    unsigned char slots[PAGE_SLOTS][SLOT_BYTES];
    const unsigned char empty[SLOT_BYTES] = {0};
    for (size_t start = 0u; start < layout->slots; start += PAGE_SLOTS) {
        const off_t offset = (off_t)(layout->header_bytes + start * SLOT_BYTES);
        if (pread(file, slots, sizeof(slots), offset) != (ssize_t)sizeof(slots)) return false;
        for (size_t i = 0u; i < PAGE_SLOTS; ++i) {
            const uint64_t sequence = valid_sequence(layout, slots[i], offset + (off_t)(i * SLOT_BYTES));
            if (sequence > state->latest) state->latest = sequence;
            if (sequence == 0u && memcmp(slots[i], empty, SLOT_BYTES) != 0) ++state->damaged;
        }
    }
    return true;
}

static uint64_t eviction_boundary(const struct journal_layout *layout, const struct page_state *state)
{
    const uint64_t overwritten = state->latest > layout->slots ? state->latest - layout->slots : 0u;
    return overwritten > state->eviction_floor ? overwritten : state->eviction_floor;
}

static bool private_directory(int directory)
{
    struct stat status;
    return fstat(directory, &status) == 0 && S_ISDIR(status.st_mode) &&
        (status.st_mode & 0777u) == 0700u && status.st_uid == geteuid();
}

static bool owned_journal_file(const struct stat *status)
{
    return S_ISREG(status->st_mode) && (status->st_mode & 0777u) == 0600u &&
        status->st_nlink == 1u && status->st_uid == geteuid();
}

static const struct journal_layout *file_layout(int file)
{
    struct stat status;
    if (fstat(file, &status) != 0 || !owned_journal_file(&status)) return NULL;
    if (status.st_size == current_layout.file_bytes) return &current_layout;
    if (status.st_size == legacy_layout.file_bytes) return &legacy_layout;
    return NULL;
}

static bool remove_interrupted_growth(int directory)
{
    struct stat status;
    if (fstatat(directory, GROW_FILE, &status, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
    return owned_journal_file(&status) && (status.st_size == 0 || status.st_size == current_layout.file_bytes) &&
        unlinkat(directory, GROW_FILE, 0) == 0;
}

/* Preserve the legacy inode until the migrated file has its complete
 * header and valid records. Only the retained legacy slots occupy pages
 * in the sparse replacement while both inodes are present. */
static int grow_file(int directory, int legacy, struct page_state *state)
{
    if (!remove_interrupted_growth(directory)) return -1;
    const int file = openat(directory, GROW_FILE, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW |
        O_CREAT | O_EXCL, 0600);
    if (file < 0) return -1;
    const uint64_t floor = eviction_boundary(&legacy_layout, state);
    const uint64_t dropped = saturating_add(state->dropped, state->damaged);
    struct stat status;
    if (fstat(file, &status) != 0 || !owned_journal_file(&status) || status.st_size != 0 ||
        flock(file, LOCK_EX | LOCK_NB) != 0 || !initialize_file(file, dropped, floor)) goto fail;
    for (uint64_t sequence = state->latest; sequence > floor; --sequence) {
        unsigned char slot[SLOT_BYTES];
        const off_t offset = slot_offset(&legacy_layout, sequence);
        if (pread(legacy, slot, sizeof(slot), offset) != (ssize_t)sizeof(slot)) goto fail;
        if (valid_sequence(&legacy_layout, slot, offset) == sequence &&
            pwrite(file, slot, sizeof(slot), slot_offset(&current_layout, sequence)) != (ssize_t)sizeof(slot))
            goto fail;
    }
    if (renameat(directory, GROW_FILE, directory, EVENT_FILE) != 0) goto fail;
    state->eviction_floor = floor;
    state->dropped = dropped;
    state->damaged = 0u;
    return file;
fail:
    (void)unlinkat(directory, GROW_FILE, 0);
    (void)close(file);
    return -1;
}

static int open_writer(int directory, struct page_state *state)
{
    const int flags_in = O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW;
    int file = openat(directory, EVENT_FILE, flags_in | O_CREAT | O_EXCL, 0600);
    const bool created = file >= 0;
    if (!created) file = openat(directory, EVENT_FILE, flags_in);
    if (file < 0) return -1;
    if (created) {
        struct stat status;
        if (fstat(file, &status) != 0 || !owned_journal_file(&status) || status.st_size != 0 ||
            flock(file, LOCK_EX | LOCK_NB) != 0 || !initialize_file(file, 0u, 0u)) {
            (void)unlinkat(directory, EVENT_FILE, 0);
            goto fail;
        }
    } else {
        if (flock(file, LOCK_SH | LOCK_NB) != 0) goto fail;
        const struct journal_layout *layout = file_layout(file);
        if (!layout) goto fail;
        /* Conversion can release the shared lock before taking the exclusive
         * lock. Recheck that this is still the linked legacy inode. */
        if (layout == &legacy_layout &&
            (flock(file, LOCK_EX | LOCK_NB) != 0 || file_layout(file) != layout)) goto fail;
        if (!scan(file, layout, state) || state->latest == UINT64_MAX) goto fail;
        if (layout == &legacy_layout) {
            const int replacement = grow_file(directory, file, state);
            if (replacement < 0) goto fail;
            (void)close(file);
            file = replacement;
        }
    }
    if (flock(file, LOCK_UN) != 0) goto fail;
    return file;
fail:
    (void)close(file);
    return -1;
}

/* Extend only the last stored anonymous Busy record. Its sequence and first
 * occurrence stay stable, so readers can keep using exclusive cursors. */
static bool extend_busy(const struct ianus_event_journal_vnext *journal,
    const struct ianus_event_vnext *event, unsigned char *slot)
{
    if (event->kind != IANUS_EVENT_AWG_COMMAND || event->outcome != IANUS_COMMAND_BUSY ||
        event->attempt != 0u || journal->latest == 0u) return false;
    const off_t offset = slot_offset(&current_layout, journal->latest);
    if (pread(journal->file, slot, SLOT_BYTES, offset) != (ssize_t)SLOT_BYTES ||
        valid_sequence(&current_layout, slot, offset) != journal->latest || read_u64(slot + 8u) != journal->run ||
        slot[40] != IANUS_EVENT_AWG_COMMAND || slot[41] != event->wan_phase ||
        slot[42] != event->command || slot[43] != event->awg_stage || slot[44] != event->application ||
        slot[45] != event->awg_reason || slot[46] != IANUS_COMMAND_BUSY || slot[47] == UINT8_MAX ||
        read_u64(slot + 24u) != event->wan_revision || read_u64(slot + 32u) != 0u) return false;
    const uint64_t first_ms = read_u64(slot + 16u);
    if (event->time_ms < first_ms || event->time_ms - first_ms >= BUSY_WINDOW_MS) return false;
    ++slot[47];
    write_u64(slot + 48u, checksum(slot, 48u));
    return true;
}

static void store_batch(struct ianus_event_journal_vnext *journal,
    const struct ianus_event_vnext *events, size_t count, unsigned int missed)
{
    if (flock(journal->file, LOCK_EX | LOCK_NB) != 0) {
        ianus_event_journal_vnext_note_loss(journal, missed);
        ianus_event_journal_vnext_note_loss(journal, (unsigned int)count);
        return;
    }
    size_t stored = 0u;
    for (; stored < count && journal->latest < UINT64_MAX; ++stored) {
        unsigned char slot[SLOT_BYTES];
        const bool repeat = extend_busy(journal, &events[stored], slot);
        const uint64_t sequence = repeat ? journal->latest : journal->latest + 1u;
        if (!repeat) encode_slot(slot, sequence, journal->run, &events[stored]);
        if (pwrite(journal->file, slot, sizeof(slot), slot_offset(&current_layout, sequence)) !=
            (ssize_t)sizeof(slot)) break;
        journal->latest = sequence;
    }
    const uint64_t lost = (uint64_t)missed + (count - stored);
    if (lost != 0u) {
        const uint64_t total = saturating_add(journal->dropped, lost);
        if (write_header(journal->file, total))
            journal->dropped = total;
        else
            ianus_event_journal_vnext_note_loss(journal, lost > UINT_MAX ? UINT_MAX : (unsigned int)lost);
    }
    (void)flock(journal->file, LOCK_UN);
}

static void *write_events(void *argument)
{
    struct ianus_event_journal_vnext *journal = argument;
    for (;;) {
        struct ianus_event_vnext batch[QUEUE_SLOTS];
        (void)pthread_mutex_lock(&journal->lock);
        while (journal->count == 0u && !journal->stopping)
            (void)pthread_cond_wait(&journal->ready, &journal->lock);
        const bool stopping = journal->stopping;
        const size_t count = journal->count;
        memcpy(batch, journal->queue, count * sizeof(*batch));
        journal->count = 0u;
        unsigned int missed = atomic_exchange_explicit(&journal->missed, 0u, memory_order_relaxed);
        if (atomic_exchange_explicit(&journal->missed_overflow, false, memory_order_relaxed))
            missed = UINT_MAX;
        (void)pthread_mutex_unlock(&journal->lock);
        if (count != 0u || missed != 0u) store_batch(journal, batch, count, missed);
        if (stopping) return NULL;
        /* Bound write rate independently of incoming activity. A failed
         * batch is counted and never retried; its loss count piggybacks on a
         * future batch when storage is writable again. */
        const struct timespec pause = { .tv_nsec = 100000000 };
        (void)nanosleep(&pause, NULL);
    }
}

struct ianus_event_journal_vnext *ianus_event_journal_vnext_start(int run_fd)
{
    if (!private_directory(run_fd)) return NULL;
    struct page_state state = {0};
    const int file = open_writer(run_fd, &state);
    if (file < 0) return NULL;
    struct ianus_event_journal_vnext *journal = calloc(1u, sizeof(*journal));
    if (journal == NULL) goto close_file;
    journal->file = file;
    journal->latest = state.latest;
    journal->run = state.latest + 1u;
    journal->dropped = state.dropped;
    atomic_init(&journal->missed, 0u);
    atomic_init(&journal->missed_overflow, false);
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
        journal->queue[journal->count++] = (struct ianus_event_vnext){
            .kind = IANUS_EVENT_SERVICE_STARTED,
            .time_ms = (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u,
        };
    }
    if (pthread_mutex_init(&journal->lock, NULL) != 0) goto free_journal;
    if (pthread_cond_init(&journal->ready, NULL) != 0) goto destroy_lock;
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) goto destroy_condition;
    sigset_t signals, old_signals;
    (void)sigemptyset(&signals);
    (void)sigaddset(&signals, SIGINT);
    (void)sigaddset(&signals, SIGTERM);
    const long minimum_stack_bytes = sysconf(_SC_THREAD_STACK_MIN);
    const size_t stack_bytes = minimum_stack_bytes > (long)WRITER_STACK_BYTES ?
        (size_t)minimum_stack_bytes : WRITER_STACK_BYTES;
    bool started = false;
    if (pthread_attr_setstacksize(&attributes, stack_bytes) == 0 &&
        pthread_sigmask(SIG_BLOCK, &signals, &old_signals) == 0) {
        started = pthread_create(&journal->writer, &attributes, write_events, journal) == 0;
        (void)pthread_sigmask(SIG_SETMASK, &old_signals, NULL);
    }
    (void)pthread_attr_destroy(&attributes);
    if (started) return journal;
destroy_condition:
    (void)pthread_cond_destroy(&journal->ready);
destroy_lock:
    (void)pthread_mutex_destroy(&journal->lock);
free_journal:
    free(journal);
close_file:
    (void)close(file);
    return NULL;
}

void ianus_event_journal_vnext_stop(struct ianus_event_journal_vnext *journal)
{
    if (journal == NULL) return;
    (void)pthread_mutex_lock(&journal->lock);
    journal->stopping = true;
    (void)pthread_cond_signal(&journal->ready);
    (void)pthread_mutex_unlock(&journal->lock);
    if (pthread_join(journal->writer, NULL) != 0) return;
    (void)close(journal->file);
    (void)pthread_cond_destroy(&journal->ready);
    (void)pthread_mutex_destroy(&journal->lock);
    free(journal);
}

void ianus_event_journal_vnext_offer(struct ianus_event_journal_vnext *journal,
    const struct ianus_event_vnext *event)
{
    if (journal == NULL || event == NULL || !valid_event(event)) return;
    if (pthread_mutex_trylock(&journal->lock) != 0) {
        ianus_event_journal_vnext_note_loss(journal, 1u);
        return;
    }
    if (journal->count == QUEUE_SLOTS)
        ianus_event_journal_vnext_note_loss(journal, 1u);
    else
        journal->queue[journal->count++] = *event;
    (void)pthread_cond_signal(&journal->ready);
    (void)pthread_mutex_unlock(&journal->lock);
}

static const char *literal_bool(const unsigned char value, unsigned int mask)
{
    return (value & mask) != 0u ? "true" : "false";
}

static int print_event(char *out, size_t capacity, const unsigned char *slot, bool comma)
{
    if (slot[40] == IANUS_EVENT_AWG_COMMAND)
        return snprintf(out, capacity,
            "%s{\"sequence\":\"%" PRIu64 "\",\"time_ms\":\"%" PRIu64 "\",\"run\":\"%" PRIu64
            "\",\"wan_revision\":\"%" PRIu64 "\",\"attempt\":\"%" PRIu64
            "\",\"kind\":\"%s\",\"wan_phase\":\"%s\",\"application\":\"%s\","
            "\"command\":\"%s\",\"stage\":\"%s\",\"reason\":\"%s\",\"outcome\":\"%s\",\"count\":%u}",
            comma ? "," : "", read_u64(slot), read_u64(slot + 16u), read_u64(slot + 8u),
            read_u64(slot + 24u), read_u64(slot + 32u), kinds[slot[40]], phases[slot[41]],
            applications[slot[44]], commands[slot[42]], awg_stages[slot[43]], awg_reasons[slot[45]],
            outcomes[slot[46]], (unsigned int)slot[47]);
    return snprintf(out, capacity,
        "%s{\"sequence\":\"%" PRIu64 "\",\"time_ms\":\"%" PRIu64 "\",\"run\":\"%" PRIu64
        "\",\"wan_revision\":\"%" PRIu64 "\",\"attempt\":\"%" PRIu64
        "\",\"kind\":\"%s\",\"wan_phase\":\"%s\",\"dns_mode\":\"%s\",\"dns_stage\":\"%s\","
        "\"application\":\"%s\",\"resolver_count\":%u,\"path_changed\":%s,\"dns_changed\":%s,"
        "\"dns_confirmed\":%s,\"public_fallback\":%s}",
        comma ? "," : "", read_u64(slot), read_u64(slot + 16u), read_u64(slot + 8u),
        read_u64(slot + 24u), read_u64(slot + 32u), kinds[slot[40]], phases[slot[41]],
        modes[slot[42]], stages[slot[43]], applications[slot[44]], (unsigned int)slot[45],
        literal_bool(slot[46], 1u), literal_bool(slot[46], 2u), literal_bool(slot[46], 4u),
        literal_bool(slot[46], 8u));
}

static size_t format_page(int file, const struct journal_layout *layout, const struct page_state *state, uint64_t before,
    char *out, size_t capacity)
{
    size_t length = sizeof("{\"events\":[") - 1u;
    if (length >= capacity) return 0u;
    memcpy(out, "{\"events\":[", length);
    const uint64_t evicted = eviction_boundary(layout, state);
    uint64_t sequence = before != 0u && before <= state->latest ? before - 1u : state->latest;
    size_t count = 0u;
    for (; sequence > evicted && count < PAGE_SLOTS; --sequence) {
        unsigned char slot[SLOT_BYTES];
        const off_t offset = slot_offset(layout, sequence);
        if (pread(file, slot, sizeof(slot), offset) != (ssize_t)sizeof(slot)) return 0u;
        if (valid_sequence(layout, slot, offset) != sequence) continue;
        const int size = print_event(out + length, capacity - length, slot, count != 0u);
        if (size < 0 || (size_t)size >= capacity - length) return 0u;
        length += (size_t)size;
        ++count;
    }
    char next_before[24] = "null";
    if (sequence > evicted)
        (void)snprintf(next_before, sizeof(next_before), "\"%" PRIu64 "\"", sequence + 1u);
    const int tail = snprintf(out + length, capacity - length,
        "],\"next_before\":%s,\"evicted\":\"%" PRIu64 "\",\"dropped\":\"%" PRIu64 "\"}",
        next_before, evicted, saturating_add(state->dropped, state->damaged));
    return tail > 0 && (size_t)tail < capacity - length ? length + (size_t)tail : 0u;
}

size_t ianus_event_journal_vnext_page(int run_fd, uint64_t before, char *out, size_t capacity)
{
    if (out == NULL || capacity == 0u || !private_directory(run_fd)) return 0u;
    if (capacity > IANUS_EVENT_JOURNAL_PAGE_CAP) capacity = IANUS_EVENT_JOURNAL_PAGE_CAP;
    const int file = openat(run_fd, EVENT_FILE, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (file < 0) return 0u;
    size_t length = 0u;
    if (flock(file, LOCK_SH | LOCK_NB) == 0) {
        const struct journal_layout *layout = file_layout(file);
        struct page_state state = {0};
        if (layout && scan(file, layout, &state)) length = format_page(file, layout, &state, before, out, capacity);
    }
    (void)close(file);
    return length;
}
