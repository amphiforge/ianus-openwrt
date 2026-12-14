#define _GNU_SOURCE
#include "ianus_event_journal_vnext.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    PAGE_SLOTS = 16,
    HISTORY_SLOTS = 1168,
    LEGACY_SLOTS = 256,
    SLOT_BYTES = 56,
    HEADER_BYTES = 40,
    LEGACY_HEADER_BYTES = 24,
    HISTORY_BYTES = HEADER_BYTES + HISTORY_SLOTS * SLOT_BYTES,
    LEGACY_BYTES = LEGACY_HEADER_BYTES + LEGACY_SLOTS * SLOT_BYTES,
};

static void pause_ms(long milliseconds)
{
    const struct timespec duration = { .tv_nsec = milliseconds * 1000000L };
    (void)nanosleep(&duration, NULL);
}

static uint64_t field(const char *json, const char *name)
{
    const char *found = strstr(json, name);
    assert(found != NULL);
    char *end;
    const unsigned long long parsed = strtoull(found + strlen(name), &end, 10);
    assert(end != found + strlen(name) && *end == '"');
    return (uint64_t)parsed;
}

static void page(int directory, uint64_t cursor, char *out)
{
    const size_t size = ianus_event_journal_vnext_page(directory, cursor, out,
        IANUS_EVENT_JOURNAL_PAGE_CAP);
    assert(size != 0u && size == strlen(out) && size < IANUS_EVENT_JOURNAL_PAGE_CAP);
}

static struct ianus_event_vnext sample(uint64_t revision)
{
    return (struct ianus_event_vnext){
        .kind = IANUS_EVENT_DNS_FINISHED,
        .time_ms = revision * 3u,
        .wan_revision = revision,
        .attempt = revision + 1u,
        .wan_phase = IANUS_WAN_PHASE_UP,
        .dns_mode = IANUS_DNS_RUNTIME_DIRECT,
        .dns_stage = IANUS_DNS_STAGE_COMPLETE,
        .application = IANUS_APPLICATION_CONFIRMED,
        .resolver_count = 2,
        .dns_changed = true,
        .dns_confirmed = true,
        .public_fallback = true,
    };
}

static struct ianus_event_vnext awg_busy(uint64_t time_ms)
{
    return (struct ianus_event_vnext){
        .kind = IANUS_EVENT_AWG_COMMAND,
        .time_ms = time_ms,
        .wan_revision = 6u,
        .wan_phase = IANUS_WAN_PHASE_UP,
        .command = IANUS_COMMAND_CONNECT,
        .awg_stage = IANUS_AWG_EVENT_STAGE_ADMISSION,
        .awg_reason = IANUS_AWG_EVENT_REASON_COMMAND_IN_PROGRESS,
        .outcome = IANUS_COMMAND_BUSY,
    };
}

static void paced_offer(struct ianus_event_journal_vnext *journal, const struct ianus_event_vnext *event)
{
    ianus_event_journal_vnext_offer(journal, event);
    pause_ms(120);
}

static void check_awg_fields(int directory)
{
    struct ianus_event_journal_vnext *journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    pause_ms(120);
    const struct ianus_event_vnext dns = sample(6u);
    paced_offer(journal, &dns);

    struct ianus_event_vnext event = awg_busy(1000u);
    paced_offer(journal, &event);
    event.time_ms = 2000u;
    paced_offer(journal, &event);
    event.time_ms = 300999u;
    paced_offer(journal, &event);
    event.time_ms = 301000u; /* Window is relative to the first occurrence. */
    paced_offer(journal, &event);
    event.command = IANUS_COMMAND_OFF;
    paced_offer(journal, &event);
    event.command = IANUS_COMMAND_CONNECT;
    event.attempt = 8u;
    paced_offer(journal, &event);
    event.attempt = 9u;
    paced_offer(journal, &event);

    event.attempt = 10u;
    event.command = IANUS_COMMAND_ENABLE;
    event.outcome = IANUS_COMMAND_SAVED;
    event.application = IANUS_APPLICATION_REFUSED;
    event.awg_stage = IANUS_AWG_EVENT_STAGE_PROFILE;
    event.awg_reason = IANUS_AWG_EVENT_REASON_PROFILE_INVALID;
    ianus_event_journal_vnext_note_loss(journal, 7u);
    paced_offer(journal, &event);
    event.awg_stage = UINT8_MAX;
    paced_offer(journal, &event);
    ianus_event_journal_vnext_stop(journal);

    char json[IANUS_EVENT_JOURNAL_PAGE_CAP];
    page(directory, 0u, json);
    assert(field(json, "\"sequence\":\"") == 8u);
    assert(field(json, "\"dropped\":\"") == 7u);
    assert(strstr(json, "\"application\":\"refused\",\"command\":\"enable\","
        "\"stage\":\"profile\",\"reason\":\"profile_invalid\",\"outcome\":\"saved\",\"count\":1}") != NULL);
    assert(strstr(json, "\"command\":\"off\",\"stage\":\"admission\","
        "\"reason\":\"command_in_progress\",\"outcome\":\"busy\",\"count\":1}") != NULL);
    assert(strstr(json, "\"attempt\":\"8\"") != NULL);
    assert(strstr(json, "\"attempt\":\"9\"") != NULL);
    assert(strstr(json, "\"time_ms\":\"1000\"") != NULL);
    assert(strstr(json, "\"time_ms\":\"2000\"") == NULL);
    assert(strstr(json, "\"time_ms\":\"300999\"") == NULL);
    assert(strstr(json, "\"time_ms\":\"301000\"") != NULL);
    assert(strstr(json, "\"outcome\":\"busy\",\"count\":3}") != NULL);
    assert(strstr(json, "\"kind\":\"dns_finished\",\"wan_phase\":\"up\",\"dns_mode\":\"direct\"") != NULL);

    journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    ianus_event_journal_vnext_stop(journal);
    page(directory, 9u, json);
    assert(field(json, "\"sequence\":\"") == 8u);
    assert(strstr(json, "\"outcome\":\"busy\",\"count\":3}") != NULL);
    struct stat status;
    assert(fstatat(directory, "events.v1", &status, AT_SYMLINK_NOFOLLOW) == 0 && status.st_size == HISTORY_BYTES);
    assert(unlinkat(directory, "events.v1", 0) == 0);
}

static void check_working_day(int directory)
{
    struct ianus_event_journal_vnext *journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    pause_ms(120);
    for (uint64_t interval = 0u; interval <= 24u; ++interval) {
        const uint64_t time_ms = 1000000u + interval * UINT64_C(1200000);
        struct ianus_event_vnext dns = sample(interval);
        dns.time_ms = time_ms;
        paced_offer(journal, &dns);
        struct ianus_event_vnext event = awg_busy(time_ms + 1u);
        for (size_t request = 0u; request < 12u; ++request) {
            ianus_event_journal_vnext_offer(journal, &event);
            ++event.time_ms;
        }
        pause_ms(120);
        event.attempt = interval + 1u;
        event.outcome = IANUS_COMMAND_INTENT;
        event.application = IANUS_APPLICATION_CONFIRMED;
        event.awg_stage = IANUS_AWG_EVENT_STAGE_COMPLETE;
        event.awg_reason = IANUS_AWG_EVENT_REASON_NONE;
        paced_offer(journal, &event);
    }
    ianus_event_journal_vnext_stop(journal);

    char json[IANUS_EVENT_JOURNAL_PAGE_CAP];
    page(directory, 0u, json);
    assert(field(json, "\"time_ms\":\"") >= UINT64_C(29800000));
    assert(field(json, "\"evicted\":\"") == 0u);
    assert(field(json, "\"sequence\":\"") <= 76u);
    page(directory, 3u, json);
    assert(field(json, "\"time_ms\":\"") == 1000000u);
    assert(strstr(json, "\"kind\":\"service_started\"") != NULL);
    assert(unlinkat(directory, "events.v1", 0) == 0);
}

static void check_paging(int directory, uint64_t latest, size_t retained)
{
    char json[IANUS_EVENT_JOURNAL_PAGE_CAP];
    uint64_t before = 0u;
    uint64_t expected = latest;
    size_t entries = 0u;
    do {
        page(directory, before, json);
        const char *event = json;
        const size_t remaining = retained - entries;
        size_t in_page = 0u;
        while ((event = strstr(event, "\"sequence\":\"")) != NULL) {
            assert(field(event, "\"sequence\":\"") == expected--);
            ++in_page;
            ++entries;
            ++event;
        }
        assert(in_page == (remaining < PAGE_SLOTS ? remaining : PAGE_SLOTS));
        before = strstr(json, "\"next_before\":null") != NULL ?
            0u : field(json, "\"next_before\":\"");
        assert(before == (entries == retained ? 0u : expected + 1u));
    } while (before != 0u);
    assert(entries == retained && expected == latest - retained);
}

static struct ianus_event_journal_vnext *start_with_limit(int directory, rlim_t maximum)
{
    struct rlimit original;
    assert(getrlimit(RLIMIT_FSIZE, &original) == 0);
    struct rlimit limited = original;
    limited.rlim_cur = maximum;
    const struct sigaction ignored = { .sa_handler = SIG_IGN };
    struct sigaction old;
    assert(sigaction(SIGXFSZ, &ignored, &old) == 0);
    assert(setrlimit(RLIMIT_FSIZE, &limited) == 0);
    struct ianus_event_journal_vnext *journal = ianus_event_journal_vnext_start(directory);
    assert(setrlimit(RLIMIT_FSIZE, &original) == 0);
    assert(sigaction(SIGXFSZ, &old, NULL) == 0);
    return journal;
}

static void check_failed_creation(int directory)
{
    assert(start_with_limit(directory, 1u) == NULL);
    struct stat status;
    assert(fstatat(directory, "events.v1", &status, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
}

/* Synthetic fixtures encode the on-disk records independently of the writer.
 * The legacy fixture includes a wrap in each layout and an earlier service run. */
static void fixture_u64(unsigned char *bytes, uint64_t value)
{
    for (size_t end = 8u; end > 0u; --end) {
        bytes[end - 1u] = (unsigned char)value;
        value >>= 8u;
    }
}

static uint64_t fixture_checksum(const unsigned char *bytes, size_t count)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    for (size_t index = 0u; index < count; ++index)
        digest = (digest ^ bytes[index]) * UINT64_C(1099511628211);
    return digest;
}

static void seed_slots(int file, uint64_t latest, uint64_t slots, off_t header, uint64_t last_run)
{
    for (uint64_t sequence = latest - slots + 1u; sequence <= latest; ++sequence) {
        /* Legacy DNS-finished, WAN up, direct, complete, applied, two
         * resolvers, changed and confirmed DNS with public fallback. */
        unsigned char record[SLOT_BYTES] = {
            [40] = 3u, [41] = 1u, [43] = 7u, [44] = 2u, [45] = 2u, [46] = 14u,
        };
        fixture_u64(record, sequence);
        fixture_u64(record + 8u, sequence < last_run ? 1u : last_run);
        fixture_u64(record + 16u, sequence * 3u);
        fixture_u64(record + 24u, sequence);
        fixture_u64(record + 32u, sequence + 1u);
        fixture_u64(record + 48u, fixture_checksum(record, 48u));
        const off_t offset = header + (off_t)(((sequence - 1u) % slots) * SLOT_BYTES);
        assert(pwrite(file, record, sizeof(record), offset) == (ssize_t)sizeof(record));
    }
}

static void check_grow_legacy(int directory)
{
    const uint64_t latest = 1372u;
    const uint64_t prior_run = 1250u;
    const uint64_t prior_drops = 7u;
    const uint64_t prior_evicted = latest - LEGACY_SLOTS;
    const int legacy = openat(directory, "events.v1", O_CREAT | O_EXCL | O_RDWR, 0600);
    assert(legacy >= 0);
    unsigned char header[LEGACY_HEADER_BYTES] = "IANUSEV1";
    fixture_u64(header + 8u, prior_drops);
    fixture_u64(header + 16u, fixture_checksum(header, 16u));
    assert(pwrite(legacy, header, sizeof(header), 0) == (ssize_t)sizeof(header));
    seed_slots(legacy, latest, LEGACY_SLOTS, LEGACY_HEADER_BYTES, prior_run);
    unsigned char before[LEGACY_BYTES];
    assert(pread(legacy, before, sizeof(before), 0) == (ssize_t)sizeof(before));
    struct stat original;
    assert(fstat(legacy, &original) == 0 && original.st_size == LEGACY_BYTES);
    check_paging(directory, latest, LEGACY_SLOTS);

    /* A reader, an allocation failure, and a foreign migration name must
     * leave the old inode and all its data available for a later retry. */
    assert(flock(legacy, LOCK_SH | LOCK_NB) == 0);
    assert(ianus_event_journal_vnext_start(directory) == NULL);
    assert(flock(legacy, LOCK_UN) == 0);
    assert(start_with_limit(directory, LEGACY_BYTES) == NULL);
    struct stat status;
    assert(fstatat(directory, "events.v1.grow", &status, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    assert(symlinkat("/dev/null", directory, "events.v1.grow") == 0);
    assert(ianus_event_journal_vnext_start(directory) == NULL);
    assert(fstatat(directory, "events.v1.grow", &status, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(status.st_mode));
    assert(unlinkat(directory, "events.v1.grow", 0) == 0);
    assert(fstatat(directory, "events.v1", &status, AT_SYMLINK_NOFOLLOW) == 0 &&
        status.st_ino == original.st_ino && status.st_size == LEGACY_BYTES);
    unsigned char after[LEGACY_BYTES];
    assert(pread(legacy, after, sizeof(after), 0) == (ssize_t)sizeof(after));
    assert(memcmp(before, after, sizeof(before)) == 0);

    /* A stopped migration can leave its owned sparse candidate behind. */
    const int interrupted = openat(directory, "events.v1.grow", O_CREAT | O_EXCL | O_RDWR, 0600);
    assert(interrupted >= 0);
    assert(ftruncate(interrupted, HISTORY_BYTES) == 0 && pwrite(interrupted, "X", 1u, 0) == 1);
    assert(close(interrupted) == 0);
    struct ianus_event_journal_vnext *journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    ianus_event_journal_vnext_stop(journal);
    assert(fstatat(directory, "events.v1.grow", &status, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
    assert(fstatat(directory, "events.v1", &status, AT_SYMLINK_NOFOLLOW) == 0 &&
        status.st_ino != original.st_ino && status.st_size == HISTORY_BYTES);
    assert(close(legacy) == 0);
    char json[IANUS_EVENT_JOURNAL_PAGE_CAP];
    page(directory, latest + 1u, json);
    assert(field(json, "\"run\":\"") == prior_run);
    assert(field(json, "\"dropped\":\"") == prior_drops);
    assert(field(json, "\"evicted\":\"") == prior_evicted);
    page(directory, prior_run, json);
    assert(field(json, "\"run\":\"") == 1u);
    page(directory, 0u, json);
    assert(field(json, "\"sequence\":\"") == latest + 1u);
    assert(field(json, "\"run\":\"") == latest + 1u);
    assert(strstr(json, "\"kind\":\"service_started\"") != NULL);

    journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    pause_ms(120);
    const struct ianus_event_vnext event = sample(42u);
    ianus_event_journal_vnext_offer(journal, &event);
    ianus_event_journal_vnext_stop(journal);
    page(directory, 0u, json);
    assert(field(json, "\"sequence\":\"") == latest + 3u);
    assert(field(json, "\"run\":\"") == latest + 2u);
    assert(field(json, "\"evicted\":\"") == prior_evicted);
    assert(field(json, "\"dropped\":\"") == prior_drops);
    check_paging(directory, latest + 3u, LEGACY_SLOTS + 3u);
    assert(unlinkat(directory, "events.v1", 0) == 0);
}

int main(void)
{
    char path[4096];
    const char *temporary = getenv("TMPDIR");
    const int path_size = snprintf(path, sizeof(path), "%s/ianus-journal-test.XXXXXX",
        temporary != NULL && temporary[0] == '/' ? temporary : "/tmp");
    assert(path_size > 0 && (size_t)path_size < sizeof(path));
    assert(mkdtemp(path) != NULL);
    const int directory = open(path, O_RDONLY | O_DIRECTORY);
    assert(directory >= 0);

    check_failed_creation(directory);
    check_awg_fields(directory);
    check_working_day(directory);
    check_grow_legacy(directory);
    struct ianus_event_journal_vnext *journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    ianus_event_journal_vnext_stop(journal);
    const int seeded = openat(directory, "events.v1", O_RDWR);
    assert(seeded >= 0);
    /* Prime the full-size ring before exercising its live wrap and overflow. */
    seed_slots(seeded, HISTORY_SLOTS, HISTORY_SLOTS, HEADER_BYTES, 1u);
    assert(close(seeded) == 0);
    journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    pause_ms(120);

    /* A stalled or noisy producer loses diagnostics instead of growing the
     * file or pending queue. Keep one following complete result for display. */
    const struct ianus_event_vnext duplicate = sample(900u);
    for (size_t i = 0u; i < 20000u; ++i)
        ianus_event_journal_vnext_offer(journal, &duplicate);
    ianus_event_journal_vnext_stop(journal);
    char json[IANUS_EVENT_JOURNAL_PAGE_CAP];
    page(directory, 0u, json);
    const uint64_t latest = field(json, "\"sequence\":\"");
    assert(latest > HISTORY_SLOTS && field(json, "\"evicted\":\"") == latest - HISTORY_SLOTS);
    assert(field(json, "\"dropped\":\"") != 0u);
    assert(strstr(json, "\"kind\":\"dns_finished\"") != NULL);
    assert(strstr(json, "\"application\":\"applied\"") != NULL);
    assert(strstr(json, "\"dns_confirmed\":true") != NULL);
    assert(strstr(json, "\"public_fallback\":true") != NULL);
    check_paging(directory, latest, HISTORY_SLOTS);
    assert(ianus_event_journal_vnext_page(directory, 0u, json, 64u) == 0u);

    const int file = openat(directory, "events.v1", O_RDWR);
    assert(file >= 0);
    struct stat status;
    assert(fstat(file, &status) == 0 && status.st_size > 0 && status.st_size <= 64 * 1024);
    const off_t size = status.st_size;
    assert(size == HISTORY_BYTES);
    assert(flock(file, LOCK_EX | LOCK_NB) == 0);
    assert(ianus_event_journal_vnext_page(directory, 0u, json, sizeof(json)) == 0u);
    assert(flock(file, LOCK_UN) == 0);

    journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    struct ianus_event_vnext invalid = sample(910u);
    invalid.resolver_count = 9u;
    ianus_event_journal_vnext_offer(journal, &invalid);
    ianus_event_journal_vnext_stop(journal);
    page(directory, 0u, json);
    assert(field(json, "\"sequence\":\"") == latest + 1u);
    assert(field(json, "\"run\":\"") == latest + 1u);
    assert(strstr(json, "\"kind\":\"service_started\"") != NULL);
    assert(strstr(json, "\"wan_revision\":\"910\"") == NULL);
    page(directory, latest + 1u, json);
    assert(field(json, "\"sequence\":\"") == latest);
    assert(field(json, "\"run\":\"") == HISTORY_SLOTS + 1u);
    assert(fstat(file, &status) == 0 && status.st_size == size);

    assert(flock(file, LOCK_SH | LOCK_NB) == 0);
    journal = ianus_event_journal_vnext_start(directory);
    assert(journal != NULL);
    assert(flock(file, LOCK_UN) == 0);
    ianus_event_journal_vnext_stop(journal);
    page(directory, 0u, json);

    /* A torn slot is omitted while its neighbours remain usable. A file
     * with foreign metadata is refused and stays untouched. */
    const uint64_t prior_drops = field(json, "\"dropped\":\"");
    unsigned char last;
    assert(pread(file, &last, 1u, size - 1) == 1);
    last ^= 1u;
    assert(pwrite(file, &last, 1u, size - 1) == 1);
    page(directory, 0u, json);
    assert(field(json, "\"dropped\":\"") == prior_drops + 1u);
    assert(pwrite(file, "X", 1u, 0) == 1);
    assert(ianus_event_journal_vnext_page(directory, 0u, json, sizeof(json)) == 0u);
    assert(ianus_event_journal_vnext_start(directory) == NULL);
    char first;
    assert(pread(file, &first, 1u, 0) == 1 && first == 'X');
    assert(close(file) == 0);
    assert(unlinkat(directory, "events.v1", 0) == 0);
    assert(symlinkat("/dev/null", directory, "events.v1") == 0);
    assert(ianus_event_journal_vnext_start(directory) == NULL);
    assert(ianus_event_journal_vnext_page(directory, 0u, json, sizeof(json)) == 0u);
    assert(unlinkat(directory, "events.v1", 0) == 0);
    assert(close(directory) == 0 && rmdir(path) == 0);
    puts("PASS event journal: AWG reasons, Busy coalescing, simulated 8 hours, 64 KiB wrap and paging, legacy migration, loss, reopen, and damaged storage");
    return 0;
}
