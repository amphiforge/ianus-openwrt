#define _GNU_SOURCE

#include "ianus_capture_vnext.h"
#include "ianus_awg_ownership_vnext.h"
#include "ianus_awg_profile_vnext.h"
#include "ianus_awg_runtime_vnext.h"
#include "ianus_awg_selection_vnext.h"
#include "ianus_command_service_vnext.h"
#include "ianus_registry_store_vnext.h"

#include "ianus_awg_network_vnext.h"
#include "ianus_fw4_lease_vnext.h"
#include "ianus_network_activation_vnext.h"
#include "ianus_ntp_history_vnext.h"
#include "ianus_wan_observer_vnext.h"
#include "ianus_executor_command_vnext.h"
#include "ianus_executor_content_vnext.h"
#include "ianus_executor_effect_vnext.h"
#include "ianus_executor_entry_vnext.h"
#include "ianus_executor_journal_vnext.h"
#include "ianus_executor_native_checkpoint_vnext.h"
#include "ianus_executor_publication_vnext.h"
#include "ianus_executor_status_vnext.h"
#include "ianus_manager_publication_vnext.h"
#include "ianus_event_journal_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <jansson.h>
#include <limits.h>
#include <mbedtls/platform_util.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <net/if.h>

#define SOCKET_NAME "controller.sock"
#define MAX_CLIENTS 12u
#define MAX_STATUS_CLIENTS 2u
#define HEADER_LIMIT 96u
#define STATUS_LIMIT 131072u
#define INPUT_TIME_MS UINT64_C(5000)
#define NETWORK_DRAIN_PUBLICATION_MS UINT64_C(8000)
#define NETWORK_DRAIN_OBSERVATION_MS UINT64_C(1000)
#define OUTPUT_TIME_MS UINT64_C(1500)
#define CAPTURE_TIME_MS UINT64_C(20000)
#define HEADER_TIME_MS UINT64_C(1000)
#define STOP_TIME_S 25
#define AWG_TIME_MS UINT64_C(12000)
#define DNS_TIME_MS UINT64_C(15000)
#define ACTIVATION_TIME_MS UINT64_C(25000)
#define HEALTH_PREPARE_MS UINT64_C(1800)
#define HEALTH_READBACK_MS UINT64_C(3500)
#define GLOBAL_DIRECT_PASS_DELAY_MS UINT64_C(10000)
#define AWG_NTP_RETRY_WINDOW_MS UINT64_C(300000)
#define AWG_NTP_RETRY_POLL_MS UINT64_C(1000)
#define NTP_WAN_READY_CONTACT_LIMIT 24u

struct ianus_dns_runtime_policy;
struct manager_bridge;

enum awg_work_kind {
    AWG_STOP, AWG_START, AWG_MANUAL, AWG_REPLACEMENT, AWG_REMOVE_ACTIVE, AWG_RECOVER, AWG_RECHECK, AWG_BOOT,
    AWG_WAN_RETURN, AWG_POLICY, AWG_NTP_RETRY,
};

static bool starts_from_fallback(enum awg_work_kind kind)
{
    return kind == AWG_BOOT || kind == AWG_RECHECK || kind == AWG_WAN_RETURN;
}

static bool observes_candidates(enum awg_work_kind kind)
{
    return kind == AWG_RECOVER || starts_from_fallback(kind);
}

static bool uses_profile_order(enum awg_work_kind kind)
{
    return kind == AWG_START || kind == AWG_REMOVE_ACTIVE || observes_candidates(kind);
}

static bool is_profile_switch(enum awg_work_kind kind)
{
    return kind == AWG_MANUAL || kind == AWG_REPLACEMENT;
}

struct awg_replacement {
    struct ianus_awg_profile_ref previous;
    struct ianus_metadata_content original;
    uint64_t prior_generation;
    uint64_t desired_generation;
    uint64_t prior_lease;
    bool restoring;
};

struct awg_work {
    enum awg_work_kind kind;
    struct ianus_awg_profile_ref preferred;
    struct ianus_command_result operation;
    uint64_t revision;
    uint64_t order_revision;
    uint64_t wan_revision;
    uint64_t policy_generation;
    struct awg_replacement replacement;
    bool pending;
};

struct awg_owner {
    struct ianus_awg_instance instance;
    struct ianus_awg_lease lease;
    struct ianus_awg_profile_ref profile;
    bool present;
    bool confirmed;
};

struct awg_ntp_retry {
    struct awg_work work;
    uint64_t activation_started_ms;
    uint64_t expires_ms;
    uint64_t next_read_ms;
};

enum awg_recovery_phase { RECOVERY_NONE, RECOVERY_RETRY, RECOVERY_RESERVE, RECOVERY_SETTLED };

struct awg_recovery_status {
    enum awg_recovery_phase phase;
    struct ianus_metadata_id preferred;
    struct ianus_metadata_id target;
    unsigned int attempt;
    enum ianus_command_application outcome;
};

struct awg_recovery {
    struct ianus_ipv4_nft_owner guard;
    struct ianus_ipv4_runtime_plan plan;
    struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS];
    struct ianus_dns_runtime_policy dns;
    uint64_t manual_revision;
    uint64_t manual_generation;
};

struct awg_fallback {
    uint64_t intent_revision;
    uint64_t generation;
    uint64_t wan_revision;
    uint64_t dns_revision;
    uint64_t overrides_revision;
    uint64_t next_pass_ms;
    uint64_t started_ms;
    uint64_t returned_ms;
    struct ianus_metadata_id profile;
    bool refresh_wan_dns;
};

struct controller {
    pthread_mutex_t lock;
    pthread_mutex_t writer_lock;
    pthread_cond_t clients_closed;
    pthread_cond_t awg_changed;
    bool executor_native_owner;
    bool executor_manager_fenced;
    bool executor_publication_fenced;
    bool executor_provider_active;
    uint64_t executor_connect_wait_until;
    bool executor_status_running;
    bool executor_effect_lost;
    bool executor_reboot_required;
    bool executor_journal_enabled;
    bool executor_journal_poisoned;
    int executor_settings;
    struct manager_bridge *manager_bridge;
    struct ianus_executor_effect_queue_vnext executor_effects;
    struct ianus_executor_effect_projection_vnext manager_effects;
    struct ianus_executor_journal_context_vnext executor_journal;
    struct ianus_executor_journal_record_vnext executor_record;
    struct ianus_writer_fingerprint executor_registry;
    uint8_t executor_checkpoint[IANUS_EXECUTOR_NATIVE_CHECKPOINT_LIMIT];
    uint64_t executor_direct_stamp;
    uint64_t executor_direct_wan;
    uint64_t executor_cleanup_deadline;
    pthread_cond_t wan_changed;
    struct ianus_wan_vnext wan;
    struct ianus_wan_readback_vnext wan_readback;
    struct ianus_wan_readback_vnext last_verified_wan;
    uint64_t wan_revision;
    uint64_t retained_wan_retry_ms;
    uint64_t boot_intent_revision;
    uint64_t boot_attempt_wan_revision;
    uint64_t boot_attempt_generation;
    bool wan_seen_up;
    bool wan_running;
    bool wan_retirement_pending;
    bool wan_direct_recovery;
    bool wan_rebuild_pending;
    bool retained_wan_pending;
    bool orphaned_network;
    /* Boot absence was unproved, or Off retired custody from an older WAN. */
    bool off_policy_unconfirmed;
    enum ianus_ipv4_input_vnext ru_dataset;
    struct ianus_dns_runtime dns_runtime;
    struct ianus_network_activation network;
    struct ianus_dns_runtime_policy guarded_dns;
    struct ianus_registry_dns guarded_suffixes;
    struct ianus_awg_health_endpoint health_endpoints[IANUS_AWG_HEALTH_ENDPOINTS];
    struct ianus_fw4_lease forwarding;
    struct awg_recovery recovery;
    struct awg_recovery_status recovery_status;
    struct ianus_awg_selection working_selection;
    uint64_t awg_attempt_serial;
    struct awg_fallback fallback;
    struct awg_ntp_retry ntp_retry;
    bool global_direct;
    struct ianus_wan_observer_vnext activation_reader;
    uint64_t dns_wan_revision;
    uint64_t dns_ru_refusal_revision;
    uint32_t dns_listener;
    uint64_t network_intent_revision;
    uint64_t network_wan_revision;
    uint64_t network_dns_revision;
    uint64_t network_overrides_revision;
    uint64_t effective_generation;
    uint64_t restored_for_generation;
    uint64_t restored_lease;
    uint64_t network_proof_until;
    uint64_t dns_ticket;
    bool dns_pending;
    enum ianus_dns_runtime_stage dns_stage;
    enum ianus_command_application dns_application;
    enum ianus_dns_runtime_mode dns_mode;
    struct ianus_registry_store store;
    struct ianus_store_workspace store_workspace;
    struct ianus_registry_writer writer;
    struct ianus_registry_state states[2];
    struct ianus_command_intent intent;
    struct ianus_command_ledger ledger;
    uint8_t encoded[IANUS_REGISTRY_JSON_LIMIT];
    unsigned int current;
    bool uncertain_publication;
    bool blocked_registry;
    bool blocked_content;
    size_t clients;
    size_t status_clients;
    struct ianus_event_journal_vnext *event_journal;
    int event_directory;
    bool event_reader_active;
    int journal_notice_fd;
    unsigned int journal_notice_lost;
    int inbox;
    int private_capture;
    int run;
    struct awg_work awg_work;
    struct awg_work awg_busy;
    struct awg_work awg_unresolved;
    struct awg_owner awg_live;
    struct awg_owner awg_proposed;
    struct awg_owner awg_retiring;
    struct ianus_metadata_id last_working;
    enum ianus_command_application application;
    enum ianus_awg_runtime_stage apply_stage;
    bool runtime_unknown;
    bool awg_shutdown;
    bool awg_running;
    uint64_t capture_deadline;
    uid_t uid;
};

struct client {
    struct controller *controller;
    int fd;
};

enum route {
    ROUTE_STATUS, ROUTE_RESULT, ROUTE_MUTATION,
    ROUTE_EVENTS,
};

struct header {
    enum route route;
    enum ianus_command_kind kind;
    struct ianus_command_id id;
    uint64_t events_before;
    size_t bytes;
    bool upload;
};

static volatile sig_atomic_t stopping;

static void stop_signal(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static bool monotonic_ms(uint64_t *now)
{
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0 || value.tv_sec < 0 ||
        (uint64_t)value.tv_sec > (UINT64_MAX - 1000u) / 1000u) return false;
    *now = (uint64_t)value.tv_sec * 1000u + (uint64_t)value.tv_nsec / 1000000u;
    return true;
}

static uint64_t deadline_after(uint64_t duration)
{
    uint64_t now;
    return monotonic_ms(&now) && now <= UINT64_MAX - duration ? now + duration : 0u;
}

static bool wait_fd(int fd, short events, uint64_t deadline)
{
    uint64_t now;
    while (monotonic_ms(&now) && now < deadline) {
        struct pollfd waiter = { .fd = fd, .events = events };
        int result = poll(&waiter, 1, (int)(deadline - now));
        if (result > 0) return (waiter.revents & (events | POLLHUP)) != 0;
        if (result == 0 || errno != EINTR) return false;
    }
    return false;
}

static bool transfer(int fd, void *buffer, size_t length, uint64_t deadline, bool writing)
{
    uint8_t *bytes = buffer;
    size_t used = 0;
    while (used < length && wait_fd(fd, writing ? POLLOUT : POLLIN, deadline)) {
        ssize_t count = writing ? send(fd, bytes + used, length - used, MSG_NOSIGNAL) :
                                  recv(fd, bytes + used, length - used, 0);
        if (count > 0) used += (size_t)count;
        else if (count == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) break;
    }
    return used == length;
}

static bool read_header(int fd, char text[static HEADER_LIMIT])
{
    uint64_t deadline = deadline_after(HEADER_TIME_MS);
    for (size_t i = 0; i + 1u < HEADER_LIMIT; ++i) {
        if (!transfer(fd, text + i, 1u, deadline, false)) return false;
        if (text[i] == '\n') {
            text[i] = '\0';
            return true;
        }
        if (text[i] < ' ' || text[i] > '~') return false;
    }
    return false;
}

static const struct {
    const char *verb;
    enum ianus_command_kind kind;
} mutations[] = {
    {"RENAME", IANUS_COMMAND_RENAME}, {"REORDER", IANUS_COMMAND_REORDER},
    {"DELETE", IANUS_COMMAND_DELETE}, {"OFF", IANUS_COMMAND_OFF},
    {"ENABLE", IANUS_COMMAND_ENABLE}, {"CONNECT", IANUS_COMMAND_CONNECT},
    {"DNS", IANUS_COMMAND_DNS}, {"OVERRIDES", IANUS_COMMAND_OVERRIDES},
    {"CAPTURE_ADD", IANUS_COMMAND_CAPTURE_ADD}, {"CAPTURE_REPLACE", IANUS_COMMAND_CAPTURE_REPLACE},
};

static unsigned int parse_header(char *text, struct header *out)
{
    if (strncmp(text, "I3 ", 3u) != 0) return 400u;
    char *verb = text + 3;
    char *number = strchr(verb, ' ');
    if (number == NULL || number == verb) return 400u;
    *number++ = '\0';
    if (*number < '0' || *number > '9' || (*number == '0' && number[1] != '\0')) return 400u;
    for (; *number != '\0'; ++number) {
        if (*number < '0' || *number > '9') return 400u;
        unsigned int digit = (unsigned int)(*number - '0');
        if (out->bytes > (1048576u - digit) / 10u) return 413u;
        out->bytes = out->bytes * 10u + digit;
    }
    if (strcmp(verb, "STATUS") == 0) {
        out->route = ROUTE_STATUS;
        return out->bytes == 0u ? 200u : 400u;
    }
    if (strcmp(verb, "EVENTS") == 0 || strncmp(verb, "EVENTS/", 7u) == 0) {
        out->route = ROUTE_EVENTS;
        if (verb[6] == '/') {
            const char *digit = verb + 7;
            if (*digit < '1' || *digit > '9') return 400u;
            for (; *digit; ++digit) {
                if (*digit < '0' || *digit > '9') return 400u;
                const uint64_t value = (uint64_t)(*digit - '0');
                if (out->events_before > (UINT64_MAX - value) / 10u) return 400u;
                out->events_before = out->events_before * 10u + value;
            }
        }
        return out->bytes == 0u ? 200u : 400u;
    }
    if (strncmp(verb, "RESULT/", 7u) == 0 && strlen(verb + 7) == IANUS_COMMAND_ID_LENGTH &&
        ianus_command_id_parse(verb + 7, &out->id)) {
        out->route = ROUTE_RESULT;
        return out->bytes == 0u ? 200u : 400u;
    }
    if (strcmp(verb, "IMPORT") == 0) {
        out->route = ROUTE_MUTATION;
        out->kind = IANUS_COMMAND_CAPTURE_ADD;
        out->upload = true;
        if (out->bytes < 4u) return 400u;
        return out->bytes <= 2u + IANUS_METADATA_NAME_LIMIT + IANUS_CAPTURE_LIMIT ? 200u : 413u;
    }
    for (size_t i = 0; i < sizeof(mutations) / sizeof(mutations[0]); ++i) {
        if (strcmp(verb, mutations[i].verb) != 0) continue;
        out->route = ROUTE_MUTATION;
        out->kind = mutations[i].kind;
        if (out->bytes == 0u) return 400u;
        return out->bytes <= ianus_command_wire_limit(out->kind) ? 200u : 413u;
    }
    return 400u;
}

static unsigned int outcome_status(enum ianus_command_outcome outcome)
{
    switch (outcome) {
    case IANUS_COMMAND_BUSY:
    case IANUS_COMMAND_STALE: return 409u;
    case IANUS_COMMAND_INVALID:
    case IANUS_COMMAND_INPUT_MISMATCH: return 400u;
    case IANUS_COMMAND_TIMEOUT: return 408u;
    case IANUS_COMMAND_NOT_SAVED:
    case IANUS_COMMAND_UNAVAILABLE: return 503u;
    case IANUS_COMMAND_IN_PROGRESS:
    case IANUS_COMMAND_UNKNOWN: return 202u;
    default: return 200u;
    }
}

static void reply(int fd, unsigned int code, const char *json, size_t length)
{
    char prefix[5];
    if (snprintf(prefix, sizeof(prefix), "%03u\n", code) != 4) return;
    uint64_t deadline = deadline_after(OUTPUT_TIME_MS);
    char newline = '\n';
    if (!transfer(fd, prefix, 4u, deadline, true) ||
        !transfer(fd, (void *)json, length, deadline, true)) return;
    (void)transfer(fd, &newline, 1u, deadline, true);
}

static void reply_simple(int fd, unsigned int code, const char *outcome)
{
    char json[96];
    int length = snprintf(json, sizeof(json), "{\"outcome\":\"%s\"}", outcome);
    if (length > 0 && (size_t)length < sizeof(json)) reply(fd, code, json, (size_t)length);
}

static const char *application_name(enum ianus_command_application result)
{
    switch (result) {
    case IANUS_APPLICATION_PENDING: return "pending";
    case IANUS_APPLICATION_CONFIRMED: return "applied";
    case IANUS_APPLICATION_REFUSED: return "refused";
    case IANUS_APPLICATION_TIMEOUT: return "timeout";
    case IANUS_APPLICATION_UNKNOWN: return "unknown";
    case IANUS_APPLICATION_SUPERSEDED: return "superseded";
    default: return "unchecked";
    }
}

static void reply_result(int fd, unsigned int status, const struct ianus_command_result *result)
{
    char id[IANUS_COMMAND_ID_LENGTH + 1u];
    ianus_command_id_format(result->id, id);
    const char *accepted = "false";
    const char *saved = "null";
    const char *applied = "null";
    if (result->application == IANUS_APPLICATION_CONFIRMED) applied = "true";
    if (result->application == IANUS_APPLICATION_REFUSED || result->application == IANUS_APPLICATION_TIMEOUT)
        applied = "false";
    switch (result->outcome) {
    case IANUS_COMMAND_SAVED: saved = "true"; accepted = "true"; break;
    case IANUS_COMMAND_NOT_SAVED: saved = "false"; break;
    case IANUS_COMMAND_INTENT:
    case IANUS_COMMAND_CAPTURED: accepted = "true"; break;
    case IANUS_COMMAND_UNKNOWN:
    case IANUS_COMMAND_IN_PROGRESS: accepted = "null"; break;
    default: break;
    }
    char json[IANUS_COMMAND_RESULT_JSON_LIMIT];
    int length = snprintf(json, sizeof(json),
        "{\"operation_id\":\"%s\",\"outcome\":\"%s\",\"accepted\":%s,\"saved\":%s,"
        "\"applied\":%s,\"application\":\"%s\",\"connected\":null,\"generation\":\"%" PRIu64 "\",\"intent_revision\":\"%" PRIu64 "\"}",
        id, ianus_command_outcome_name(result->outcome), accepted, saved, applied, application_name(result->application),
        result->generation, result->intent_revision);
    if (length > 0 && (size_t)length < sizeof(json)) reply(fd, status, json, (size_t)length);
}

static json_t *revision_value(uint64_t revision)
{
    char digits[21];
    int count = snprintf(digits, sizeof(digits), "%" PRIu64, revision);
    return count > 0 && (size_t)count < sizeof(digits) ? json_stringn(digits, (size_t)count) : NULL;
}

static json_t *profile_id_value(struct ianus_metadata_id id)
{
    char text[33];
    ianus_command_id_format((struct ianus_command_id){ id.high, id.low }, text);
    return json_stringn(text, 32u);
}

static json_t *operation_id_value(struct ianus_command_id id)
{
    char text[IANUS_COMMAND_ID_LENGTH + 1u];
    ianus_command_id_format(id, text);
    return json_stringn(text, IANUS_COMMAND_ID_LENGTH);
}

static json_t *profile_value(const struct ianus_metadata_profile *profile)
{
    json_t *value = json_object();
    if (json_object_set_new(value, "profile_id", profile_id_value(profile->id)) != 0 ||
        json_object_set_new(value, "revision", revision_value(profile->revision)) != 0 ||
        json_object_set_new(value, "name", json_stringn((const char *)profile->name.bytes,
                                                        profile->name.length)) != 0) {
        json_decref(value);
        return NULL;
    }
    return value;
}

static json_t *profiles_value(const struct ianus_metadata_model *metadata)
{
    json_t *list = json_array();
    if (list == NULL) return NULL;
    for (size_t i = 0; i < metadata->count; ++i) {
        if (json_array_append_new(list, profile_value(&metadata->profiles[i])) != 0) {
            json_decref(list);
            return NULL;
        }
    }
    return list;
}

static json_t *dns_value(const struct ianus_registry_dns *dns)
{
    json_t *list = json_array();
    if (list == NULL) return NULL;
    for (size_t i = 0; i < dns->count; ++i) {
        if (json_array_append_new(list, json_stringn(dns->suffixes[i].bytes,
                                                    dns->suffixes[i].length)) != 0) {
            json_decref(list);
            return NULL;
        }
    }
    return list;
}

static json_t *rules_value(const struct ianus_registry_overrides *overrides)
{
    json_t *list = json_array();
    if (list == NULL) return NULL;
    for (size_t i = 0; i < overrides->count; ++i) {
        const struct ianus_registry_rule *rule = &overrides->rules[i];
        char cidr[19];
        int length = snprintf(cidr, sizeof(cidr), "%u.%u.%u.%u/%u",
                              (unsigned int)(rule->network >> 24u),
                              (unsigned int)((rule->network >> 16u) & 255u),
                              (unsigned int)((rule->network >> 8u) & 255u),
                              (unsigned int)(rule->network & 255u), (unsigned int)rule->prefix);
        json_t *item = length > 0 && (size_t)length < sizeof(cidr) ?
            json_pack("{s:s,s:s}", "cidr", cidr, "route",
                      rule->route == IANUS_REGISTRY_ROUTE_AWG ? "awg" : "direct") : NULL;
        if (json_array_append_new(list, item) != 0) {
            json_decref(list);
            return NULL;
        }
    }
    return list;
}

struct status_snapshot {
    struct ianus_registry_state state;
    struct ianus_command_intent intent;
    bool uncertain;
    bool blocked_registry;
    bool blocked_content;
    struct ianus_awg_profile_ref active;
    enum ianus_command_application application;
    enum ianus_awg_runtime_stage apply_stage;
    bool active_confirmed;
    bool executor_reboot_required;
    struct ianus_ntp_history_vnext ntp_history;
    enum ianus_wan_phase_vnext wan_phase;
    enum ianus_ipv4_input_vnext ru_dataset;
    bool wan_dns_confirmed;
    bool direct_dns_public_fallback;
    enum ianus_dns_runtime_stage dns_stage;
    enum ianus_command_application dns_application;
    enum ianus_dns_runtime_mode dns_mode;
    uint64_t effective_generation;
    bool connected;
    struct awg_recovery_status recovery;
    struct awg_fallback fallback;
    bool global_direct;
    struct ianus_command_id ids[IANUS_COMMAND_LANE_COUNT + IANUS_COMMAND_RESULTS_LIMIT + 3u
        + IANUS_EXECUTOR_EFFECT_CAPACITY
    ];
    size_t count;
};

static json_t *operations_value(const struct status_snapshot *snapshot)
{
    json_t *list = json_array();
    if (list == NULL) return NULL;
    for (size_t i = 0; i < snapshot->count; ++i) {
        if (json_array_append_new(list, operation_id_value(snapshot->ids[i])) != 0) {
            json_decref(list);
            return NULL;
        }
    }
    return list;
}

static json_t *ntp_history_value(const struct ianus_ntp_history_vnext *history)
{
    const char *source;
    switch (history->source) {
    case IANUS_NTP_HISTORY_STEP: source = "step"; break;
    case IANUS_NTP_HISTORY_CORRECTION: source = "correction"; break;
    case IANUS_NTP_HISTORY_NONE: return json_pack("{s:s}", "state", "unconfirmed");
    default: return json_pack("{s:s}", "state", "unconfirmed");
    }
    return json_pack("{s:s,s:I,s:I,s:s}", "state", "confirmed",
                     "wall_seconds", (json_int_t)history->wall_seconds,
                     "wall_nanoseconds", (json_int_t)history->wall_nanoseconds,
                     "source", source);
}

static const char *ru_dataset_name(enum ianus_ipv4_input_vnext dataset)
{
    switch (dataset) {
    case IANUS_IPV4_INPUT_CONFIRMED: return "ready";
    case IANUS_IPV4_INPUT_REFUSED: return "unavailable";
    case IANUS_IPV4_INPUT_UNCONFIRMED: return "unconfirmed";
    }
    return "unconfirmed";
}

static json_t *dns_mode_value(const struct status_snapshot *snapshot)
{
    if (snapshot->dns_application != IANUS_APPLICATION_CONFIRMED) return json_null();
    switch (snapshot->dns_mode) {
    case IANUS_DNS_RUNTIME_DIRECT: return json_string("direct");
    case IANUS_DNS_RUNTIME_GUARDED: return json_string("guarded");
    case IANUS_DNS_RUNTIME_NO_UPSTREAM: return json_string("no-upstream");
    case IANUS_DNS_RUNTIME_RECOVERY: return json_string("recovery");
    }
    return json_null();
}

static json_t *recovery_value(const struct awg_recovery_status *status)
{
    const char *phase;
    switch (status->phase) {
    case RECOVERY_RETRY: phase = "retry"; break;
    case RECOVERY_RESERVE: phase = "reserve"; break;
    case RECOVERY_SETTLED: phase = "settled"; break;
    default: return json_null();
    }
    return json_pack("{s:s,s:o,s:o,s:i,s:i,s:s}", "phase", phase,
        "preferred_profile", profile_id_value(status->preferred), "target_profile",
        status->target.high || status->target.low ? profile_id_value(status->target) : json_null(),
        "attempt", (int)status->attempt, "limit", (int)IANUS_AWG_RECOVERY_ATTEMPTS,
        "outcome", application_name(status->outcome));
}

static json_t *fallback_history_value(const struct awg_fallback *fallback)
{
    if (!fallback->started_ms) return json_null();
    return json_pack("{s:o,s:o,s:o}", "started_ms", revision_value(fallback->started_ms),
        "returned_ms", fallback->returned_ms ? revision_value(fallback->returned_ms) : json_null(),
        "profile", fallback->returned_ms ? profile_id_value(fallback->profile) : json_null());
}

static bool direct_public_dns_enabled(void)
{
    const char *enabled = getenv("IANUS_DIRECT_PUBLIC_DNS_FALLBACK");
    return enabled && strcmp(enabled, "1") == 0;
}

static bool direct_dns_available(const struct ianus_wan_readback_vnext *wan)
{
    return wan->sample == IANUS_WAN_SAMPLE_UP && wan->dns_confirmed &&
        (wan->dns_count != 0u || direct_public_dns_enabled());
}

static bool fallback_intent_current(const struct controller *controller)
{
    const struct ianus_registry_state *state = &controller->states[controller->current];
    const struct awg_fallback *fallback = &controller->fallback;
    return controller->global_direct && fallback->started_ms && !controller->awg_shutdown &&
        !controller->runtime_unknown && !controller->uncertain_publication && state->metadata.vpn_enabled &&
        !controller->orphaned_network && controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED &&
        fallback->generation == state->metadata.generation && fallback->intent_revision == controller->intent.revision &&
        fallback->dns_revision == state->dns.revision &&
        fallback->overrides_revision == state->overrides.revision;
}

static bool fallback_scope_current(const struct controller *controller)
{
    const bool path_up = controller->wan.phase == IANUS_WAN_PHASE_UP ||
        (controller->wan_direct_recovery && controller->wan.phase == IANUS_WAN_PHASE_RECOVERING);
    return fallback_intent_current(controller) && path_up &&
        direct_dns_available(&controller->wan_readback) &&
        controller->fallback.wan_revision == controller->wan_revision;
}

static bool fallback_direct_current(const struct controller *controller)
{
    return fallback_scope_current(controller) && !controller->dns_pending &&
        controller->dns_application == IANUS_APPLICATION_CONFIRMED &&
        controller->dns_mode == IANUS_DNS_RUNTIME_DIRECT && controller->dns_wan_revision == controller->wan_revision;
}

static bool effective_scope_current(const struct controller *controller, uint64_t desired_generation)
{
    return controller->effective_generation == desired_generation ||
        (controller->restored_for_generation == desired_generation && controller->restored_lease != 0u &&
         controller->restored_lease == controller->awg_live.lease.number);
}

static bool ru_refusal_direct_current(const struct controller *controller);
static bool proved_executor_direct(const struct controller *controller);
static bool empty_direct_custody(const struct controller *controller);

static json_t *status_value(const struct status_snapshot *snapshot)
{
    const struct ianus_registry_state *state = &snapshot->state;
    const struct ianus_command_intent *intent = &snapshot->intent;
    json_t *value = json_object();
    if (json_object_set_new(value, "desired_generation", revision_value(state->metadata.generation)) != 0 ||
        json_object_set_new(value, "order_revision", revision_value(state->metadata.order_revision)) != 0 ||
        json_object_set_new(value, "dns_revision", revision_value(state->dns.revision)) != 0 ||
        json_object_set_new(value, "overrides_revision", revision_value(state->overrides.revision)) != 0 ||
        json_object_set_new(value, "intent_revision", revision_value(intent->revision)) != 0 ||
        json_object_set_new(value, "vpn_enabled", json_boolean(state->metadata.vpn_enabled)) != 0 ||
        json_object_set_new(value, "registry_confirmed", json_boolean(!snapshot->uncertain)) != 0 ||
        json_object_set_new(value, "registry_write_blocked", json_boolean(snapshot->blocked_registry)) != 0 ||
        json_object_set_new(value, "content_slot_blocked", json_boolean(snapshot->blocked_content)) != 0 ||
        json_object_set_new(value, "target", intent->has_target ? profile_id_value(intent->target) : json_null()) != 0 ||
        json_object_set_new(value, "active_profile", snapshot->active_confirmed ? profile_id_value(snapshot->active.id) : json_null()) != 0 ||
        json_object_set_new(value, "active_revision", snapshot->active_confirmed ? revision_value(snapshot->active.revision) : json_null()) != 0 ||
        json_object_set_new(value, "awg_application", json_string(application_name(snapshot->application))) != 0 ||
        json_object_set_new(value, "awg_apply_stage", json_string(ianus_awg_runtime_stage_name(snapshot->apply_stage))) != 0 ||
        json_object_set_new(value, "effective_generation", snapshot->connected ?
            revision_value(snapshot->effective_generation) : json_null()) != 0 ||
        json_object_set_new(value, "connected", snapshot->connected ? json_true() : json_null()) != 0 ||
        json_object_set_new(value, "ntp_history", ntp_history_value(&snapshot->ntp_history)) != 0 ||
        json_object_set_new(value, "wan", json_string(ianus_wan_vnext_phase_name(snapshot->wan_phase))) != 0 ||
        json_object_set_new(value, "ru_dataset", json_string(ru_dataset_name(snapshot->ru_dataset))) != 0 ||
        json_object_set_new(value, "wan_dns_confirmed", json_boolean(snapshot->wan_dns_confirmed)) != 0 ||
        json_object_set_new(value, "direct_dns_public_fallback", json_boolean(snapshot->direct_dns_public_fallback)) != 0 ||
        json_object_set_new(value, "dns_application", json_string(application_name(snapshot->dns_application))) != 0 ||
        json_object_set_new(value, "dns_apply_stage", json_string(ianus_dns_runtime_stage_name(snapshot->dns_stage))) != 0 ||
        json_object_set_new(value, "dns_mode", dns_mode_value(snapshot)) != 0 ||
        json_object_set_new(value, "recovery", recovery_value(&snapshot->recovery)) != 0 ||
        json_object_set_new(value, "global_direct", json_boolean(snapshot->global_direct)) != 0 ||
        json_object_set_new(value, "global_direct_history", fallback_history_value(&snapshot->fallback)) != 0 ||
        json_object_set_new(value, "executor_reboot_required", json_boolean(snapshot->executor_reboot_required)) != 0 ||
        json_object_set_new(value, "profiles", profiles_value(&state->metadata)) != 0 ||
        json_object_set_new(value, "wan_suffixes", dns_value(&state->dns)) != 0 ||
        json_object_set_new(value, "rules", rules_value(&state->overrides)) != 0 ||
        json_object_set_new(value, "operations", operations_value(snapshot)) != 0) {
        json_decref(value);
        return NULL;
    }
    return value;
}

static char *encode_status_projection(struct controller *controller, bool private_custody)
{
    struct status_snapshot *snapshot = malloc(sizeof(*snapshot));
    char *encoded = NULL;
    uint64_t now;
    (void)pthread_mutex_lock(&controller->lock);
    if (snapshot != NULL && monotonic_ms(&now)) {
        snapshot->state = controller->states[controller->current];
        snapshot->intent = controller->intent;
        snapshot->uncertain = controller->uncertain_publication;
        snapshot->blocked_registry = controller->blocked_registry || controller->uncertain_publication;
        snapshot->blocked_content = controller->blocked_content;
        snapshot->active_confirmed = controller->awg_live.confirmed && !controller->runtime_unknown;
        snapshot->active = controller->awg_live.profile;
        snapshot->application = controller->runtime_unknown ? IANUS_APPLICATION_UNKNOWN : controller->application;
        snapshot->apply_stage = controller->apply_stage;
        snapshot->wan_phase = controller->wan.phase;
        snapshot->ru_dataset = controller->ru_dataset;
        snapshot->wan_dns_confirmed = controller->wan_readback.dns_confirmed;
        snapshot->direct_dns_public_fallback = direct_public_dns_enabled();
        snapshot->dns_stage = controller->dns_stage;
        snapshot->dns_application = controller->dns_application;
        snapshot->dns_mode = controller->dns_mode;
        snapshot->effective_generation = controller->effective_generation;
        snapshot->recovery = controller->recovery_status;
        snapshot->global_direct = fallback_direct_current(controller) || ru_refusal_direct_current(controller);
        snapshot->executor_reboot_required = controller->executor_reboot_required;
        if (controller->executor_manager_fenced && proved_executor_direct(controller)) {
            snapshot->global_direct = snapshot->state.metadata.vpn_enabled;
            snapshot->application = IANUS_APPLICATION_UNKNOWN;
        }
        snapshot->fallback = controller->fallback;
        snapshot->connected = false;
        snapshot->active_confirmed = snapshot->active_confirmed && controller->dns_mode == IANUS_DNS_RUNTIME_GUARDED;
        if (controller->dns_mode == IANUS_DNS_RUNTIME_GUARDED &&
            (controller->wan.phase != IANUS_WAN_PHASE_UP || !controller->wan_readback.dns_confirmed ||
             now >= controller->network_proof_until ||
             controller->network_intent_revision != snapshot->intent.revision ||
             controller->network_wan_revision != controller->wan_revision ||
             !effective_scope_current(controller, snapshot->state.metadata.generation) ||
             controller->network_dns_revision != snapshot->state.dns.revision ||
             controller->network_overrides_revision != snapshot->state.overrides.revision)) {
            snapshot->active_confirmed = false;
            snapshot->application = IANUS_APPLICATION_UNKNOWN;
            snapshot->dns_application = IANUS_APPLICATION_UNKNOWN;
        } else if (controller->dns_mode == IANUS_DNS_RUNTIME_GUARDED) {
            snapshot->connected = snapshot->active_confirmed &&
                snapshot->state.metadata.vpn_enabled && !snapshot->uncertain &&
                snapshot->dns_application == IANUS_APPLICATION_CONFIRMED;
        }
        snapshot->count = 0u;
        struct ianus_executor_content_vnext custody = {
            .generation = snapshot->state.metadata.generation, .intent_revision = snapshot->intent.revision,
            /* Health renewal and direct DNS do not acquire AWG profile objects.
             * The publication grant still waits for provider work to settle. */
            .known = private_custody && controller->executor_native_owner && !controller->runtime_unknown &&
                !controller->executor_manager_fenced && !controller->executor_publication_fenced &&
                !controller->awg_work.pending && !controller->awg_busy.pending,
        };
        if (custody.known) {
            const struct awg_owner *owners[] = {
                &controller->awg_live, &controller->awg_proposed, &controller->awg_retiring,
            };
            custody.has_live_profile = controller->awg_live.present;
            if (custody.has_live_profile) custody.live_profile = controller->awg_live.profile.id;
            for (size_t i = 0u; i < sizeof(owners) / sizeof(owners[0]); ++i) {
                if (!owners[i]->present) continue;
                const struct ianus_metadata_id id = owners[i]->lease.original;
                size_t j = 0u;
                for (; j < custody.held_count; ++j)
                    if (custody.held[j].high == id.high && custody.held[j].low == id.low) break;
                if (j == custody.held_count) custody.held[custody.held_count++] = id;
            }
        }
        if (controller->awg_work.pending && controller->awg_work.operation.id.sequence != 0u)
            snapshot->ids[snapshot->count++] = controller->awg_work.operation.id;
        if (controller->awg_busy.pending && controller->awg_busy.operation.id.sequence != 0u)
            snapshot->ids[snapshot->count++] = controller->awg_busy.operation.id;
        if (controller->awg_unresolved.pending && controller->awg_unresolved.operation.id.sequence != 0u)
            snapshot->ids[snapshot->count++] = controller->awg_unresolved.operation.id;
        for (size_t i = 0u; i < IANUS_EXECUTOR_EFFECT_CAPACITY; ++i) {
            const struct ianus_executor_effect_slot_vnext *slot = &controller->manager_effects.slots[i];
            if (slot->handed_off) snapshot->ids[snapshot->count++] = slot->id;
        }
        const struct ianus_command_ledger *ledger = &controller->ledger;
        for (size_t i = 0; i < IANUS_COMMAND_LANE_COUNT; ++i) {
            if (ledger->live[i].occupied && ledger->live[i].result.id.sequence != 0u)
                snapshot->ids[snapshot->count++] = ledger->live[i].result.id;
        }
        for (size_t i = ledger->count; i > 0u; --i) {
            const struct ianus_command_terminal *entry =
                &ledger->entries[(ledger->oldest + i - 1u) % IANUS_COMMAND_RESULTS_LIMIT];
            if (now < entry->settled_ms || now - entry->settled_ms < IANUS_COMMAND_RESULTS_TTL_MS)
                snapshot->ids[snapshot->count++] = entry->result.id;
        }
        (void)pthread_mutex_unlock(&controller->lock);
        (void)ianus_ntp_history_vnext_read(deadline_after(150u), &snapshot->ntp_history);
        json_t *value = status_value(snapshot);
        if (value != NULL
            && (!private_custody || ianus_executor_content_vnext_inject(value, &custody))
        ) encoded = json_dumps(value, JSON_COMPACT | JSON_ENSURE_ASCII);
        json_decref(value);
    } else {
        (void)pthread_mutex_unlock(&controller->lock);
    }
    free(snapshot);
    return encoded;
}

static char *encode_status(struct controller *controller)
{
    return encode_status_projection(controller, false);
}

static char *manager_status(struct controller *controller);
static bool manager_content(struct controller *controller, uint64_t generation, uint64_t revision,
    struct ianus_executor_content_vnext *custody);
static void manager_retry_content_release(struct controller *controller);

static void serve_status(struct controller *controller, int fd)
{
    (void)pthread_mutex_lock(&controller->lock);
    const bool admitted = controller->status_clients < MAX_STATUS_CLIENTS;
    if (admitted) ++controller->status_clients;
    (void)pthread_mutex_unlock(&controller->lock);
    if (!admitted) {
        reply_simple(fd, 409u, "busy");
        return;
    }
    char *encoded =
        controller->manager_bridge ? manager_status(controller) :
        encode_status(controller);
    if (encoded != NULL && strlen(encoded) <= STATUS_LIMIT) reply(fd, 200u, encoded, strlen(encoded));
    else reply_simple(fd, 503u, "unavailable");
    free(encoded);
    (void)pthread_mutex_lock(&controller->lock);
    --controller->status_clients;
    (void)pthread_mutex_unlock(&controller->lock);
}

static void serve_events(struct controller *controller, int fd, uint64_t before)
{
    (void)pthread_mutex_lock(&controller->lock);
    const bool admitted = !controller->event_reader_active;
    if (admitted) controller->event_reader_active = true;
    (void)pthread_mutex_unlock(&controller->lock);
    if (!admitted) {
        reply_simple(fd, 409u, "busy");
        return;
    }

    char *page = malloc(IANUS_EVENT_JOURNAL_PAGE_CAP);
    const size_t length = page && controller->event_directory >= 0 ?
        ianus_event_journal_vnext_page(controller->event_directory, before,
            page, IANUS_EVENT_JOURNAL_PAGE_CAP) : 0u;
    if (length != 0u) reply(fd, 200u, page, length);
    else reply_simple(fd, 503u, "unavailable");
    free(page);

    (void)pthread_mutex_lock(&controller->lock);
    controller->event_reader_active = false;
    (void)pthread_mutex_unlock(&controller->lock);
}

static void serve_result(struct controller *controller, int fd, struct ianus_command_id id)
{
    uint64_t now;
    struct ianus_command_result result;
    (void)pthread_mutex_lock(&controller->lock);
    bool found = monotonic_ms(&now) && ianus_command_lookup(&controller->ledger, id, now, &result);
    if (!found && controller->manager_bridge)
        found = monotonic_ms(&now) && ianus_executor_effect_lookup(&controller->manager_effects, id, &result);
    const struct awg_work *slots[] = { &controller->awg_work, &controller->awg_busy, &controller->awg_unresolved };
    for (size_t i = 0; !found && i < sizeof(slots) / sizeof(slots[0]); ++i) {
        const struct awg_work *slot = slots[i];
        if (slot->pending && slot->operation.id.epoch == id.epoch && slot->operation.id.sequence == id.sequence) {
            result = slot->operation;
            if (slot == &controller->awg_unresolved) result.application = IANUS_APPLICATION_UNKNOWN;
            found = monotonic_ms(&now);
        }
    }
    if (found && result.outcome == IANUS_COMMAND_IN_PROGRESS &&
        ianus_command_lane(result.kind) == IANUS_COMMAND_LANE_CAPTURE && now >= controller->capture_deadline)
        result.outcome = IANUS_COMMAND_UNKNOWN;
    (void)pthread_mutex_unlock(&controller->lock);
    if (found) reply_result(fd, 200u, &result);
    else reply_simple(fd, 404u, "result_unavailable");
}

static bool is_awg_command(enum ianus_command_kind kind)
{
    return kind == IANUS_COMMAND_ENABLE || kind == IANUS_COMMAND_CONNECT || kind == IANUS_COMMAND_OFF;
}

#define JOURNAL_NOTICE_NAME "event-notice.sock"

/* The authenticated manager and the sole journal writer share this verified
 * 0700 directory. Keep diagnostics off the executor's authority channel.
 * A full or absent socket never delays, retries, or changes the command. */
static struct sockaddr_un journal_notice_address(int directory)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    (void)snprintf(address.sun_path, sizeof(address.sun_path), "/proc/self/fd/%d/%s",
        directory, JOURNAL_NOTICE_NAME);
    return address;
}

static int open_journal_notice(int directory, bool receive)
{
    const int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    if (receive) {
        struct stat old;
        if (fstatat(directory, JOURNAL_NOTICE_NAME, &old, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISSOCK(old.st_mode) || old.st_uid != geteuid() ||
                unlinkat(directory, JOURNAL_NOTICE_NAME, 0) != 0) goto fail;
        } else if (errno != ENOENT) goto fail;
        const struct sockaddr_un address = journal_notice_address(directory);
        if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) goto fail;
    } else {
        const int buffer = 4096;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)) != 0) goto fail;
    }
    return fd;
fail:
    (void)close(fd);
    return -1;
}

static void send_journal_notice(struct controller *controller, const struct ianus_event_vnext *event)
{
    if (controller->journal_notice_fd < 0) return;
    const uint64_t codes = (uint64_t)event->command | ((uint64_t)event->awg_stage << 8u) |
        ((uint64_t)event->awg_reason << 16u) | ((uint64_t)event->outcome << 24u) |
        ((uint64_t)event->application << 32u);
    const uint64_t notice[] = { event->time_ms, event->attempt, codes, controller->journal_notice_lost };
    const struct sockaddr_un address = journal_notice_address(controller->event_directory);
    if (sendto(controller->journal_notice_fd, notice, sizeof(notice), MSG_DONTWAIT | MSG_NOSIGNAL,
            (const struct sockaddr *)&address, sizeof(address)) == (ssize_t)sizeof(notice))
        controller->journal_notice_lost = 0u;
    else if (controller->journal_notice_lost != UINT_MAX)
        ++controller->journal_notice_lost;
}

static void receive_journal_notices(struct controller *controller)
{
    if (controller->journal_notice_fd < 0) return;
    for (unsigned int index = 0u; index < 4u; ++index) {
        uint64_t notice[4];
        const ssize_t size = recv(controller->journal_notice_fd, notice, sizeof(notice), MSG_DONTWAIT | MSG_TRUNC);
        if (size < 0) break;
        if (size != (ssize_t)sizeof(notice) || notice[0] == 0u || notice[2] > UINT64_C(0xffffffffff) ||
            notice[3] > UINT_MAX) continue;
        const struct ianus_event_vnext event = {
            .kind = IANUS_EVENT_AWG_COMMAND, .time_ms = notice[0], .attempt = notice[1],
            .command = (uint8_t)notice[2], .awg_stage = (uint8_t)(notice[2] >> 8u),
            .awg_reason = (uint8_t)(notice[2] >> 16u), .outcome = (uint8_t)(notice[2] >> 24u),
            .application = (enum ianus_command_application)(notice[2] >> 32u),
            /* The manager does not observe WAN. Its rejection has no WAN revision. */
        };
        ianus_event_journal_vnext_note_loss(controller->event_journal, (unsigned int)notice[3]);
        ianus_event_journal_vnext_offer(controller->event_journal, &event);
    }
}

/* Caller holds controller->lock. Native terminal records are produced by the
 * worker. Manager notices cover rejections before any native work exists. */
static void record_awg_result_locked(struct controller *controller, const struct ianus_command_result *command,
    enum ianus_command_application application, enum ianus_awg_event_stage stage,
    enum ianus_awg_event_reason reason, uint64_t wan_revision)
{
    if (!is_awg_command(command->kind) && command->outcome != IANUS_COMMAND_BUSY) return;
    struct ianus_event_vnext event = {
        .kind = IANUS_EVENT_AWG_COMMAND, .attempt = command->id.sequence, .wan_revision = wan_revision,
        .command = (uint8_t)command->kind, .awg_stage = (uint8_t)stage, .awg_reason = (uint8_t)reason,
        .outcome = (uint8_t)command->outcome, .application = application,
    };
    if (!monotonic_ms(&event.time_ms)) return;
    if (controller->manager_bridge) {
        send_journal_notice(controller, &event);
        return;
    }
    event.wan_phase = controller->wan.phase;
    ianus_event_journal_vnext_offer(controller->event_journal, &event);
}

static void record_admission_locked(struct controller *controller, enum ianus_command_kind kind,
    enum ianus_command_outcome outcome, enum ianus_awg_event_reason reason)
{
    const struct ianus_command_result observation = { .kind = kind, .outcome = outcome };
    record_awg_result_locked(controller, &observation, IANUS_APPLICATION_UNCHECKED,
        IANUS_AWG_EVENT_STAGE_ADMISSION, reason, 0u);
}

static void record_admission(struct controller *controller, enum ianus_command_kind kind,
    enum ianus_command_outcome outcome, enum ianus_awg_event_reason reason)
{
    (void)pthread_mutex_lock(&controller->lock);
    record_admission_locked(controller, kind, outcome, reason);
    (void)pthread_mutex_unlock(&controller->lock);
}

static void record_publication_busy(struct controller *controller, const struct ianus_command_result *command,
    enum ianus_awg_event_reason reason)
{
    struct ianus_command_result rejected = *command;
    rejected.outcome = IANUS_COMMAND_BUSY;
    (void)pthread_mutex_lock(&controller->lock);
    record_awg_result_locked(controller, &rejected, IANUS_APPLICATION_UNCHECKED,
        IANUS_AWG_EVENT_STAGE_PUBLICATION, reason, 0u);
    (void)pthread_mutex_unlock(&controller->lock);
}

static void abandon(struct controller *controller, enum ianus_command_kind kind)
{
    (void)pthread_mutex_lock(&controller->lock);
    (void)ianus_command_abandon(&controller->ledger, kind);
    (void)pthread_mutex_unlock(&controller->lock);
}

static bool is_capture(enum ianus_command_kind kind)
{
    return ianus_command_lane(kind) == IANUS_COMMAND_LANE_CAPTURE;
}

static bool reserve(struct controller *controller, enum ianus_command_kind kind)
{
    (void)pthread_mutex_lock(&controller->lock);
    const struct ianus_command_live *mutation = &controller->ledger.live[IANUS_COMMAND_LANE_MUTATION];
    bool delete_in_flight = mutation->occupied && mutation->result.kind == IANUS_COMMAND_DELETE;
    bool capture_in_flight = controller->ledger.live[IANUS_COMMAND_LANE_CAPTURE].occupied;
    bool content_conflict = (is_capture(kind) && (controller->blocked_content || delete_in_flight)) ||
        (kind == IANUS_COMMAND_DELETE && (capture_in_flight || controller->blocked_content));
    bool admitted = false;
    if (!controller->uncertain_publication && !controller->blocked_registry && !content_conflict &&
        pthread_mutex_trylock(&controller->writer_lock) == 0) {
        admitted = ianus_command_reserve(&controller->ledger, kind);
        (void)pthread_mutex_unlock(&controller->writer_lock);
    }
    if (!admitted) {
        const enum ianus_awg_event_reason reason = controller->uncertain_publication ||
            controller->blocked_registry ? IANUS_AWG_EVENT_REASON_UNCONFIRMED :
            (content_conflict ? IANUS_AWG_EVENT_REASON_TRACKING_BUSY : IANUS_AWG_EVENT_REASON_COMMAND_IN_PROGRESS);
        record_admission_locked(controller, kind, IANUS_COMMAND_BUSY, reason);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    return admitted;
}

static bool same_profile(struct ianus_metadata_id a, struct ianus_metadata_id b)
{
    return a.high == b.high && a.low == b.low;
}

static struct ianus_awg_profile_ref profile_ref(const struct ianus_metadata_profile *profile)
{
    return (struct ianus_awg_profile_ref){ profile->id, profile->revision };
}

static const struct ianus_metadata_profile *find_profile(const struct ianus_metadata_model *model,
                                                        struct ianus_metadata_id id)
{
    for (size_t i = 0; i < model->count; ++i)
        if (same_profile(model->profiles[i].id, id)) return &model->profiles[i];
    return NULL;
}

static void settle_application(struct controller *controller, struct ianus_command_result command,
    enum ianus_command_application application, uint64_t now)
{
    if (controller->executor_native_owner) {
        if (command.id.sequence && command.id.epoch == controller->executor_effects.runtime_id) {
            const struct ianus_executor_effect_vnext effect = {
                .key = { command.id.epoch, command.id.sequence, command.generation, command.intent_revision },
                .application = application,
            };
            if (!ianus_executor_effect_queue_push(&controller->executor_effects, &effect))
                controller->executor_effect_lost = true;
        }
        return;
    }
    ianus_command_settle_application(&controller->ledger, command, application, now);
}

static void supersede_waiting_awg(struct controller *controller)
{
    uint64_t now = 0u;
    if (controller->awg_work.pending && monotonic_ms(&now)) {
        if (controller->awg_work.operation.id.sequence != 0u)
            record_awg_result_locked(controller, &controller->awg_work.operation, IANUS_APPLICATION_SUPERSEDED,
                IANUS_AWG_EVENT_STAGE_PREREQUISITES, IANUS_AWG_EVENT_REASON_STALE, 0u);
        settle_application(controller, controller->awg_work.operation, IANUS_APPLICATION_SUPERSEDED, now);
    }
    controller->awg_work.pending = false;
}

static bool fallback_wan_changed(const struct controller *controller)
{
    return controller->fallback.refresh_wan_dns && fallback_intent_current(controller) &&
        controller->wan.phase == IANUS_WAN_PHASE_UP &&
        controller->fallback.wan_revision != controller->wan_revision;
}

static bool direct_dns_allowed(const struct controller *controller)
{
    return !controller->uncertain_publication && !controller->orphaned_network &&
        (!controller->states[controller->current].metadata.vpn_enabled ||
         controller->executor_manager_fenced ||
         controller->ru_dataset == IANUS_IPV4_INPUT_REFUSED ||
         controller->wan_direct_recovery || fallback_wan_changed(controller));
}

static bool wan_dns_available(const struct controller *controller)
{
    return controller->wan_readback.sample == IANUS_WAN_SAMPLE_UP &&
        controller->wan_readback.dns_confirmed && controller->wan_readback.dns_count != 0u;
}

static bool direct_dns_current(const struct controller *controller)
{
    return !controller->recovery.guard.insert_dispatched &&
        !controller->network.started && !controller->awg_live.present &&
        !controller->dns_pending && controller->dns_application == IANUS_APPLICATION_CONFIRMED &&
        controller->dns_mode == IANUS_DNS_RUNTIME_DIRECT &&
        controller->dns_wan_revision == controller->wan_revision && direct_dns_available(&controller->wan_readback);
}

static bool manual_guard_current(const struct controller *controller, const struct awg_work *work)
{
    return is_profile_switch(work->kind) && controller->recovery.manual_revision == work->revision &&
        controller->recovery.manual_generation == controller->states[controller->current].metadata.generation;
}

static bool recovery_dns_current(const struct controller *controller, const struct awg_work *work)
{
    return ((work->kind == AWG_RECOVER && !controller->recovery.manual_revision) ||
        manual_guard_current(controller, work)) &&
        controller->recovery.guard.acquired && !controller->recovery.guard.retired &&
        !controller->network.started && !controller->awg_live.present && !controller->dns_pending &&
        controller->dns_application == IANUS_APPLICATION_CONFIRMED &&
        controller->dns_mode == IANUS_DNS_RUNTIME_RECOVERY &&
        controller->dns_wan_revision == controller->wan_revision && wan_dns_available(controller);
}

static bool quiesce_direct_dns(const struct controller *controller)
{
    return !controller->uncertain_publication && !controller->orphaned_network &&
        controller->dns_mode == IANUS_DNS_RUNTIME_DIRECT &&
        !direct_dns_available(&controller->wan_readback);
}

static void schedule_direct_dns(struct controller *controller)
{
    if (controller->dns_ticket == UINT64_MAX) {
        controller->dns_application = IANUS_APPLICATION_UNKNOWN;
        return;
    }
    ++controller->dns_ticket;
    controller->dns_pending = true;
    controller->dns_stage = IANUS_DNS_STAGE_NONE;
    controller->dns_application = IANUS_APPLICATION_PENDING;
    (void)pthread_cond_signal(&controller->awg_changed);
}

static void schedule_awg(struct controller *controller, enum awg_work_kind kind,
                         struct ianus_awg_profile_ref preferred, struct ianus_command_result *result)
{
    supersede_waiting_awg(controller);
    struct awg_work scheduled = { .kind = kind, .preferred = preferred,
        .revision = controller->intent.revision,
        .order_revision = controller->states[controller->current].metadata.order_revision,
        .pending = true };
    controller->ntp_retry.expires_ms = 0u;
    scheduled.wan_revision = controller->wan_revision;
    if (observes_candidates(kind) || kind == AWG_NTP_RETRY)
        scheduled.policy_generation = controller->states[controller->current].metadata.generation;
    if (result != NULL) {
        result->application = IANUS_APPLICATION_PENDING;
        scheduled.operation = *result;
    }
    controller->awg_work = scheduled;
    controller->application = IANUS_APPLICATION_PENDING;
    controller->apply_stage = IANUS_AWG_STAGE_NONE;
    (void)pthread_cond_signal(&controller->awg_changed);
}

static void hold_replacement_source(struct controller *controller, const struct ianus_registry_state *previous,
    struct ianus_awg_profile_ref target)
{
    const struct awg_owner *live = &controller->awg_live;
    const struct ianus_metadata_profile *profile = find_profile(&previous->metadata, target.id);
    if (live->confirmed && profile && same_profile(live->profile.id, profile->id) &&
        live->profile.revision == profile->revision && same_profile(live->lease.original, profile->content.object)) {
        controller->awg_work.replacement = (struct awg_replacement) {
            .previous = live->profile, .original = profile->content, .prior_generation = controller->effective_generation,
            .desired_generation = controller->states[controller->current].metadata.generation,
            .prior_lease = live->lease.number,
        };
    }
}

static bool policy_command(enum ianus_command_kind kind)
{
    return kind == IANUS_COMMAND_DNS || kind == IANUS_COMMAND_OVERRIDES;
}

static bool policy_in_flight(const struct controller *controller)
{
    return (controller->awg_work.pending && controller->awg_work.kind == AWG_POLICY) ||
        (controller->awg_busy.pending && controller->awg_busy.kind == AWG_POLICY);
}

/* Matches the published lease and native dependency epochs. The effect worker
 * separately verifies actual DNS, routing, firewall and classifier custody. */
static bool guarded_policy_available(const struct controller *controller)
{
    return !controller->runtime_unknown && !controller->orphaned_network && !controller->uncertain_publication &&
        !controller->wan_retirement_pending && !controller->dns_pending && controller->awg_live.confirmed &&
        controller->network_intent_revision == controller->intent.revision &&
        controller->network_wan_revision == controller->wan_revision &&
        controller->wan.phase == IANUS_WAN_PHASE_UP && wan_dns_available(controller) &&
        controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED &&
        controller->dns_mode == IANUS_DNS_RUNTIME_GUARDED;
}

static void on_saved_policy(struct controller *controller, const struct ianus_registry_state *previous,
    const struct ianus_registry_state *next, struct ianus_command_result *result)
{
    if (!next->metadata.vpn_enabled) return;
    if ((result->kind == IANUS_COMMAND_REORDER || result->kind == IANUS_COMMAND_DELETE) &&
        controller->global_direct && controller->fallback.generation == previous->metadata.generation)
        controller->fallback.generation = next->metadata.generation;
    if (policy_command(result->kind)) {
        if (guarded_policy_available(controller) && !controller->awg_work.pending && !controller->awg_busy.pending)
            schedule_awg(controller, AWG_POLICY, controller->awg_live.profile, result);
        else
            result->application = IANUS_APPLICATION_REFUSED;
    } else if ((result->kind == IANUS_COMMAND_RENAME || result->kind == IANUS_COMMAND_REORDER ||
                result->kind == IANUS_COMMAND_DELETE || is_capture(result->kind)) &&
               guarded_policy_available(controller) && !controller->awg_work.pending &&
               (!controller->awg_busy.pending || controller->awg_busy.kind == AWG_POLICY) &&
               effective_scope_current(controller, previous->metadata.generation) &&
               controller->network_dns_revision == next->dns.revision &&
               controller->network_overrides_revision == next->overrides.revision) {
        /* Display metadata and future candidate order leave the live lease,
         * installed policy and existing health expiry unchanged. */
        if (controller->restored_for_generation == previous->metadata.generation && controller->restored_lease)
            controller->restored_for_generation = next->metadata.generation;
        else
            controller->effective_generation = next->metadata.generation;
    }
}

static void finish_result(struct controller *controller, struct ianus_command_result *result)
{
    uint64_t now = 0u;
    const bool have_time = monotonic_ms(&now);
    if (result->application != IANUS_APPLICATION_PENDING &&
        result->outcome != IANUS_COMMAND_BUSY && result->outcome != IANUS_COMMAND_SAVED &&
        result->outcome != IANUS_COMMAND_INTENT) {
        const enum ianus_awg_event_reason reason = result->outcome == IANUS_COMMAND_STALE ?
            IANUS_AWG_EVENT_REASON_STALE : (result->outcome == IANUS_COMMAND_UNKNOWN ?
                IANUS_AWG_EVENT_REASON_UNCONFIRMED : IANUS_AWG_EVENT_REASON_REJECTED);
        record_awg_result_locked(controller, result, result->application,
            IANUS_AWG_EVENT_STAGE_PUBLICATION, reason, 0u);
    }
    if (controller->manager_bridge) {
        if (result->application == IANUS_APPLICATION_PENDING) {
            if (have_time && ianus_executor_effect_handoff(&controller->manager_effects,
                    &controller->ledger, result, now)) {
                struct ianus_command_result settled;
                if ((result->kind == IANUS_COMMAND_CONNECT || result->kind == IANUS_COMMAND_CAPTURE_REPLACE) &&
                    ianus_command_lookup(&controller->ledger,
                        result->id, now, &settled) && settled.application != IANUS_APPLICATION_UNKNOWN)
                    controller->intent.has_target = false;
                return;
            }
            result->application = IANUS_APPLICATION_UNKNOWN;
        }
        (void)ianus_executor_effect_cancel(&controller->manager_effects, result->id);
    } else
    if (result->application == IANUS_APPLICATION_PENDING &&
        ianus_command_handoff_application(&controller->ledger, result)) return;
    (void)ianus_command_finish(&controller->ledger, result, now,
                              !have_time || result->outcome == IANUS_COMMAND_UNKNOWN);
}

static enum ianus_command_outcome publish_manager_command(struct controller *controller,
    const struct ianus_registry_state *current, const struct ianus_registry_state *next,
    const struct ianus_command_intent *intent, struct ianus_writer_bytes original,
    const struct ianus_command *command, struct ianus_command_result *result);

/* Reconcile only after durable publication or an accepted volatile intent.
 * The caller holds the current desired-state and native publication lock. */
static void reconcile_committed_command(struct controller *controller,
    const struct ianus_registry_state *previous, const struct ianus_registry_state *next,
    const struct ianus_command_intent *intent, enum ianus_command_kind kind, bool removes_live,
    struct ianus_command_result *result)
{
    const bool revoked_deleted_target = kind == IANUS_COMMAND_DELETE &&
        intent->revision != controller->intent.revision;
    const bool keep_fallback = kind == IANUS_COMMAND_CONNECT && fallback_direct_current(controller);
    if (intent->revision != controller->intent.revision) controller->intent = *intent;
    if (keep_fallback) controller->fallback.intent_revision = controller->intent.revision;
    result->intent_revision = intent->revision;
    if (kind == IANUS_COMMAND_OFF) {
        schedule_awg(controller, AWG_STOP, (struct ianus_awg_profile_ref){0}, result);
        schedule_direct_dns(controller);
    } else if (kind == IANUS_COMMAND_ENABLE && !previous->metadata.vpn_enabled) {
        schedule_awg(controller, AWG_START, (struct ianus_awg_profile_ref){0}, result);
        if (controller->ru_dataset == IANUS_IPV4_INPUT_REFUSED) schedule_direct_dns(controller);
    } else if (kind == IANUS_COMMAND_CONNECT) {
        schedule_awg(controller, AWG_MANUAL,
            (struct ianus_awg_profile_ref){ intent->target, intent->target_revision }, result);
    } else if (removes_live) {
        schedule_awg(controller, AWG_REMOVE_ACTIVE,
            (struct ianus_awg_profile_ref){ .id = controller->last_working }, result);
    } else if (revoked_deleted_target) {
        supersede_waiting_awg(controller);
        controller->application = controller->runtime_unknown ? IANUS_APPLICATION_UNKNOWN :
            (controller->awg_live.confirmed ? IANUS_APPLICATION_CONFIRMED : IANUS_APPLICATION_SUPERSEDED);
        if (!controller->runtime_unknown) controller->apply_stage = controller->awg_live.confirmed ?
            IANUS_AWG_STAGE_COMPLETE : IANUS_AWG_STAGE_NONE;
    }
    else if (result->outcome == IANUS_COMMAND_SAVED) {
        on_saved_policy(controller, previous, next, result);
    }
}

static enum ianus_command_outcome capture(struct controller *controller, const struct ianus_command *command,
                                         uint64_t deadline, int *sealed)
{
    struct ianus_capture_request request;
    memcpy(request.selector, command->data.capture.selector, sizeof(request.selector));
    request.size = command->data.capture.size;
    memcpy(request.sha256, command->data.capture.sha256, sizeof(request.sha256));
    enum ianus_capture_result result = ianus_capture_seal(controller->inbox, controller->private_capture,
        controller->uid, &request, deadline, sealed);
    switch (result) {
    case IANUS_CAPTURE_OK: return IANUS_COMMAND_CAPTURED;
    case IANUS_CAPTURE_INVALID:
    case IANUS_CAPTURE_DENIED: return IANUS_COMMAND_INVALID;
    case IANUS_CAPTURE_TIMEOUT: return IANUS_COMMAND_TIMEOUT;
    case IANUS_CAPTURE_MISMATCH: return IANUS_COMMAND_INPUT_MISMATCH;
    case IANUS_CAPTURE_UNKNOWN: return IANUS_COMMAND_UNKNOWN;
    default: return IANUS_COMMAND_UNAVAILABLE;
    }
}

static bool clear_registry_temp(struct controller *controller)
{
    if (controller->writer.registry.uncertain) return false;
    return ianus_registry_writer_cleanup_temp(&controller->writer, IANUS_WRITER_REGISTRY) == IANUS_WRITER_CLEANED;
}

static bool release_retired_content(struct controller *controller)
{
    const struct ianus_writer_owned retired = controller->writer.replaced_object;
    if (controller->writer.candidate_object.occupied) return false;
    if (!retired.occupied) return true;
    (void)pthread_mutex_lock(&controller->lock);
    bool held = controller->runtime_unknown ||
        (controller->awg_live.present && same_profile(retired.file.object, controller->awg_live.lease.original)) ||
        (controller->awg_proposed.present && same_profile(retired.file.object, controller->awg_proposed.lease.original)) ||
        (controller->awg_retiring.present && same_profile(retired.file.object, controller->awg_retiring.lease.original));
    (void)pthread_mutex_unlock(&controller->lock);
    if (held) return false;
    return ianus_registry_writer_release_object(&controller->writer, retired.file, retired.identity,
             retired.release_ticket) == IANUS_WRITER_CLEANED;
}

static bool read_capture(int fd, uint8_t *bytes, size_t size, uint64_t deadline)
{
    size_t offset = 0u;
    uint64_t now;
    while (offset < size) {
        if (!monotonic_ms(&now) || now >= deadline) return false;
        ssize_t count = read(fd, bytes + offset, size - offset);
        if (count > 0) offset += (size_t)count;
        else if (count == 0 || errno != EINTR) return false;
    }
    uint8_t extra;
    return read(fd, &extra, 1u) == 0 && monotonic_ms(&now) && now < deadline;
}

static bool capture_candidate(const struct ianus_registry_state *current, struct ianus_registry_state *next,
                              const struct ianus_command *command, struct ianus_awg_profile_ref *profile)
{
    bool add = command->kind == IANUS_COMMAND_CAPTURE_ADD;
    struct ianus_metadata_content content = { .original_size = command->data.capture.size };
    if (getrandom(&content.object, sizeof(content.object), 0) != (ssize_t)sizeof(content.object) ||
        (content.object.high == 0u && content.object.low == 0u)) return false;
    memcpy(content.sha256, command->data.capture.sha256, sizeof(content.sha256));
    struct ianus_metadata_command change = { .operation = add ? IANUS_METADATA_ADD : IANUS_METADATA_REPLACE };
    if (add) {
        change.data.add.name = command->data.capture.name;
        change.data.add.content = content;
    } else {
        change.data.replace.id = command->data.capture.profile_id;
        change.data.replace.expected_revision = command->data.capture.expected_revision;
        change.data.replace.content = content;
    }
    *next = *current;
    struct ianus_metadata_scratch scratch;
    if (ianus_metadata_apply(&current->metadata, &change, &next->metadata, sizeof(next->metadata),
                             &scratch, sizeof(scratch)) != IANUS_METADATA_OK) return false;
    const struct ianus_metadata_profile *saved = add ? &next->metadata.profiles[next->metadata.count - 1u] :
        find_profile(&next->metadata, command->data.capture.profile_id);
    if (saved == NULL) return false;
    *profile = profile_ref(saved);
    return true;
}

static void cleanup_unsaved_object(struct controller *controller)
{
    const struct ianus_writer_owned candidate = controller->writer.candidate_object;
    if (candidate.occupied && candidate.identified)
        (void)ianus_registry_writer_release_object(&controller->writer, candidate.file, candidate.identity,
                                                   candidate.release_ticket);
}

static bool save_capture(struct controller *controller, const struct ianus_command *command,
                         const uint8_t *original, struct ianus_command_result *result)
{
    if (pthread_mutex_trylock(&controller->writer_lock) != 0) {
        result->outcome = IANUS_COMMAND_BUSY;
        record_publication_busy(controller, result, IANUS_AWG_EVENT_REASON_COMMAND_IN_PROGRESS);
        return false;
    }
    unsigned int next_slot = 1u - controller->current;
    const struct ianus_registry_state *current = &controller->states[controller->current];
    struct ianus_registry_state *next = &controller->states[next_slot];
    struct ianus_command_intent intent;
    struct ianus_executor_content_vnext remote = {0};
    if (controller->manager_bridge && command->kind == IANUS_COMMAND_CAPTURE_REPLACE &&
        !manager_content(controller, current->metadata.generation, controller->intent.revision, &remote)) {
        result->outcome = IANUS_COMMAND_BUSY;
        (void)pthread_mutex_unlock(&controller->writer_lock);
        record_publication_busy(controller, result, IANUS_AWG_EVENT_REASON_TRACKING_BUSY);
        return false;
    }
    (void)pthread_mutex_lock(&controller->lock);
    enum ianus_command_outcome prepared = controller->uncertain_publication || controller->blocked_registry ||
        controller->blocked_content ? IANUS_COMMAND_BUSY :
        ianus_command_prepare(current, &controller->intent, command, next, &intent);
    struct ianus_awg_profile_ref profile = {0};
    if (prepared != IANUS_COMMAND_IN_PROGRESS || !capture_candidate(current, next, command, &profile)) {
        result->outcome = prepared == IANUS_COMMAND_IN_PROGRESS ? IANUS_COMMAND_UNAVAILABLE : prepared;
        if (result->outcome == IANUS_COMMAND_BUSY)
            record_awg_result_locked(controller, result, IANUS_APPLICATION_UNCHECKED,
                IANUS_AWG_EVENT_STAGE_PUBLICATION, IANUS_AWG_EVENT_REASON_UNCONFIRMED, 0u);
        (void)pthread_mutex_unlock(&controller->lock);
        (void)pthread_mutex_unlock(&controller->writer_lock);
        return false;
    }
    bool selected = controller->awg_live.present && same_profile(controller->awg_live.profile.id, profile.id);
    if (controller->manager_bridge) selected = remote.has_live_profile && same_profile(remote.live_profile, profile.id);
    const bool applies = command->kind == IANUS_COMMAND_CAPTURE_REPLACE && current->metadata.vpn_enabled &&
        (intent.has_target ? same_profile(intent.target, profile.id) : selected);
    (void)pthread_mutex_unlock(&controller->lock);
    if (applies && intent.revision == UINT64_MAX) {
        result->outcome = IANUS_COMMAND_UNAVAILABLE;
        (void)pthread_mutex_unlock(&controller->writer_lock);
        return false;
    }
    const struct ianus_writer_bytes content = { original, command->data.capture.size };
    if (controller->manager_bridge) {
        if (applies) intent = (struct ianus_command_intent) { .revision = intent.revision + 1u,
            .target = profile.id, .target_revision = profile.revision, .has_target = true };
        result->outcome = publish_manager_command(controller, current, next, &intent, content, command, result);
    } else
    {
        result->outcome = ianus_command_writer_outcome(ianus_registry_store_publish(&controller->store,
            &controller->writer, current, next, content, controller->encoded, sizeof(controller->encoded)));
        if (result->outcome == IANUS_COMMAND_BUSY)
            record_publication_busy(controller, result, IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY);
    }
    bool known_temp = true;
    if (result->outcome == IANUS_COMMAND_NOT_SAVED) {
        known_temp = clear_registry_temp(controller);
        cleanup_unsaved_object(controller);
    }
    bool free_content = false;
    if (result->outcome != IANUS_COMMAND_UNKNOWN) {
        if (controller->manager_bridge) {
            free_content = !controller->writer.candidate_object.occupied && !controller->writer.replaced_object.occupied;
        } else
        free_content = release_retired_content(controller);
    }
    (void)pthread_mutex_lock(&controller->lock);
    controller->uncertain_publication = result->outcome == IANUS_COMMAND_UNKNOWN;
    controller->blocked_registry = !known_temp;
    controller->blocked_content = !free_content;
    if (result->outcome == IANUS_COMMAND_SAVED) {
        controller->current = next_slot;
        result->generation = next->metadata.generation;
        const bool still_selected = controller->intent.has_target ?
            same_profile(controller->intent.target, profile.id) :
            (controller->awg_live.present && same_profile(controller->awg_live.profile.id, profile.id));
        if (controller->manager_bridge) {
            controller->intent = intent;
            result->intent_revision = intent.revision;
        } else
        if (applies && still_selected) {
            controller->intent = (struct ianus_command_intent){ .revision = intent.revision + 1u,
                .target = profile.id, .target_revision = profile.revision, .has_target = true };
            result->intent_revision = controller->intent.revision;
            schedule_awg(controller, AWG_REPLACEMENT, profile, result);
            hold_replacement_source(controller, current, profile);
        }
    }
    /* Publish the command result before allowing the scheduled worker to
     * amend its application observation. */
    finish_result(controller, result);
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    return true;
}

static void execute_capture(struct controller *controller, int fd, const struct ianus_command *command,
                            struct ianus_command_result result, uint64_t deadline, int *upload_fd)
{
    const size_t capacity = IANUS_METADATA_ORIGINAL_LIMIT;
    uint8_t *buffers = malloc(2u * capacity);
    int sealed = -1;
    if (buffers == NULL) {
        result.outcome = IANUS_COMMAND_UNAVAILABLE;
    } else if (upload_fd != NULL) {
        sealed = *upload_fd;
        *upload_fd = -1;
        result.outcome = IANUS_COMMAND_CAPTURED;
    } else {
        result.outcome = capture(controller, command, deadline, &sealed);
    }
    bool save = false;
    if (result.outcome == IANUS_COMMAND_CAPTURED) {
        size_t native_size = 0u;
        bool exact = read_capture(sealed, buffers, command->data.capture.size, deadline);
        if (close(sealed) != 0) result.outcome = IANUS_COMMAND_UNKNOWN;
        else if (!exact) result.outcome = IANUS_COMMAND_INPUT_MISMATCH;
        else if (ianus_awg_profile_prepare(buffers, command->data.capture.size,
                                           buffers + capacity, capacity, &native_size) != IANUS_AWG_PROFILE_OK)
            result.outcome = IANUS_COMMAND_INVALID;
        else save = true;
    }
    if (!save || !save_capture(controller, command, buffers, &result)) {
        (void)pthread_mutex_lock(&controller->lock);
        finish_result(controller, &result);
        (void)pthread_mutex_unlock(&controller->lock);
    }
    if (buffers != NULL) {
        mbedtls_platform_zeroize(buffers, 2u * capacity);
        free(buffers);
    }
    reply_result(fd, outcome_status(result.outcome), &result);
}

static void execute(struct controller *controller, int fd, const struct ianus_command *command, int *upload_fd)
{
    if (pthread_mutex_trylock(&controller->writer_lock) != 0) {
        abandon(controller, command->kind);
        record_admission(controller, command->kind, IANUS_COMMAND_BUSY, IANUS_AWG_EVENT_REASON_COMMAND_IN_PROGRESS);
        reply_simple(fd, 409u, "busy");
        return;
    }

    unsigned int next_slot = 1u - controller->current;
    const struct ianus_registry_state *current = &controller->states[controller->current];
    struct ianus_registry_state *next = &controller->states[next_slot];
    struct ianus_command_intent next_intent;
    struct ianus_executor_content_vnext remote = {0};
    const bool managed = controller->manager_bridge != NULL;
    if (managed && command->kind == IANUS_COMMAND_DELETE &&
        !manager_content(controller, current->metadata.generation, controller->intent.revision, &remote)) {
        (void)pthread_mutex_unlock(&controller->writer_lock);
        abandon(controller, command->kind);
        record_admission(controller, command->kind, IANUS_COMMAND_BUSY, IANUS_AWG_EVENT_REASON_TRACKING_BUSY);
        reply_simple(fd, 409u, "busy");
        return;
    }
    (void)pthread_mutex_lock(&controller->lock);
    enum ianus_command_outcome outcome = controller->uncertain_publication || controller->blocked_registry
        ? IANUS_COMMAND_BUSY :
        ianus_command_prepare(current, &controller->intent, command, next, &next_intent);
    if (policy_command(command->kind) && policy_in_flight(controller)) outcome = IANUS_COMMAND_BUSY;
    struct ianus_command_result result;
    bool live = controller->awg_live.present;
    struct ianus_metadata_id active = controller->awg_live.profile.id;
    if (managed) {
        live = remote.has_live_profile;
        active = remote.live_profile;
    }
    const bool removes_live = command->kind == IANUS_COMMAND_DELETE && live &&
        same_profile(active, command->data.metadata.data.remove.id);
    if (removes_live && outcome == IANUS_COMMAND_SAVED && next_intent.revision == controller->intent.revision) {
        if (next_intent.revision == UINT64_MAX) outcome = IANUS_COMMAND_UNAVAILABLE;
        else ++next_intent.revision;
    }
    bool capture_collision = command->kind == IANUS_COMMAND_DELETE &&
        controller->ledger.live[IANUS_COMMAND_LANE_CAPTURE].occupied;
    if (capture_collision || (is_capture(command->kind) && controller->blocked_content)) outcome = IANUS_COMMAND_BUSY;
    bool prepared = outcome == IANUS_COMMAND_SAVED || outcome == IANUS_COMMAND_INTENT ||
                    outcome == IANUS_COMMAND_IN_PROGRESS;
    bool begun = prepared && ianus_command_begin(&controller->ledger, command->kind,
        current->metadata.generation, controller->intent.revision, &result);
    uint64_t capture_deadline = 0u;
    if (begun && is_capture(command->kind)) {
        capture_deadline = deadline_after(CAPTURE_TIME_MS);
        controller->capture_deadline = capture_deadline;
    }
    if (!begun) {
        if (prepared) outcome = IANUS_COMMAND_BUSY;
        const enum ianus_awg_event_reason reason = outcome == IANUS_COMMAND_BUSY ?
            IANUS_AWG_EVENT_REASON_TRACKING_BUSY : (outcome == IANUS_COMMAND_STALE ?
                IANUS_AWG_EVENT_REASON_STALE : IANUS_AWG_EVENT_REASON_REJECTED);
        record_admission_locked(controller, command->kind, outcome, reason);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    if (!begun) {
        (void)pthread_mutex_unlock(&controller->writer_lock);
        abandon(controller, command->kind);
        if (prepared) outcome = IANUS_COMMAND_BUSY;
        reply_simple(fd, outcome_status(outcome), ianus_command_outcome_name(outcome));
        return;
    }
    if (is_capture(command->kind)) {
        (void)pthread_mutex_unlock(&controller->writer_lock);
        execute_capture(controller, fd, command, result, capture_deadline, upload_fd);
        return;
    }

    bool is_publish = outcome == IANUS_COMMAND_SAVED;
    bool blocked_registry = false;
    bool blocked_content = false;
    if (managed && (is_publish || outcome == IANUS_COMMAND_INTENT)) {
        outcome = publish_manager_command(controller, current, is_publish ? next : NULL, &next_intent,
            (struct ianus_writer_bytes){0}, command, &result);
        if (outcome == IANUS_COMMAND_NOT_SAVED) blocked_registry = !clear_registry_temp(controller);
        blocked_content = controller->writer.candidate_object.occupied || controller->writer.replaced_object.occupied;
    } else
    if (is_publish) {
            outcome = ianus_command_writer_outcome(ianus_registry_store_publish(&controller->store,
                &controller->writer, current, next, (struct ianus_writer_bytes){0}, controller->encoded,
                sizeof(controller->encoded)));
            if (outcome == IANUS_COMMAND_BUSY)
                record_publication_busy(controller, &result, IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY);
            if (outcome == IANUS_COMMAND_NOT_SAVED) blocked_registry = !clear_registry_temp(controller);
            if (outcome == IANUS_COMMAND_SAVED) blocked_content = !release_retired_content(controller);
    }

    (void)pthread_mutex_lock(&controller->lock);
    if (is_publish) {
        controller->uncertain_publication = outcome == IANUS_COMMAND_UNKNOWN;
        controller->blocked_registry = blocked_registry;
    }
    if (outcome == IANUS_COMMAND_SAVED) {
        controller->current = next_slot;
        controller->blocked_content = blocked_content;
        result.generation = next->metadata.generation;
    }
    result.outcome = outcome;
    if (outcome == IANUS_COMMAND_SAVED || outcome == IANUS_COMMAND_INTENT) {
        if (managed) {
            controller->intent = next_intent;
            result.intent_revision = next_intent.revision;
        } else
        reconcile_committed_command(controller, current, next, &next_intent, command->kind, removes_live, &result);
    }
    finish_result(controller, &result);
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    reply_result(fd, outcome_status(outcome), &result);
}

static bool same_work(const struct controller *controller, const struct awg_work *work)
{
    if ((controller->executor_manager_fenced || controller->executor_publication_fenced) &&
        work->kind != AWG_STOP) return false;
    if (work->kind != AWG_STOP && (work->wan_revision != controller->wan_revision ||
        controller->wan.phase != IANUS_WAN_PHASE_UP ||
        controller->ru_dataset != IANUS_IPV4_INPUT_CONFIRMED)) return false;
    if (work->kind == AWG_REPLACEMENT && work->replacement.prior_lease &&
        work->replacement.desired_generation != controller->states[controller->current].metadata.generation) return false;
    if ((observes_candidates(work->kind) || work->kind == AWG_NTP_RETRY) && work->policy_generation !=
        controller->states[controller->current].metadata.generation) return false;
    return !controller->awg_shutdown && !controller->uncertain_publication &&
        work->revision == controller->intent.revision &&
        (!uses_profile_order(work->kind) ||
            work->order_revision == controller->states[controller->current].metadata.order_revision);
}

/* The worker owns native mutations. Serialize these records with its state
 * and with executor-side observation of a manager publication. */
static bool executor_journal_write(struct controller *controller, enum ianus_executor_journal_phase_vnext phase,
    const uint8_t *data, size_t size)
{
    if (!controller->executor_journal_enabled) return true;
    if (controller->executor_journal_poisoned || size == 0u || size > sizeof(controller->executor_checkpoint))
        return false;
    if (ianus_executor_journal_vnext_write(controller->run, &controller->executor_journal,
            controller->executor_record.sequence, phase, data, size) != IANUS_EXECUTOR_JOURNAL_OK) {
        controller->executor_journal_poisoned = true;
        controller->executor_reboot_required = true;
        controller->runtime_unknown = true;
        controller->network_proof_until = 0u;
        return false;
    }
    controller->executor_record.sequence++;
    controller->executor_record.phase = phase;
    controller->executor_record.size = size;
    if (data != controller->executor_checkpoint) memcpy(controller->executor_checkpoint, data, size);
    return true;
}

static bool executor_journal_prepare(struct controller *controller)
{
    static const uint8_t absent = 0u;
    if (controller->executor_journal_poisoned) return false;
    if (controller->executor_record.phase == IANUS_EXECUTOR_JOURNAL_PREPARED) return true;
    const size_t size = controller->executor_record.size;
    return executor_journal_write(controller, IANUS_EXECUTOR_JOURNAL_PREPARED,
        size ? controller->executor_checkpoint : &absent, size ? size : 1u);
}

static bool executor_journal_prepare_locked(struct controller *controller)
{
    const bool ready = executor_journal_prepare(controller);
    if (!ready) {
        controller->executor_reboot_required = true;
        controller->runtime_unknown = true;
        controller->network_proof_until = 0u;
    }
    return ready;
}

static bool executor_journal_prepare_provider(struct controller *controller)
{
    (void)pthread_mutex_lock(&controller->lock);
    const bool ready = executor_journal_prepare_locked(controller);
    (void)pthread_mutex_unlock(&controller->lock);
    return ready;
}

static void executor_journal_settled_guarded(struct controller *controller)
{
    if (!controller->executor_journal_enabled || controller->executor_journal_poisoned ||
        controller->executor_record.phase != IANUS_EXECUTOR_JOURNAL_PREPARED ||
        controller->runtime_unknown || !controller->awg_live.confirmed || controller->awg_work.pending ||
        controller->dns_application != IANUS_APPLICATION_CONFIRMED ||
        controller->dns_mode != IANUS_DNS_RUNTIME_GUARDED) return;
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!scratch) return;
    uint8_t payload[IANUS_EXECUTOR_NATIVE_CHECKPOINT_LIMIT];
    size_t size;
    const struct ianus_ipv4_runtime_request *native = &controller->network.ip.plan.request;
    struct ianus_dns_runtime_policy dns = controller->guarded_dns;
    dns.wan_suffixes = &controller->guarded_suffixes;
    const struct ianus_executor_native_checkpoint_evidence_vnext evidence = {
        .settings = &controller->states[controller->current], .registry = &controller->executor_registry,
        .live_lease = &controller->awg_live.lease, .profile = controller->awg_live.profile,
        .awg = &controller->awg_live.instance, .lan = &native->lan, .wan = &native->wan, .dns = &dns,
    };
    if (ianus_executor_native_checkpoint_vnext_capture(&evidence, &controller->network, &controller->forwarding,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, payload, sizeof(payload), &size))
        (void)executor_journal_write(controller, IANUS_EXECUTOR_JOURNAL_SETTLED, payload, size);
    free(scratch);
}

enum { EXECUTOR_DNS_CHECKPOINT_SIZE = 33 };

static void executor_checkpoint_put(uint8_t *bytes, uint64_t value)
{
    for (size_t i = 8u; i > 0u; --i) {
        bytes[i - 1u] = (uint8_t)value;
        value >>= 8u;
    }
}

static uint64_t executor_checkpoint_get(const uint8_t *bytes)
{
    uint64_t value = 0u;
    for (size_t i = 0u; i < 8u; ++i) value = (value << 8u) | bytes[i];
    return value;
}

static bool executor_journal_settled_empty(struct controller *controller)
{
    struct ianus_dns_runtime *dns = &controller->dns_runtime;
    if (!controller->executor_journal_enabled || controller->executor_record.phase != IANUS_EXECUTOR_JOURNAL_PREPARED ||
        controller->runtime_unknown || !empty_direct_custody(controller) ||
        controller->dns_application != IANUS_APPLICATION_CONFIRMED || dns->stage != IANUS_DNS_STAGE_COMPLETE ||
        dns->unresolved_effect || dns->pending_child || dns->jail_pid < 2 || dns->master_pid < 2 ||
        !dns->jail_start || !dns->master_start ||
        (controller->dns_mode != IANUS_DNS_RUNTIME_DIRECT && controller->dns_mode != IANUS_DNS_RUNTIME_NO_UPSTREAM))
        return false;
    uint8_t payload[EXECUTOR_DNS_CHECKPOINT_SIZE] = { (uint8_t)controller->dns_mode };
    executor_checkpoint_put(payload + 1u, (uint64_t)dns->jail_pid);
    executor_checkpoint_put(payload + 9u, (uint64_t)dns->master_pid);
    executor_checkpoint_put(payload + 17u, dns->jail_start);
    executor_checkpoint_put(payload + 25u, dns->master_start);
    return executor_journal_write(controller, IANUS_EXECUTOR_JOURNAL_SETTLED, payload, sizeof(payload));
}

static uint64_t executor_cleanup_bound(const struct controller *controller, uint64_t deadline)
{
    const uint64_t limit = controller->executor_cleanup_deadline;
    return limit && limit < deadline ? limit : deadline;
}

static bool retire_owner(struct controller *controller, enum ianus_awg_slot slot, struct awg_owner *owner)
{
    if (!owner->present) return true;
    if (owner->instance.name[0] == '\0' &&
        !ianus_awg_runtime_reserve(owner->lease.number, &owner->instance)) return false;
    uint64_t deadline = deadline_after(AWG_TIME_MS);
    deadline = executor_cleanup_bound(controller, deadline);
    enum ianus_awg_runtime_result outcome = ianus_awg_runtime_retire(&owner->instance, deadline);
    if (outcome != IANUS_AWG_RUNTIME_APPLIED && outcome != IANUS_AWG_RUNTIME_REFUSED) return false;
    if (!ianus_awg_lease_remove(controller->run, slot, &owner->lease)) return false;
    *owner = (struct awg_owner){0};
    return true;
}

static bool recover_slot(struct controller *controller, enum ianus_awg_slot slot, struct awg_owner *owner)
{
    enum ianus_awg_record record = ianus_awg_lease_read(controller->run, slot, &owner->lease);
    if (record == IANUS_AWG_RECORD_ABSENT) return true;
    if (record != IANUS_AWG_RECORD_HELD || !ianus_awg_runtime_reserve(owner->lease.number, &owner->instance) ||
        owner->instance.namespace_device != owner->lease.namespace_device ||
        owner->instance.namespace_inode != owner->lease.namespace_inode) return false;
    owner->present = true;
    /* An AWG lease does not record DNS, FW4, RPDB or classifier custody. */
    return false;
}

static void release_content_capacity(struct controller *controller)
{
    if (controller->executor_native_owner) return;
    (void)pthread_mutex_lock(&controller->writer_lock);
    bool free_content = !controller->uncertain_publication && release_retired_content(controller);
    (void)pthread_mutex_lock(&controller->lock);
    controller->blocked_content = !free_content;
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

struct network_stop_permit {
    struct controller *controller;
    const struct awg_work *work;
    uint64_t intent_revision;
    uint64_t wan_revision;
    bool require_wan;
    bool retire_outage;
};

static void release_network_stop(void *context)
{
    struct controller *controller = ((struct network_stop_permit *)context)->controller;
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static bool claim_network_stop(void *context)
{
    struct network_stop_permit *permit = context;
    struct controller *controller = permit->controller;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    /* A confirmed outage already revoked this activation. Only its effect
     * worker can reach this permit and a return cannot revive those objects. */
    if (!controller->uncertain_publication &&
        (permit->retire_outage || (controller->intent.revision == permit->intent_revision &&
            controller->wan_revision == permit->wan_revision &&
            (!permit->work || same_work(controller, permit->work)) &&
            (!permit->work || !is_profile_switch(permit->work->kind) || !controller->recovery.guard.insert_dispatched ||
                manual_guard_current(controller, permit->work)) &&
            (!permit->require_wan || wan_dns_available(controller))))) return true;
    release_network_stop(context);
    return false;
}

static bool same_wan_dns_view(const struct ianus_wan_readback_vnext *a,
    const struct ianus_wan_readback_vnext *b);
static bool same_wan_path(const struct ianus_wan_readback_vnext *a,
    const struct ianus_wan_readback_vnext *b);
static void reconcile_wan(struct controller *controller, const struct ianus_wan_readback_vnext *readback);

static struct ianus_dns_runtime_policy direct_dns_policy(const struct ianus_wan_readback_vnext *wan,
    uint32_t listener)
{
    struct ianus_dns_runtime_policy policy = {
        .mode = IANUS_DNS_RUNTIME_DIRECT,
        .direct_public_fallback = direct_public_dns_enabled(),
        .wan_device = wan->device,
        .wan_source = wan->source_address,
        .local_listener = listener,
        .wan = { .count = wan->dns_count },
    };
    memcpy(policy.wan.addresses, wan->dns, sizeof(wan->dns));
    return policy;
}

static bool stop_network(struct controller *controller, const struct awg_work *work,
    const struct ianus_dns_runtime_policy *recovery_dns, bool outage)
{
    struct ianus_network_activation *network = &controller->network;
    if (!network->started) return true;
    if ((network->ip.ip_retired && network->nft.retired && controller->forwarding.retired) ||
        network->abandon_result == IANUS_NETWORK_ACTIVATION_IP_ABANDONED) return true;
    if (network->result != IANUS_NETWORK_ACTIVATION_ACTIVE || network->off_started) return false;

    uint64_t deadline = deadline_after(ACTIVATION_TIME_MS);
    deadline = executor_cleanup_bound(controller, deadline);
    const bool stop_requested = !outage && work && work->kind == AWG_STOP;
    struct ianus_wan_readback_vnext latest = {0};
    if (stop_requested)
        ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &latest);

    (void)pthread_mutex_lock(&controller->lock);
    const bool saved_off = stop_requested && same_work(controller, work) &&
        !controller->states[controller->current].metadata.vpn_enabled;
    /* A user can save Off between the netifd change and the next WAN poll.
     * Reconcile before choosing the cleanup path or any native mutation. */
    if (saved_off && latest.sample != IANUS_WAN_SAMPLE_UNCONFIRMED)
        reconcile_wan(controller, &latest);
    struct network_stop_permit permit = {
        .controller = controller,
        .work = work,
        .intent_revision = work ? work->revision : controller->intent.revision,
        .wan_revision = controller->wan_revision,
        .retire_outage = outage,
    };
    struct ianus_wan_readback_vnext wan = controller->wan_readback;
    const bool has_wan_dns = wan_dns_available(controller);
    const bool same_wan = has_wan_dns && same_wan_dns_view(&wan, &network->ip.plan.request.wan);
    const bool changed_off = saved_off && wan.sample != IANUS_WAN_SAMPLE_UNCONFIRMED && !same_wan &&
        !controller->recovery.guard.insert_dispatched;
    const bool retire_to_empty = outage || changed_off;
    (void)pthread_mutex_unlock(&controller->lock);
    /* Withdraw the old objects with no upstream before admitting Direct on a
     * changed WAN. Keep the saved Off permit, including its WAN revision. */
    if (changed_off) {
        struct ianus_wan_readback_vnext observed;
        ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &observed);
        if (!same_wan_dns_view(&wan, &observed)) return false;
    }
    struct ianus_fw4_lease *forwarding = &controller->forwarding;
    const uint64_t revoke_retry_until = deadline_after(3000u);
    enum ianus_fw4_lease_result revoked;
    uint64_t now;
    for (;;) {
        revoked = ianus_fw4_lease_revoke(forwarding, deadline, claim_network_stop, &permit, release_network_stop);
        if (!changed_off || (revoked != IANUS_FW4_LEASE_BUSY && revoked != IANUS_FW4_LEASE_UNKNOWN) ||
            forwarding->delete_dispatched || forwarding->pending_child || !monotonic_ms(&now) ||
            now >= revoke_retry_until || now >= deadline || !claim_network_stop(&permit)) break;
        release_network_stop(&permit);
        /* Network reload can briefly hold FW4's lock or its prior graph.
         * Retry only while no removal has been dispatched. */
        const struct timespec pause = { .tv_nsec = 100000000L };
        (void)nanosleep(&pause, NULL);
    }
    if ((!retire_to_empty && !same_wan) || revoked != IANUS_FW4_LEASE_EMPTY) return false;
    permit.require_wan = !retire_to_empty;

    const struct ianus_dns_runtime_policy direct = direct_dns_policy(&wan, network->dns_listener);
    const struct ianus_dns_runtime_policy *policy = recovery_dns ? recovery_dns : &direct;
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!scratch) return false;
    const enum ianus_network_activation_result result = retire_to_empty ?
        ianus_network_activation_outage(network, "ianus", scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT,
            deadline, claim_network_stop, &permit, release_network_stop) :
        ianus_network_activation_off(network, "ianus", policy, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT,
            deadline, claim_network_stop, &permit, release_network_stop);
    const bool retired = result == IANUS_NETWORK_ACTIVATION_IP_RETIRED;
    free(scratch);
    const enum ianus_dns_runtime_stage stop_stage = network->dns.stage;
    if (!retired && network->stage == IANUS_NETWORK_STAGE_OFF_DNS && !network->dns.unresolved_effect &&
        !network->dns.pending_child && stop_stage <= IANUS_DNS_STAGE_DISPATCH) {
        /* No fragment was renamed. A new current Off may try this stage again. */
        network->off_started = false;
        network->result = IANUS_NETWORK_ACTIVATION_ACTIVE;
        network->stage = IANUS_NETWORK_STAGE_ACTIVE;
        network->dns.stage = IANUS_DNS_STAGE_COMPLETE;
    }
    (void)pthread_mutex_lock(&controller->lock);
    controller->dns_stage = stop_stage;
    const bool need_direct = retire_to_empty && retired && direct_dns_available(&controller->wan_readback) &&
        direct_dns_allowed(controller);
    controller->dns_application = retired && !need_direct && controller->wan_revision == permit.wan_revision &&
        controller->intent.revision == permit.intent_revision ? IANUS_APPLICATION_CONFIRMED : IANUS_APPLICATION_UNKNOWN;
    if (retired) {
        controller->dns_runtime = network->dns;
        controller->dns_mode = retire_to_empty ? IANUS_DNS_RUNTIME_NO_UPSTREAM : policy->mode;
        if (changed_off) controller->off_policy_unconfirmed = true;
    }
    if (controller->dns_application == IANUS_APPLICATION_CONFIRMED) {
        controller->dns_pending = false;
        controller->dns_wan_revision = permit.wan_revision;
    }
    if (need_direct) schedule_direct_dns(controller);
    (void)pthread_mutex_unlock(&controller->lock);
    return retired;
}

static bool stop_awg_with_dns(struct controller *controller, const struct awg_work *work,
    const struct ianus_dns_runtime_policy *recovery_dns, bool outage)
{
    if (work) {
        (void)pthread_mutex_lock(&controller->lock);
        const bool current = same_work(controller, work);
        (void)pthread_mutex_unlock(&controller->lock);
        if (!current) return false;
    }
    if (controller->orphaned_network || !ianus_awg_health_reap(&controller->network.round) ||
        !ianus_fw4_lease_reap(&controller->forwarding) ||
        !stop_network(controller, work, recovery_dns, outage)) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->runtime_unknown = true;
        (void)pthread_mutex_unlock(&controller->lock);
        return false;
    }
    (void)pthread_mutex_lock(&controller->lock);
    struct awg_owner proposed = controller->awg_proposed;
    struct awg_owner live = controller->awg_live;
    struct awg_owner retiring = controller->awg_retiring;
    (void)pthread_mutex_unlock(&controller->lock);

    bool proposed_closed = retire_owner(controller, IANUS_AWG_PROPOSED, &proposed);
    bool live_closed = retire_owner(controller, IANUS_AWG_LIVE, &live);
    bool retiring_closed = retire_owner(controller, IANUS_AWG_RETIRING, &retiring);
    /* A malformed restart record may have no trustworthy in-memory instance. */
    struct ianus_awg_lease remaining;
    bool stopped = proposed_closed && live_closed && retiring_closed &&
        ianus_awg_lease_read(controller->run, IANUS_AWG_PROPOSED, &remaining) == IANUS_AWG_RECORD_ABSENT &&
        ianus_awg_lease_read(controller->run, IANUS_AWG_LIVE, &remaining) == IANUS_AWG_RECORD_ABSENT &&
        ianus_awg_lease_read(controller->run, IANUS_AWG_RETIRING, &remaining) == IANUS_AWG_RECORD_ABSENT;
    (void)pthread_mutex_lock(&controller->lock);
    controller->awg_proposed = proposed;
    controller->awg_live = live;
    controller->awg_retiring = retiring;
    controller->runtime_unknown = !stopped;
    if (stopped) {
        free(controller->network.staged_nft_plan);
        controller->network = (struct ianus_network_activation){0};
        controller->guarded_dns = (struct ianus_dns_runtime_policy){0};
        memset(controller->health_endpoints, 0, sizeof(controller->health_endpoints));
        controller->forwarding = (struct ianus_fw4_lease){0};
        controller->network_proof_until = 0u;
        controller->restored_for_generation = 0u;
        controller->restored_lease = 0u;
    }
    uint64_t now;
    if (stopped && controller->awg_unresolved.pending && monotonic_ms(&now)) {
        settle_application(controller, controller->awg_unresolved.operation, IANUS_APPLICATION_UNKNOWN, now);
        controller->awg_unresolved.pending = false;
    }
    (void)pthread_mutex_unlock(&controller->lock);
    release_content_capacity(controller);
    return stopped;
}

static bool stop_awg(struct controller *controller, const struct awg_work *work, bool outage)
{
    if (!executor_journal_prepare_provider(controller)) return false;
    if (controller->recovery.guard.insert_dispatched && !controller->recovery.guard.retired &&
        (!work || work->kind != AWG_STOP)) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->runtime_unknown = true;
        (void)pthread_mutex_unlock(&controller->lock);
        return false;
    }
    return stop_awg_with_dns(controller, work, NULL, outage);
}

struct awg_permit {
    struct controller *controller;
    const struct awg_work *work;
    struct ianus_awg_profile_ref profile;
    uint64_t dns_revision;
    uint64_t overrides_revision;
    uint64_t desired_generation;
    uint64_t proof_until;
    uint64_t source_lease;
    bool network_policy;
    bool dns_cutover;
    bool protected_manual;
};

static bool manual_source_current(const struct controller *controller, const struct awg_work *work, uint64_t lease);

static bool awg_is_current(const struct awg_permit *permit)
{
    const struct controller *controller = permit->controller;
    const struct ianus_metadata_model *metadata = &controller->states[controller->current].metadata;
    struct ianus_awg_profile_ref desired = permit->profile;
    if (permit->work->replacement.restoring) {
        const struct awg_replacement *replacement = &permit->work->replacement;
        if (permit->work->kind != AWG_REPLACEMENT || !replacement->prior_lease ||
            !same_profile(replacement->previous.id, permit->profile.id) ||
            !same_profile(permit->work->preferred.id, replacement->previous.id) ||
            replacement->previous.revision != permit->profile.revision ||
            !manual_guard_current(controller, permit->work)) return false;
        desired = permit->work->preferred;
    }
    if (permit->network_policy &&
        (permit->desired_generation != metadata->generation ||
         permit->dns_revision != controller->states[controller->current].dns.revision ||
         permit->overrides_revision != controller->states[controller->current].overrides.revision ||
         !wan_dns_available(controller))) return false;
    if (permit->source_lease && !manual_source_current(controller, permit->work, permit->source_lease)) return false;
    if (permit->protected_manual && !manual_guard_current(controller, permit->work)) return false;
    const struct ianus_metadata_profile *profile = find_profile(metadata, desired.id);
    return same_work(controller, permit->work) && metadata->vpn_enabled && !controller->runtime_unknown &&
        profile != NULL && profile->revision == desired.revision;
}

static void release_awg_permit(void *context)
{
    struct controller *controller = ((const struct awg_permit *)context)->controller;
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static bool claim_awg_permit(void *context)
{
    const struct awg_permit *permit = context;
    (void)pthread_mutex_lock(&permit->controller->writer_lock);
    (void)pthread_mutex_lock(&permit->controller->lock);
    if (awg_is_current(permit)) return true;
    release_awg_permit(context);
    return false;
}

static bool claim_activation_permit(void *context)
{
    struct awg_permit *permit = context;
    if (!claim_awg_permit(permit)) return false;
    struct controller *controller = permit->controller;
    if (controller->network.stage == IANUS_NETWORK_STAGE_GUARDED_DNS &&
        controller->network.dns.stage == IANUS_DNS_STAGE_DISPATCH) {
        controller->dns_application = IANUS_APPLICATION_PENDING;
        permit->dns_cutover = true;
    }
    return true;
}

static bool load_awg_original(struct controller *controller, const struct awg_work *work,
                             struct awg_owner *proposed, uint8_t *original, size_t *size)
{
    (void)pthread_mutex_lock(&controller->writer_lock);
    struct awg_permit permit = { .controller = controller, .work = work, .profile = proposed->profile };
    (void)pthread_mutex_lock(&controller->lock);
    bool ready = awg_is_current(&permit);
    (void)pthread_mutex_unlock(&controller->lock);
    if (ready) {
        const struct ianus_metadata_model *metadata = &controller->states[controller->current].metadata;
        const struct ianus_metadata_profile *profile = find_profile(metadata, proposed->profile.id);
        const struct ianus_metadata_content *content = &profile->content;
        if (work->replacement.restoring) content = &work->replacement.original;
        proposed->lease.original = content->object;
        *size = content->original_size;
        if (controller->executor_native_owner)
            ready = ianus_registry_store_read_original_at(controller->executor_settings, controller->uid,
                &controller->store_workspace, content, original, IANUS_METADATA_ORIGINAL_LIMIT);
        else
        ready = ianus_registry_store_read_original(&controller->store, content, original,
                                                    IANUS_METADATA_ORIGINAL_LIMIT);
        if (ready) {
            (void)pthread_mutex_lock(&controller->lock);
            controller->awg_proposed = *proposed;
            (void)pthread_mutex_unlock(&controller->lock);
        }
    }
    (void)pthread_mutex_unlock(&controller->writer_lock);
    return ready;
}

static enum ianus_command_application close_proposed(struct controller *controller, struct awg_owner *proposed,
                                                    bool recorded, enum ianus_command_application application)
{
    bool closed = !recorded || retire_owner(controller, IANUS_AWG_PROPOSED, proposed);
    (void)pthread_mutex_lock(&controller->lock);
    controller->awg_proposed = closed ? (struct awg_owner){0} : *proposed;
    if (!closed) controller->runtime_unknown = true;
    (void)pthread_mutex_unlock(&controller->lock);
    release_content_capacity(controller);
    return closed ? application : IANUS_APPLICATION_UNKNOWN;
}

static void publish_awg_network_locked(struct controller *controller, const struct awg_permit *permit,
    const struct awg_owner *proposed)
{
    controller->dns_mode = IANUS_DNS_RUNTIME_GUARDED;
    controller->dns_application = IANUS_APPLICATION_CONFIRMED;
    controller->dns_stage = controller->network.dns.stage;
    controller->dns_pending = false;
    controller->network_intent_revision = permit->work->revision;
    controller->network_wan_revision = controller->wan_revision;
    controller->retained_wan_pending = false;
    controller->network_dns_revision = permit->dns_revision;
    controller->network_overrides_revision = permit->overrides_revision;
    const bool restored = permit->work->replacement.restoring;
    controller->effective_generation = restored ? permit->work->replacement.prior_generation : permit->desired_generation;
    controller->restored_for_generation = restored ? permit->desired_generation : 0u;
    controller->restored_lease = restored ? proposed->lease.number : 0u;
    controller->network_proof_until = permit->proof_until;
    if (controller->global_direct) {
        uint64_t now;
        if (monotonic_ms(&now)) {
            controller->fallback.returned_ms = now;
            controller->fallback.profile = proposed->profile.id;
        }
        controller->fallback.next_pass_ms = 0u;
    }
    controller->global_direct = false;
    controller->wan_direct_recovery = false;
    controller->wan_rebuild_pending = false;
    if (starts_from_fallback(permit->work->kind)) controller->application = IANUS_APPLICATION_CONFIRMED;
    if (permit->work->kind == AWG_RECOVER) {
        controller->recovery_status.phase = RECOVERY_SETTLED;
        controller->recovery_status.outcome = IANUS_APPLICATION_CONFIRMED;
        controller->application = IANUS_APPLICATION_CONFIRMED;
    }
}

static enum ianus_command_application promote_awg_locked(struct controller *controller, struct awg_permit *permit,
    struct awg_owner *proposed)
{
    struct awg_owner previous = controller->awg_live;
    if (previous.present && !ianus_awg_lease_defer_live(controller->run, &previous.lease)) {
        controller->runtime_unknown = true;
        release_awg_permit(permit);
        return IANUS_APPLICATION_UNKNOWN;
    }
    controller->awg_retiring = previous;
    if (!ianus_awg_lease_promote(controller->run, &proposed->lease)) {
        controller->awg_proposed = *proposed;
        controller->awg_live = (struct awg_owner){0};
        controller->runtime_unknown = true;
        release_awg_permit(permit);
        return IANUS_APPLICATION_UNKNOWN;
    }
    proposed->confirmed = true;
    controller->awg_live = *proposed;
    controller->awg_proposed = (struct awg_owner){0};
    publish_awg_network_locked(controller, permit, proposed);
    release_awg_permit(permit);

    bool retired = retire_owner(controller, IANUS_AWG_RETIRING, &previous);
    (void)pthread_mutex_lock(&controller->lock);
    controller->awg_retiring = previous;
    if (!retired) controller->runtime_unknown = true;
    (void)pthread_mutex_unlock(&controller->lock);
    release_content_capacity(controller);
    return retired ? IANUS_APPLICATION_CONFIRMED : IANUS_APPLICATION_UNKNOWN;
}


static bool claim_network_abandon(void *context)
{
    struct awg_permit *permit = context;
    (void)pthread_mutex_lock(&permit->controller->writer_lock);
    (void)pthread_mutex_lock(&permit->controller->lock);
    /* A revoked attempt can abandon only its retained pre-DNS IP effects. */
    return true;
}

static enum ianus_command_application retain_network(struct controller *controller, const struct awg_owner *proposed)
{
    (void)pthread_mutex_lock(&controller->lock);
    controller->awg_proposed = *proposed;
    controller->runtime_unknown = true;
    controller->dns_application = IANUS_APPLICATION_UNKNOWN;
    (void)pthread_mutex_unlock(&controller->lock);
    return IANUS_APPLICATION_UNKNOWN;
}

struct network_publish {
    struct awg_permit *permit;
    struct awg_owner *proposed;
    char *scratch;
    uint64_t deadline;
    bool recovering;
    bool retained;
    enum ianus_command_application result;
};

static uint64_t network_health_valid_until(const struct ianus_awg_health *health)
{
    /* Keep the last admitted proof through one due round and its bounded
     * readback. A missing round cannot advance either bound. */
    const uint64_t grace = IANUS_AWG_HEALTH_TIMEOUT_MS + IANUS_AWG_HEALTH_CLEANUP_MS + HEALTH_READBACK_MS;
    const uint64_t round = health->next_ms + grace;
    const uint64_t handshake = health->handshake_ms + IANUS_AWG_HEALTH_HANDSHAKE_MS;
    const uint64_t fresh_until = round < handshake ? round : handshake;
    if (!health->failure_since_ms) return fresh_until;
    const uint64_t failure_cutoff = health->failure_since_ms + IANUS_AWG_HEALTH_FAILURE_MS;
    return failure_cutoff < fresh_until ? failure_cutoff : fresh_until;
}

static bool observe_applied_policy(struct controller *controller,
    const struct ianus_dns_runtime_policy *policy, char *scratch, uint64_t deadline)
{
    struct ianus_network_activation *network = &controller->network;
    return ianus_ipv4_nft_owner_observe(&network->nft, &network->ip.plan, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT,
            deadline) == IANUS_IPV4_NFT_ACQUIRED &&
        ianus_dns_runtime_observe(&network->dns, network->dns_instance, policy, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT,
            deadline) == IANUS_DNS_RUNTIME_APPLIED &&
        ianus_native_verify_ru(&controller->activation_reader, deadline) == IANUS_IPV4_INPUT_CONFIRMED;
}

static bool observe_applied_network(struct controller *controller,
    const struct ianus_dns_runtime_policy *policy, char *scratch, uint64_t deadline)
{
    return ianus_ipv4_runtime_observe_ip(&controller->network.ip.plan, deadline) ==
        IANUS_IPV4_RUNTIME_CENSUS_EXACT && observe_applied_policy(controller, policy, scratch, deadline);
}

static bool held_awg_permit(void *context)
{
    return awg_is_current(context);
}

static void keep_awg_permit(void *context)
{
    (void)context;
}

static bool exact_awg_record(const struct ianus_awg_lease *left, const struct ianus_awg_lease *right)
{
    return left->number == right->number && same_profile(left->original, right->original) &&
        left->namespace_device == right->namespace_device && left->namespace_inode == right->namespace_inode;
}

static void retain_live_awg_locked(struct controller *controller, const struct awg_owner *proposed)
{
    controller->awg_live = *proposed;
    controller->awg_live.confirmed = false;
    controller->awg_proposed = (struct awg_owner){0};
}

/* A failed directory sync can follow a successful rename.  Read both slots
 * before assigning cleanup custody, and keep the guard for every failure. */
static bool record_recovery_awg_locked(struct controller *controller, const struct awg_owner *proposed)
{
    if (controller->awg_live.present || controller->awg_retiring.present) {
        controller->orphaned_network = true;
        controller->awg_proposed = *proposed;
        return false;
    }
    if (ianus_awg_lease_promote(controller->run, &proposed->lease)) {
        retain_live_awg_locked(controller, proposed);
        return true;
    }
    struct ianus_awg_lease live, pending;
    const enum ianus_awg_record live_result = ianus_awg_lease_read(controller->run, IANUS_AWG_LIVE, &live);
    const enum ianus_awg_record pending_result = ianus_awg_lease_read(controller->run, IANUS_AWG_PROPOSED, &pending);
    if (pending_result == IANUS_AWG_RECORD_ABSENT && live_result == IANUS_AWG_RECORD_HELD &&
        exact_awg_record(&live, &proposed->lease)) {
        retain_live_awg_locked(controller, proposed);
    } else {
        controller->awg_proposed = *proposed;
        if (live_result != IANUS_AWG_RECORD_ABSENT || pending_result != IANUS_AWG_RECORD_HELD ||
            !exact_awg_record(&pending, &proposed->lease))
            controller->orphaned_network = true;
    }
    return false;
}

static bool network_publication_current(const struct network_publish *publish, uint64_t *now)
{
    return monotonic_ms(now) && *now < publish->deadline && *now < publish->permit->proof_until &&
        ianus_awg_health_status(&publish->permit->controller->network.health, *now).working;
}

static bool publish_network(void *context)
{
    struct network_publish *publish = context;
    struct controller *controller = publish->permit->controller;
    if (!claim_awg_permit(publish->permit)) return false;
    uint64_t now;
    if (!network_publication_current(publish, &now)) {
        release_awg_permit(publish->permit);
        return false;
    }
    if (!publish->recovering) {
        publish->result = promote_awg_locked(controller, publish->permit, publish->proposed);
        return publish->result == IANUS_APPLICATION_CONFIRMED;
    }

    /* FW4 and the current intent remain locked across the custody move,
     * verified guard withdrawal and publication. */
    publish->retained = true;
    if (record_recovery_awg_locked(controller, publish->proposed) && network_publication_current(publish, &now)) {
        uint64_t cutoff = now + 1500u;
        if (cutoff > publish->deadline) cutoff = publish->deadline;
        if (cutoff > publish->permit->proof_until) cutoff = publish->permit->proof_until;
        if (ianus_ipv4_nft_recovery_retire(&controller->recovery.guard, &controller->recovery.plan,
                publish->scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, cutoff, held_awg_permit,
                publish->permit, keep_awg_permit) == IANUS_IPV4_NFT_RETIRED &&
            network_publication_current(publish, &now)) {
            controller->awg_live.confirmed = true;
            publish_awg_network_locked(controller, publish->permit, &controller->awg_live);
            publish->result = IANUS_APPLICATION_CONFIRMED;
        }
    }
    if (publish->result != IANUS_APPLICATION_CONFIRMED) {
        controller->runtime_unknown = true;
        controller->dns_application = IANUS_APPLICATION_UNKNOWN;
    }
    release_awg_permit(publish->permit);
    if (publish->result == IANUS_APPLICATION_CONFIRMED) release_content_capacity(controller);
    return publish->result == IANUS_APPLICATION_CONFIRMED;
}

static bool recovery_candidate_dns(struct controller *controller, struct awg_permit *permit,
    const struct ianus_awg_network_vnext *fields, struct ianus_dns_runtime_policy *policy,
    char *scratch, uint64_t deadline)
{
    if (ianus_ipv4_nft_recovery_observe(&controller->recovery.guard, &controller->recovery.plan,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) != IANUS_IPV4_NFT_ACQUIRED ||
        ianus_dns_runtime_observe(&controller->dns_runtime, "ianus", policy, scratch,
            IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) != IANUS_DNS_RUNTIME_APPLIED) return false;
    const size_t size = strlen(fields->endpoint_name);
    const struct ianus_registry_dns_suffix *former = &policy->endpoints[0];
    if ((!size && !policy->endpoint_count) || (size && policy->endpoint_count == 1u &&
        size == former->length && memcmp(former->bytes, fields->endpoint_name, size) == 0)) return true;

    policy->endpoint_count = size ? 1u : 0u;
    policy->endpoints[0] = (struct ianus_registry_dns_suffix){ .length = (uint8_t)size };
    memcpy(policy->endpoints[0].bytes, fields->endpoint_name, size);
    if (ianus_dns_runtime_restart(&controller->dns_runtime, "ianus", policy, scratch,
            IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_awg_permit, permit, release_awg_permit) !=
            IANUS_DNS_RUNTIME_APPLIED) return false;
    controller->recovery.dns = *policy;
    controller->recovery.dns.wan_suffixes = NULL;
    return true;
}

static size_t health_targets(const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_ipv4_runtime_target targets[IANUS_AWG_HEALTH_ENDPOINTS]);

struct awg_diagnosis {
    enum ianus_awg_event_stage stage;
    enum ianus_awg_event_reason reason;
    struct ianus_awg_profile_ref ntp_retry_profile;
};

static void note_awg_failure(struct awg_diagnosis *diagnosis, enum ianus_awg_event_stage stage,
    enum ianus_awg_event_reason reason)
{
    if (diagnosis->reason == IANUS_AWG_EVENT_REASON_NONE ||
        diagnosis->reason == IANUS_AWG_EVENT_REASON_UNCONFIRMED) {
        diagnosis->stage = stage;
        diagnosis->reason = reason;
    }
}

static enum ianus_command_application awg_failure(struct awg_diagnosis *diagnosis,
    enum ianus_command_application result, enum ianus_awg_event_stage stage, enum ianus_awg_event_reason reason)
{
    note_awg_failure(diagnosis, stage, reason);
    return result;
}

static enum ianus_awg_event_reason native_awg_failure(enum ianus_awg_runtime_result result)
{
    if (result == IANUS_AWG_RUNTIME_TIMEOUT) return IANUS_AWG_EVENT_REASON_DEADLINE;
    if (result == IANUS_AWG_RUNTIME_REFUSED) return IANUS_AWG_EVENT_REASON_NATIVE_REFUSED;
    return IANUS_AWG_EVENT_REASON_UNCONFIRMED;
}

static void note_network_activation_failure(struct awg_diagnosis *diagnosis,
    const struct ianus_network_activation *network, enum ianus_network_activation_result result,
    uint64_t baseline_marker)
{
    enum ianus_awg_event_stage stage = IANUS_AWG_EVENT_STAGE_PREREQUISITES;
    enum ianus_awg_event_reason reason = IANUS_AWG_EVENT_REASON_UNCONFIRMED;
    switch (network->stage) {
    case IANUS_NETWORK_STAGE_PREPARE_OUTER:
        stage = IANUS_AWG_EVENT_STAGE_OUTER;
        reason = IANUS_AWG_EVENT_REASON_ROUTING_REFUSED;
        break;
    case IANUS_NETWORK_STAGE_RAISE_AWG:
        stage = IANUS_AWG_EVENT_STAGE_NATIVE;
        reason = IANUS_AWG_EVENT_REASON_NATIVE_REFUSED;
        break;
    case IANUS_NETWORK_STAGE_PREPARE_IP:
        stage = IANUS_AWG_EVENT_STAGE_POLICY;
        reason = IANUS_AWG_EVENT_REASON_ROUTING_REFUSED;
        break;
    case IANUS_NETWORK_STAGE_HEALTH:
        if (network->round.handshake_sample_ms && (!network->round.handshake_marker ||
                network->round.handshake_marker == baseline_marker)) {
            stage = IANUS_AWG_EVENT_STAGE_HANDSHAKE;
            reason = IANUS_AWG_EVENT_REASON_HANDSHAKE_UNCONFIRMED;
        } else {
            stage = IANUS_AWG_EVENT_STAGE_HEALTH;
            reason = IANUS_AWG_EVENT_REASON_HEALTH_UNCONFIRMED;
        }
        break;
    case IANUS_NETWORK_STAGE_GUARDED_DNS:
        stage = IANUS_AWG_EVENT_STAGE_DNS;
        reason = IANUS_AWG_EVENT_REASON_DNS_REFUSED;
        break;
    case IANUS_NETWORK_STAGE_COMMIT_NFT:
    case IANUS_NETWORK_STAGE_ACQUIRE_NFT:
        stage = IANUS_AWG_EVENT_STAGE_POLICY;
        reason = IANUS_AWG_EVENT_REASON_POLICY_REFUSED;
        break;
    case IANUS_NETWORK_STAGE_NONE:
    case IANUS_NETWORK_STAGE_ACTIVE:
    case IANUS_NETWORK_STAGE_OFF_DNS:
    case IANUS_NETWORK_STAGE_RETIRE_NFT:
    case IANUS_NETWORK_STAGE_RETIRE_IP:
    case IANUS_NETWORK_STAGE_IP_RETIRED:
        break;
    }
    if (result == IANUS_NETWORK_ACTIVATION_TIMEOUT) reason = IANUS_AWG_EVENT_REASON_DEADLINE;
    else if (result != IANUS_NETWORK_ACTIVATION_REFUSED && result != IANUS_NETWORK_ACTIVATION_HEALTH_UNCONFIRMED &&
             reason != IANUS_AWG_EVENT_REASON_HANDSHAKE_UNCONFIRMED &&
             reason != IANUS_AWG_EVENT_REASON_HEALTH_UNCONFIRMED)
        reason = IANUS_AWG_EVENT_REASON_UNCONFIRMED;
    note_awg_failure(diagnosis, stage, reason);
}

static enum ianus_command_application activate_network(struct controller *controller, struct awg_permit *permit,
    const struct ianus_awg_attempt *attempt, struct awg_owner *proposed,
    const struct ianus_awg_network_vnext *fields, const uint8_t *projected, size_t projected_size,
    uint64_t deadline, struct awg_diagnosis *diagnosis)
{
    struct ianus_wan_observer_vnext *reader = &controller->activation_reader;
    struct ianus_registry_state *snapshot = malloc(sizeof(*snapshot));
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    const bool checking = observes_candidates(permit->work->kind) || permit->protected_manual;
    bool publication_retained = false;
    enum ianus_command_application result = checking ?
        IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_REFUSED;
    if (!snapshot || !scratch) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            IANUS_AWG_EVENT_REASON_RESOURCE_UNAVAILABLE);
        goto done;
    }
    if (!claim_awg_permit(permit)) {
        if (starts_from_fallback(permit->work->kind)) result = IANUS_APPLICATION_SUPERSEDED;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        goto done;
    }
    const struct ianus_wan_readback_vnext wan = controller->wan_readback;
    const bool direct = direct_dns_current(controller);
    const bool recovering = recovery_dns_current(controller, permit->work);
    const uint32_t listener = controller->dns_listener;
    *snapshot = controller->states[controller->current];
    permit->dns_revision = snapshot->dns.revision;
    permit->overrides_revision = snapshot->overrides.revision;
    permit->desired_generation = snapshot->metadata.generation;
    permit->network_policy = true;
    release_awg_permit(permit);
    if ((!direct && !recovering) || !listener) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_DNS, IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
        goto done;
    }

    struct ianus_wan_readback_vnext lan;
    struct ianus_wan_readback_vnext observed_wan;
    ianus_wan_observer_vnext_read(reader, deadline, &observed_wan);
    if (!same_wan_dns_view(&wan, &observed_wan)) {
        if (starts_from_fallback(permit->work->kind) &&
            observed_wan.sample == IANUS_WAN_SAMPLE_UP && same_wan_path(&wan, &observed_wan))
            result = IANUS_APPLICATION_SUPERSEDED;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            observed_wan.sample == IANUS_WAN_SAMPLE_UP ? IANUS_AWG_EVENT_REASON_WAN_CHANGED :
                IANUS_AWG_EVENT_REASON_WAN_UNAVAILABLE);
        goto done;
    }
    if (!ianus_lan_observer_vnext_read(reader, deadline, &lan) || lan.source_address != listener) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        goto done;
    }
    if (ianus_native_verify_ru(reader, deadline) != IANUS_IPV4_INPUT_CONFIRMED) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_POLICY, IANUS_AWG_EVENT_REASON_POLICY_REFUSED);
        goto done;
    }
    const struct ianus_dns_runtime_policy direct_policy = direct_dns_policy(&wan, listener);
    struct ianus_dns_runtime_policy recovery_policy = controller->recovery.dns;
    recovery_policy.wan_suffixes = &snapshot->dns;
    if (recovering && !recovery_candidate_dns(controller, permit, fields, &recovery_policy, scratch, deadline)) {
        result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_DNS, IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
        goto done;
    }
    if (direct && ianus_dns_runtime_observe(&controller->dns_runtime, "ianus", &direct_policy,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) != IANUS_DNS_RUNTIME_APPLIED) {
        (void)pthread_mutex_lock(&controller->lock);
        if (controller->dns_wan_revision == controller->wan_revision && !controller->dns_pending)
            controller->dns_application = IANUS_APPLICATION_UNKNOWN;
        (void)pthread_mutex_unlock(&controller->lock);
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_DNS, IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
        goto done;
    }
    const enum ianus_awg_runtime_result configured = ianus_awg_runtime_apply_guarded(projected, projected_size,
        proposed->lease.number, deadline, &proposed->instance, claim_awg_permit, permit, release_awg_permit);
    (void)pthread_mutex_lock(&controller->lock);
    if (same_work(controller, permit->work)) controller->apply_stage = proposed->instance.stage;
    (void)pthread_mutex_unlock(&controller->lock);
    if (configured != IANUS_AWG_RUNTIME_APPLIED) {
        if (checking || configured == IANUS_AWG_RUNTIME_UNKNOWN) result = IANUS_APPLICATION_UNKNOWN;
        else if (configured == IANUS_AWG_RUNTIME_TIMEOUT) result = IANUS_APPLICATION_TIMEOUT;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_NATIVE, native_awg_failure(configured));
        goto done;
    }
    struct ianus_ipv4_runtime_request native = {
        .namespace_device = proposed->instance.namespace_device,
        .namespace_inode = proposed->instance.namespace_inode,
        .generation = attempt->intent_revision,
        .mode = IANUS_IPV4_MODE_SPLIT,
        .lan = { .ifindex = lan.ifindex, .source = listener, .prefix = lan.source_prefix },
        .wan = wan,
        .awg_source = fields->addresses[0].address,
        .overrides = &snapshot->overrides,
        .ru_confirmed = true,
    };
    memcpy(native.lan.name, lan.device, sizeof(native.lan.name));
    struct ianus_network_activation_request activation = {
        .endpoints = {
            { .port = 443u, .hostname = "checkip.amazonaws.com", .path = "/" },
            { .port = 443u, .hostname = "api.ipify.org", .path = "/?format=json" },
        },
        .dns_instance = "ianus",
        .raise_awg = ianus_awg_runtime_raise_ipv4,
        .direct_confirmed = direct,
        .recovery_confirmed = recovering,
        .require_known_failure = checking,
    };
    for (size_t i = 0; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        struct ianus_awg_health_endpoint *endpoint = &activation.endpoints[i];
        if (recovering) {
            endpoint->address = controller->recovery.endpoints[i].address;
        } else {
            const uint64_t resolve_deadline = deadline_after(IANUS_AWG_HEALTH_TIMEOUT_MS);
            (void)ianus_native_resolve_ipv4(reader, endpoint->hostname, 0u,
                resolve_deadline < deadline ? resolve_deadline : deadline, &endpoint->address);
        }
    }
    native.health_count = health_targets(activation.endpoints, native.health);
    if (!native.health_count) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_HEALTH, IANUS_AWG_EVENT_REASON_HEALTH_UNCONFIRMED);
        goto done;
    }
    if (ianus_awg_runtime_endpoint_ipv4(&proposed->instance, deadline, &native.endpoint.address,
            &native.endpoint.port) != IANUS_AWG_RUNTIME_APPLIED ||
        native.endpoint.port != fields->endpoint_port ||
        (fields->endpoint_ipv4 && fields->endpoint_ipv4 != native.endpoint.address)) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_NATIVE, IANUS_AWG_EVENT_REASON_ENDPOINT_UNAVAILABLE);
        goto done;
    }
    const enum ianus_awg_runtime_result prepared = ianus_awg_runtime_prepare_ipv4(&proposed->instance,
        fields, IANUS_IPV4_RUNTIME_MARK_OUTER, deadline, claim_awg_permit, permit, release_awg_permit);
    if (prepared != IANUS_AWG_RUNTIME_APPLIED) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_NATIVE, native_awg_failure(prepared));
        goto done;
    }
    if (ianus_awg_runtime_handshake(&proposed->instance, deadline, &activation.baseline_marker) !=
            IANUS_AWG_RUNTIME_APPLIED) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_HANDSHAKE, IANUS_AWG_EVENT_REASON_HANDSHAKE_UNCONFIRMED);
        goto done;
    }

    native.awg = proposed->instance;
    struct ianus_dns_runtime_policy guarded = {
        .mode = IANUS_DNS_RUNTIME_GUARDED,
        .wan_suffixes = &snapshot->dns,
        .profile = { .count = fields->dns_count },
        .wan = { .count = wan.dns_count },
        .awg_device = proposed->instance.name,
        .wan_device = wan.device,
        .awg_source = native.awg_source,
        .wan_source = wan.source_address,
        .local_listener = listener,
    };
    memcpy(guarded.profile.addresses, fields->dns, sizeof(fields->dns));
    memcpy(guarded.wan.addresses, wan.dns, sizeof(wan.dns));
    if (fields->endpoint_name[0]) {
        const size_t length = strlen(fields->endpoint_name);
        guarded.endpoint_count = 1u;
        guarded.endpoints[0].length = (uint8_t)length;
        memcpy(guarded.endpoints[0].bytes, fields->endpoint_name, length);
    }
    size_t length;
    struct ianus_ipv4_runtime_plan plan;
    if (!ianus_dns_runtime_render(&guarded, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, &length, &native.dns)) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_DNS, IANUS_AWG_EVENT_REASON_DNS_REFUSED);
        goto done;
    }
    if (!ianus_ipv4_runtime_plan(&native, &plan)) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_POLICY, IANUS_AWG_EVENT_REASON_ROUTING_REFUSED);
        goto done;
    }
    if (ianus_fw4_lease_prepare(&controller->forwarding, &native, deadline) != IANUS_FW4_LEASE_EMPTY) {
        if (!ianus_fw4_lease_reap(&controller->forwarding)) result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_GUARD, IANUS_AWG_EVENT_REASON_GUARD_REFUSED);
        goto done;
    }
    activation.plan = &plan;
    activation.guarded_dns = &guarded;
    activation.binding = (struct ianus_awg_health_binding){
        .evidence = { .attempt = *attempt, .native_instance = proposed->lease.number },
        .owner = proposed->instance,
    };
    activation.firewall_confirmed = true;
    if (!claim_awg_permit(permit)) {
        result = IANUS_APPLICATION_SUPERSEDED;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES, IANUS_AWG_EVENT_REASON_STALE);
        goto done;
    }
    release_awg_permit(permit);
    const bool could_start = !controller->network.started;
    const enum ianus_network_activation_result active = ianus_network_activation_start(&controller->network,
        &activation, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_activation_permit,
        permit, release_awg_permit);
    if (active != IANUS_NETWORK_ACTIVATION_ACTIVE) {
        if (could_start && active == IANUS_NETWORK_ACTIVATION_HEALTH_UNCONFIRMED &&
            !diagnosis->ntp_retry_profile.revision)
            diagnosis->ntp_retry_profile = attempt->profile;
        if (could_start && controller->network.started)
            note_network_activation_failure(diagnosis, &controller->network, active, activation.baseline_marker);
        else
            note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        (void)pthread_mutex_lock(&controller->lock);
        const bool superseded = starts_from_fallback(permit->work->kind) && !same_work(controller, permit->work);
        (void)pthread_mutex_unlock(&controller->lock);
        if (controller->network.started &&
            ianus_network_activation_abandon(&controller->network, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT,
                deadline_after(AWG_TIME_MS), claim_network_abandon, permit, release_awg_permit) !=
                    IANUS_NETWORK_ACTIVATION_IP_ABANDONED) result = IANUS_APPLICATION_UNKNOWN;
        else if (superseded) result = IANUS_APPLICATION_SUPERSEDED;
        else if (checking && active != IANUS_NETWORK_ACTIVATION_HEALTH_UNCONFIRMED)
            result = IANUS_APPLICATION_UNKNOWN;
        else result = active == IANUS_NETWORK_ACTIVATION_TIMEOUT ? IANUS_APPLICATION_TIMEOUT :
            IANUS_APPLICATION_REFUSED;
        goto done;
    }
    ianus_wan_observer_vnext_read(reader, deadline, &observed_wan);
    struct ianus_wan_readback_vnext current_lan;
    if (!same_wan_dns_view(&wan, &observed_wan)) {
        result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            observed_wan.sample == IANUS_WAN_SAMPLE_UP ? IANUS_AWG_EVENT_REASON_WAN_CHANGED :
                IANUS_AWG_EVENT_REASON_WAN_UNAVAILABLE);
        goto done;
    }
    if (!ianus_lan_observer_vnext_read(reader, deadline, &current_lan) || !same_wan_dns_view(&lan, &current_lan)) {
        result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PREREQUISITES, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        goto done;
    }
    const enum ianus_fw4_lease_result installed = ianus_fw4_lease_install(&controller->forwarding,
        deadline, claim_awg_permit, permit, release_awg_permit);
    if (installed != IANUS_FW4_LEASE_ACTIVE) {
        result = (!checking || (permit->protected_manual && recovering)) &&
            ianus_fw4_lease_observe(&controller->forwarding, deadline) == IANUS_FW4_LEASE_EMPTY &&
            stop_network(controller, permit->work, recovering ? &recovery_policy : NULL, false) ?
                IANUS_APPLICATION_REFUSED : IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_GUARD, IANUS_AWG_EVENT_REASON_GUARD_REFUSED);
        goto done;
    }
    if (!observe_applied_network(controller, &guarded, scratch, deadline)) {
        result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_POLICY, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        goto done;
    }
    uint64_t now;
    if (!monotonic_ms(&now) || now >= deadline ||
        !ianus_awg_health_status(&controller->network.health, now).working) {
        result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_HEALTH, IANUS_AWG_EVENT_REASON_HEALTH_UNCONFIRMED);
        goto done;
    }
    permit->proof_until = network_health_valid_until(&controller->network.health);
    if (now >= permit->proof_until) {
        result = IANUS_APPLICATION_UNKNOWN;
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_HEALTH, IANUS_AWG_EVENT_REASON_DEADLINE);
        goto done;
    }
    struct network_publish publication = { .permit = permit, .proposed = proposed, .scratch = scratch,
        .deadline = deadline, .recovering = recovering, .result = IANUS_APPLICATION_UNKNOWN };
    (void)ianus_fw4_lease_observe_then(&controller->forwarding, deadline, publish_network, &publication);
    result = publication.result;
    publication_retained = publication.retained;
    if (result == IANUS_APPLICATION_CONFIRMED) {
        if (recovering) controller->recovery = (struct awg_recovery){0};
        controller->guarded_dns = guarded;
        controller->guarded_dns.wan_suffixes = NULL;
        controller->guarded_suffixes = snapshot->dns;
        controller->guarded_dns.wan_device = controller->network.ip.plan.request.wan.device;
        controller->guarded_dns.awg_device = controller->network.awg.name;
        memcpy(controller->health_endpoints, activation.endpoints, sizeof(controller->health_endpoints));
    } else note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_POLICY, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
done:
    free(scratch);
    free(snapshot);
    if (result == IANUS_APPLICATION_UNKNOWN)
        return publication_retained ? result : retain_network(controller, proposed);
    if (result == IANUS_APPLICATION_CONFIRMED) return result;
    result = close_proposed(controller, proposed, true, result);
    if (result != IANUS_APPLICATION_UNKNOWN) {
        if (permit->dns_cutover && controller->network.dns.stage <= IANUS_DNS_STAGE_DISPATCH &&
            !controller->network.dns.unresolved_effect && !controller->network.dns.pending_child) {
            (void)pthread_mutex_lock(&controller->lock);
            if (!controller->dns_pending && controller->dns_wan_revision == controller->wan_revision &&
                wan_dns_available(controller))
                controller->dns_application = IANUS_APPLICATION_CONFIRMED;
            (void)pthread_mutex_unlock(&controller->lock);
        }
        controller->network = (struct ianus_network_activation){0};
        controller->forwarding = (struct ianus_fw4_lease){0};
    }
    return result;
}

static enum ianus_command_application apply_awg(struct controller *controller, const struct awg_work *work,
    const struct ianus_awg_attempt *attempt, uint8_t *original, uint8_t *native, struct awg_diagnosis *diagnosis)
{
    const struct ianus_awg_profile_ref profile = attempt->profile;
    struct awg_owner proposed = { .present = true, .profile = profile };
    struct awg_permit permit = { .controller = controller, .work = work, .profile = profile };
    bool checking = observes_candidates(work->kind);
    (void)pthread_mutex_lock(&controller->lock);
    const bool can_start = (direct_dns_current(controller) &&
        (!starts_from_fallback(work->kind) || fallback_direct_current(controller))) ||
        recovery_dns_current(controller, work);
    const bool wan_ready = controller->wan.phase == IANUS_WAN_PHASE_UP &&
        controller->wan_readback.sample == IANUS_WAN_SAMPLE_UP;
    permit.protected_manual = is_profile_switch(work->kind) && controller->recovery.manual_revision == work->revision;
    checking = checking || permit.protected_manual;
    (void)pthread_mutex_unlock(&controller->lock);
    if (!can_start)
        return awg_failure(diagnosis, checking ? IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_REFUSED,
            wan_ready ? IANUS_AWG_EVENT_STAGE_DNS : IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            wan_ready ? IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED : IANUS_AWG_EVENT_REASON_WAN_UNAVAILABLE);
    if (getrandom(&proposed.lease.number, sizeof(proposed.lease.number), 0) != (ssize_t)sizeof(proposed.lease.number) ||
        proposed.lease.number == 0u || !ianus_awg_runtime_reserve(proposed.lease.number, &proposed.instance))
        return awg_failure(diagnosis, checking ? IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_REFUSED,
            IANUS_AWG_EVENT_STAGE_NATIVE, IANUS_AWG_EVENT_REASON_NATIVE_REFUSED);
    proposed.lease.namespace_device = proposed.instance.namespace_device;
    proposed.lease.namespace_inode = proposed.instance.namespace_inode;
    size_t original_size = 0u, native_size = 0u;
    if (!load_awg_original(controller, work, &proposed, original, &original_size))
        return awg_failure(diagnosis, checking ? IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_REFUSED,
            IANUS_AWG_EVENT_STAGE_PROFILE, IANUS_AWG_EVENT_REASON_PROFILE_UNAVAILABLE);
    if (ianus_awg_profile_prepare(original, original_size, native, IANUS_METADATA_ORIGINAL_LIMIT, &native_size) !=
        IANUS_AWG_PROFILE_OK) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PROFILE, IANUS_AWG_EVENT_REASON_PROFILE_INVALID);
        return close_proposed(controller, &proposed, false, IANUS_APPLICATION_REFUSED);
    }
    struct ianus_awg_network_vnext fields;
    if (!ianus_awg_network_vnext_parse(original, original_size, &fields) || !fields.address_count ||
        !fields.endpoint_port || fields.endpoint_ipv6) {
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PROFILE, IANUS_AWG_EVENT_REASON_PROFILE_INVALID);
        return close_proposed(controller, &proposed, false, IANUS_APPLICATION_REFUSED);
    }
    if (!ianus_awg_lease_create(controller->run, &proposed.lease)) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->runtime_unknown = true;
        (void)pthread_mutex_unlock(&controller->lock);
        return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_NATIVE,
            IANUS_AWG_EVENT_REASON_UNCONFIRMED);
    }
    return activate_network(controller, &permit, attempt, &proposed, &fields,
        native, native_size, deadline_after(ACTIVATION_TIME_MS), diagnosis);
}

static bool read_health_dependencies(struct controller *controller,
    const struct ianus_dns_runtime_policy *guarded, char *scratch, uint64_t deadline);

static bool manual_source_current(const struct controller *controller, const struct awg_work *work, uint64_t lease)
{
    const struct ianus_registry_state *state = &controller->states[controller->current];
    const struct ianus_awg_health_binding *binding = &controller->network.health.current.binding;
    const bool replacement = work->kind == AWG_REPLACEMENT && work->replacement.prior_lease;
    const bool effective = replacement ? work->replacement.prior_lease == lease &&
        controller->effective_generation == work->replacement.prior_generation &&
        same_profile(work->replacement.original.object, controller->awg_live.lease.original) :
        effective_scope_current(controller, state->metadata.generation);
    return effective && !controller->wan_retirement_pending && !controller->dns_pending &&
        controller->dns_application == IANUS_APPLICATION_CONFIRMED &&
        controller->dns_mode == IANUS_DNS_RUNTIME_GUARDED && wan_dns_available(controller) &&
        controller->network.result == IANUS_NETWORK_ACTIVATION_ACTIVE && controller->awg_live.confirmed &&
        controller->awg_live.lease.number == lease && binding->evidence.native_instance == lease &&
        binding->owner.ifindex == controller->awg_live.instance.ifindex &&
        controller->network_wan_revision == controller->wan_revision &&
        controller->network_dns_revision == state->dns.revision &&
        controller->network_overrides_revision == state->overrides.revision;
}

static enum ianus_command_application prepare_awg_recovery(struct controller *controller,
    const struct awg_work *work, bool manual)
{
    struct awg_recovery *recovery = &controller->recovery;
    struct ianus_registry_dns *suffixes = malloc(sizeof(*suffixes));
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    struct awg_permit permit = { .controller = controller, .work = work, .profile = work->preferred };
    enum ianus_command_application result = IANUS_APPLICATION_UNKNOWN;
    if (!suffixes || !scratch || !claim_awg_permit(&permit)) goto done;
    const struct ianus_registry_state *state = &controller->states[controller->current];
    const uint64_t lease = controller->awg_live.lease.number;
    const bool current = !recovery->guard.insert_dispatched &&
        (manual ? manual_source_current(controller, work, lease) :
            controller->network.health.unusable && controller->awg_live.confirmed &&
            lease == controller->working_selection.working.native_instance);
    *suffixes = state->dns;
    if (manual) {
        permit.source_lease = lease;
        permit.network_policy = true;
        permit.desired_generation = state->metadata.generation;
        permit.dns_revision = state->dns.revision;
        permit.overrides_revision = state->overrides.revision;
    }
    release_awg_permit(&permit);
    if (!current) goto done;

    const uint64_t deadline = deadline_after(ACTIVATION_TIME_MS);
    struct ianus_dns_runtime_policy guarded = controller->guarded_dns;
    guarded.wan_suffixes = suffixes;
    if (!read_health_dependencies(controller, &guarded, scratch, deadline) ||
        ianus_fw4_lease_observe(&controller->forwarding, deadline) != IANUS_FW4_LEASE_ACTIVE) goto done;
    recovery->plan = controller->network.ip.plan;
    recovery->plan.request.overrides = &recovery->plan.overrides;
    if (manual) {
        recovery->manual_revision = work->revision;
        recovery->manual_generation = permit.desired_generation;
    }
    if (ianus_ipv4_nft_recovery_install(&recovery->guard, &recovery->plan, scratch,
            IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_awg_permit, &permit, release_awg_permit) !=
            IANUS_IPV4_NFT_ACQUIRED) {
        /* No dispatch and a new exact readback can preserve the old policy. */
        if (manual && !recovery->guard.insert_dispatched &&
            ianus_ipv4_nft_recovery_absence(&recovery->guard, recovery->plan.request.namespace_device,
                recovery->plan.request.namespace_inode, deadline) == IANUS_IPV4_NFT_RETIRED &&
            read_health_dependencies(controller, &guarded, scratch, deadline) &&
            ianus_fw4_lease_observe(&controller->forwarding, deadline) == IANUS_FW4_LEASE_ACTIVE &&
            claim_awg_permit(&permit)) {
            if (manual_source_current(controller, work, lease)) {
                controller->network_intent_revision = work->revision;
                controller->apply_stage = IANUS_AWG_STAGE_COMPLETE;
                *recovery = (struct awg_recovery){0};
                result = IANUS_APPLICATION_REFUSED;
            }
            release_awg_permit(&permit);
        }
        goto done;
    }

    memcpy(recovery->endpoints, controller->health_endpoints, sizeof(recovery->endpoints));
    recovery->dns = direct_dns_policy(&recovery->plan.request.wan, guarded.local_listener);
    recovery->dns.mode = IANUS_DNS_RUNTIME_RECOVERY;
    recovery->dns.endpoint_count = guarded.endpoint_count;
    memcpy(recovery->dns.endpoints, guarded.endpoints, sizeof(recovery->dns.endpoints));
    struct ianus_dns_runtime_policy limited = recovery->dns;
    limited.wan_suffixes = suffixes;
    if (stop_awg_with_dns(controller, work, &limited, false)) result = IANUS_APPLICATION_CONFIRMED;
done:
    free(scratch);
    free(suffixes);
    if (result == IANUS_APPLICATION_UNKNOWN) {
        (void)pthread_mutex_lock(&controller->lock);
        if (manual && !recovery->guard.insert_dispatched && !same_work(controller, work)) {
            recovery->manual_revision = 0u;
            recovery->manual_generation = 0u;
            result = IANUS_APPLICATION_SUPERSEDED;
        } else {
            controller->runtime_unknown = true;
        }
        (void)pthread_mutex_unlock(&controller->lock);
    }
    return result;
}

static void publish_fallback(struct controller *controller, uint64_t now, uint64_t next)
{
    const struct ianus_registry_state *state = &controller->states[controller->current];
    controller->fallback = (struct awg_fallback){ .intent_revision = controller->intent.revision,
        .generation = state->metadata.generation, .wan_revision = controller->wan_revision,
        .dns_revision = state->dns.revision, .overrides_revision = state->overrides.revision,
        .started_ms = now, .next_pass_ms = next };
    controller->global_direct = true;
}

enum recovery_finish { RECOVERY_FINISH_OFF, RECOVERY_FINISH_RETRY, RECOVERY_FINISH_MANUAL_FAILURE };

static bool finish_recovery_guard(struct controller *controller, const struct awg_work *work,
    enum recovery_finish finish)
{
    struct awg_recovery *recovery = &controller->recovery;
    const bool fallback = finish != RECOVERY_FINISH_OFF;
    if (!recovery->guard.insert_dispatched) return !fallback;
    if (!ianus_ipv4_nft_owner_reap(&recovery->guard) || !recovery->guard.acquired) return false;
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!scratch) return false;
    (void)pthread_mutex_lock(&controller->lock);
    struct network_stop_permit permit = { .controller = controller, .work = work,
        .intent_revision = work->revision, .wan_revision = controller->wan_revision, .require_wan = true };
    const struct ianus_wan_readback_vnext wan = controller->wan_readback;
    const bool dns_direct = controller->dns_mode == IANUS_DNS_RUNTIME_DIRECT &&
        controller->dns_application == IANUS_APPLICATION_CONFIRMED && !controller->dns_pending &&
        controller->dns_wan_revision == controller->wan_revision;
    (void)pthread_mutex_unlock(&controller->lock);
    bool retired = false;
    const uint64_t deadline = deadline_after(DNS_TIME_MS);
    const struct ianus_dns_runtime_policy direct = direct_dns_policy(&wan, recovery->dns.local_listener);
    struct ianus_wan_readback_vnext observed;
    ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &observed);
    struct ianus_ipv4_runtime_request request = recovery->plan.request;
    request.mode = IANUS_IPV4_MODE_NO_WORKING_PROFILE;
    struct ianus_ipv4_runtime_plan empty;
    if (!same_wan_dns_view(&wan, &recovery->plan.request.wan) || !same_wan_dns_view(&wan, &observed) ||
        !ianus_ipv4_runtime_plan(&request, &empty) ||
        ianus_ipv4_runtime_observe_ip(&empty, deadline) != IANUS_IPV4_RUNTIME_CENSUS_EMPTY) goto done;
    if (fallback) {
        if (ianus_ipv4_nft_recovery_observe(&recovery->guard, &recovery->plan, scratch,
                IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) != IANUS_IPV4_NFT_ACQUIRED ||
            !claim_network_stop(&permit)) goto done;
        controller->dns_application = IANUS_APPLICATION_UNKNOWN;
        release_network_stop(&permit);
        if (ianus_dns_runtime_restart(&controller->dns_runtime, "ianus", &direct, scratch,
                IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_network_stop, &permit, release_network_stop) !=
                IANUS_DNS_RUNTIME_APPLIED) goto done;
    } else if (!dns_direct || ianus_dns_runtime_observe(&controller->dns_runtime, "ianus", &direct,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) != IANUS_DNS_RUNTIME_APPLIED) {
        goto done;
    }
    if (ianus_ipv4_nft_recovery_retire(&recovery->guard, &recovery->plan, scratch,
            IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_network_stop, &permit, release_network_stop) !=
            IANUS_IPV4_NFT_RETIRED || !claim_network_stop(&permit)) goto done;
    if (fallback) {
        uint64_t now;
        if (!monotonic_ms(&now) ||
            (finish == RECOVERY_FINISH_RETRY && now > UINT64_MAX - GLOBAL_DIRECT_PASS_DELAY_MS)) {
            release_network_stop(&permit);
            goto done;
        }
        publish_fallback(controller, now, finish == RECOVERY_FINISH_RETRY ? now + GLOBAL_DIRECT_PASS_DELAY_MS : 0u);
    } else {
        controller->fallback.next_pass_ms = 0u;
    }
    *recovery = (struct awg_recovery){0};
    controller->global_direct = fallback;
    controller->dns_application = IANUS_APPLICATION_CONFIRMED;
    controller->dns_mode = IANUS_DNS_RUNTIME_DIRECT;
    controller->dns_stage = controller->dns_runtime.stage;
    controller->dns_wan_revision = permit.wan_revision;
    release_network_stop(&permit);
    retired = true;
done:
    free(scratch);
    return retired;
}

static bool observe_awg_absence(const struct controller *controller)
{
    struct ianus_awg_lease lease;
    if (ianus_awg_lease_read(controller->run, IANUS_AWG_PROPOSED, &lease) != IANUS_AWG_RECORD_ABSENT ||
        ianus_awg_lease_read(controller->run, IANUS_AWG_LIVE, &lease) != IANUS_AWG_RECORD_ABSENT ||
        ianus_awg_lease_read(controller->run, IANUS_AWG_RETIRING, &lease) != IANUS_AWG_RECORD_ABSENT) return false;
    struct if_nameindex *interfaces = if_nameindex();
    if (!interfaces) return false;
    bool links_clear = true;
    for (const struct if_nameindex *entry = interfaces; entry->if_index && entry->if_name; ++entry) {
        const char *name = entry->if_name;
        if (strlen(name) == 15u && name[0] == 'i' && name[1] == 'a' &&
            strspn(name + 2u, "0123456789abcdefghijklmnopqrstuv") == 13u) {
            links_clear = false;
            break;
        }
    }
    if_freenameindex(interfaces);
    return links_clear;
}

static bool observe_direct_policy_empty(struct controller *controller, uint64_t intent_revision,
    const struct ianus_wan_readback_vnext *wan, const struct ianus_wan_readback_vnext *lan, uint64_t deadline)
{
    struct ianus_awg_instance identity;
    if (!ianus_awg_runtime_reserve(1u, &identity)) return false;
    struct ianus_ipv4_runtime_request request = {
        .namespace_device = identity.namespace_device, .namespace_inode = identity.namespace_inode,
        .generation = intent_revision, .mode = IANUS_IPV4_MODE_NO_WORKING_PROFILE, .wan = *wan,
        .lan = { .ifindex = lan->ifindex, .source = lan->source_address, .prefix = lan->source_prefix },
    };
    memcpy(request.lan.name, lan->device, sizeof(request.lan.name));
    struct ianus_ipv4_runtime_plan empty;
    if (ianus_ipv4_runtime_plan(&request, &empty) &&
        ianus_ipv4_runtime_observe_ip(&empty, deadline) == IANUS_IPV4_RUNTIME_CENSUS_EMPTY &&
        ianus_ipv4_nft_active_absence(&controller->network.nft, identity.namespace_device,
            identity.namespace_inode, deadline) == IANUS_IPV4_NFT_RETIRED &&
        ianus_ipv4_nft_recovery_absence(&controller->recovery.guard, identity.namespace_device,
            identity.namespace_inode, deadline) == IANUS_IPV4_NFT_RETIRED &&
        ianus_fw4_lease_absence(&controller->forwarding, identity.namespace_device,
            identity.namespace_inode, deadline) == IANUS_FW4_LEASE_EMPTY) return true;
    (void)ianus_fw4_lease_reap(&controller->forwarding);
    (void)ianus_ipv4_nft_owner_reap(&controller->network.nft);
    (void)ianus_ipv4_nft_owner_reap(&controller->recovery.guard);
    return false;
}

static bool observe_boot_policy_empty(struct network_stop_permit *permit,
    const struct ianus_wan_readback_vnext *wan, const struct ianus_wan_readback_vnext *lan, uint64_t deadline)
{
    struct controller *controller = permit->controller;
    if (observe_direct_policy_empty(controller, permit->intent_revision, wan, lan, deadline)) return true;
    if (claim_network_stop(permit)) {
        controller->orphaned_network = true;
        controller->off_policy_unconfirmed = true;
        controller->runtime_unknown = true;
        release_network_stop(permit);
    }
    return false;
}

static bool empty_direct_custody(const struct controller *controller)
{
    return !controller->orphaned_network && !controller->network.started &&
        !controller->awg_live.present && !controller->awg_proposed.present && !controller->awg_retiring.present &&
        !controller->recovery.guard.insert_dispatched;
}

static bool ru_refusal_direct_allowed(const struct controller *controller)
{
    return controller->ru_dataset == IANUS_IPV4_INPUT_REFUSED &&
        controller->states[controller->current].metadata.vpn_enabled &&
        !controller->uncertain_publication && !controller->runtime_unknown &&
        !controller->wan_retirement_pending && empty_direct_custody(controller) &&
        (controller->wan.phase == IANUS_WAN_PHASE_UP ||
         (controller->wan_direct_recovery && controller->wan.phase == IANUS_WAN_PHASE_RECOVERING));
}

static bool ru_refusal_direct_current(const struct controller *controller)
{
    return !controller->awg_shutdown && ru_refusal_direct_allowed(controller) &&
        controller->wan.phase == IANUS_WAN_PHASE_UP && controller->intent.revision != 0u &&
        controller->dns_ru_refusal_revision == controller->intent.revision && direct_dns_current(controller);
}

/* A saved On may start in Direct once the new process has its own native
 * evidence of empty tunnel policy and working WAN DNS. */
static bool prepare_boot_direct(struct controller *controller, const struct awg_work *work)
{
    struct network_stop_permit permit = { .controller = controller, .work = work,
        .intent_revision = work->revision, .wan_revision = work->wan_revision };
    if (!claim_network_stop(&permit)) return false;
    const struct ianus_wan_readback_vnext wan = controller->wan_readback;
    const bool clean = direct_dns_available(&wan) && empty_direct_custody(controller);
    release_network_stop(&permit);
    if (!clean) return false;

    const uint64_t deadline = deadline_after(DNS_TIME_MS);
    struct ianus_wan_readback_vnext observed, lan;
    ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &observed);
    if (!same_wan_dns_view(&wan, &observed) ||
        !ianus_lan_observer_vnext_read(&controller->activation_reader, deadline, &lan) ||
        !observe_boot_policy_empty(&permit, &wan, &lan, deadline)) return false;
    const struct ianus_dns_runtime_policy direct = direct_dns_policy(&wan, lan.source_address);
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!scratch) return false;
    const enum ianus_dns_runtime_result dns = ianus_dns_runtime_restart(&controller->dns_runtime, "ianus",
        &direct, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_network_stop, &permit,
        release_network_stop);
    free(scratch);
    bool verified = false;
    if (dns == IANUS_DNS_RUNTIME_APPLIED) {
        struct ianus_wan_readback_vnext current_lan;
        ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &observed);
        verified = same_wan_dns_view(&wan, &observed) &&
            ianus_lan_observer_vnext_read(&controller->activation_reader, deadline, &current_lan) &&
            same_wan_dns_view(&lan, &current_lan) && observe_boot_policy_empty(&permit, &observed, &current_lan, deadline);
    }
    if (!claim_network_stop(&permit)) return false;
    uint64_t now;
    const bool confirmed = verified && monotonic_ms(&now) && now < deadline;
    controller->dns_application = confirmed ? IANUS_APPLICATION_CONFIRMED : IANUS_APPLICATION_UNKNOWN;
    controller->dns_stage = controller->dns_runtime.stage;
    if (confirmed) {
        controller->dns_mode = IANUS_DNS_RUNTIME_DIRECT;
        controller->dns_listener = direct.local_listener;
        controller->dns_wan_revision = work->wan_revision;
        controller->dns_pending = false;
        controller->boot_intent_revision = 0u;
        publish_fallback(controller, now, 0u);
    }
    release_network_stop(&permit);
    return confirmed;
}


static void record_working_selection(struct controller *controller, const struct awg_work *work,
    struct ianus_awg_selection *selection, const struct ianus_awg_attempt *attempt)
{
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    const struct ianus_registry_state *current = &controller->states[controller->current];
    const struct ianus_awg_evidence evidence = { *attempt, controller->awg_live.lease.number };
    const bool accepted = same_work(controller, work) && controller->awg_live.confirmed &&
        ianus_awg_selection_applied(selection, &current->metadata, &evidence) &&
        ianus_awg_selection_complete(selection, &current->metadata, &evidence, IANUS_AWG_CONFIRMED_WORKING);
    if (accepted) {
        controller->last_working = attempt->profile.id;
        controller->working_selection = *selection;
        controller->global_direct = false;
    }
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static bool awg_attempt_failed(enum ianus_command_application result)
{
    return result == IANUS_APPLICATION_REFUSED || result == IANUS_APPLICATION_TIMEOUT;
}

/* Requires the controller lock. A retry or Direct cutover needs the cleanup
 * proof from the failed attempt and the scope of the still-owned guard. */
static bool manual_cleanup_current(const struct controller *controller, const struct awg_work *work)
{
    return same_work(controller, work) && !controller->runtime_unknown &&
        !controller->awg_proposed.present && !controller->awg_retiring.present &&
        recovery_dns_current(controller, work);
}

static void record_restored_working(struct controller *controller, const struct awg_work *work,
    const struct ianus_awg_attempt *restore)
{
    (void)pthread_mutex_lock(&controller->lock);
    if (same_work(controller, work) && controller->awg_live.confirmed &&
        same_profile(controller->awg_live.profile.id, restore->profile.id) &&
        controller->awg_live.profile.revision == restore->profile.revision) {
        controller->last_working = restore->profile.id;
        controller->working_selection = (struct ianus_awg_selection) {
            .phase = IANUS_AWG_WORKING, .intent_revision = work->revision, .last_serial = restore->serial,
            .working = { *restore, controller->awg_live.lease.number }, .initialized = true,
            .order_revision = controller->states[controller->current].metadata.order_revision,
        };
    }
    (void)pthread_mutex_unlock(&controller->lock);
}

/* This only settles the runtime. The caller retains the result of the
 * selected profile's attempt separately from the result of compensation. */
static void finish_failed_connect(struct controller *controller, const struct awg_work *work,
    struct ianus_awg_profile_ref previous, uint8_t *buffers)
{
    (void)pthread_mutex_lock(&controller->lock);
    bool clean = manual_cleanup_current(controller, work);
    const struct ianus_metadata_profile *profile =
        find_profile(&controller->states[controller->current].metadata, previous.id);
    uint64_t serial = 0u;
    if (clean && !same_profile(previous.id, work->preferred.id) && profile &&
        profile->revision == previous.revision &&
        controller->awg_attempt_serial != UINT64_MAX)
        serial = ++controller->awg_attempt_serial;
    (void)pthread_mutex_unlock(&controller->lock);

    if (serial != 0u) {
        const struct ianus_awg_attempt restore = {
            .profile = previous, .intent_revision = work->revision, .serial = serial,
        };
        struct awg_diagnosis compensation = {0};
        const enum ianus_command_application restored = apply_awg(controller, work, &restore,
            buffers, buffers + IANUS_METADATA_ORIGINAL_LIMIT, &compensation);
        if (restored == IANUS_APPLICATION_CONFIRMED) {
            record_restored_working(controller, work, &restore);
            return;
        }
        (void)pthread_mutex_lock(&controller->lock);
        clean = awg_attempt_failed(restored) && manual_cleanup_current(controller, work);
        (void)pthread_mutex_unlock(&controller->lock);
    }
    if (clean && finish_recovery_guard(controller, work, RECOVERY_FINISH_MANUAL_FAILURE)) return;

    (void)pthread_mutex_lock(&controller->lock);
    if (same_work(controller, work)) controller->runtime_unknown = true;
    (void)pthread_mutex_unlock(&controller->lock);
}

static enum ianus_command_application run_guarded_policy(struct controller *controller, const struct awg_work *work);

static bool verify_executor_direct(struct controller *controller, const struct awg_work *work)
{
    (void)pthread_mutex_lock(&controller->lock);
    struct network_stop_permit permit = {
        .controller = controller, .work = work, .intent_revision = work->revision,
        .wan_revision = controller->wan_revision,
    };
    struct ianus_wan_readback_vnext wan = controller->wan_readback;
    const uint32_t listener = controller->dns_listener;
    const bool eligible = controller->executor_manager_fenced && empty_direct_custody(controller) &&
        !controller->runtime_unknown && direct_dns_current(controller) &&
        controller->wan.phase == IANUS_WAN_PHASE_UP;
    (void)pthread_mutex_unlock(&controller->lock);
    if (!eligible) return false;

    struct ianus_wan_readback_vnext current_wan, lan;
    const uint64_t deadline = deadline_after(DNS_TIME_MS);
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!scratch) return false;
    struct ianus_dns_runtime_policy direct = direct_dns_policy(&wan, listener);
    ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &current_wan);
    const bool verified = same_wan_dns_view(&wan, &current_wan) &&
        ianus_lan_observer_vnext_read(&controller->activation_reader, deadline, &lan) &&
        lan.source_address == listener &&
        observe_direct_policy_empty(controller, work->revision, &current_wan, &lan, deadline) &&
        ianus_dns_runtime_observe(&controller->dns_runtime, "ianus", &direct,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) == IANUS_DNS_RUNTIME_APPLIED;
    free(scratch);
    if (!verified || !claim_network_stop(&permit)) return false;
    uint64_t now;
    const bool current = controller->executor_manager_fenced && direct_dns_current(controller) &&
        monotonic_ms(&now) && now < deadline;
    if (current) {
        controller->executor_direct_stamp = now;
        controller->executor_direct_wan = permit.wan_revision;
    }
    release_network_stop(&permit);
    return current;
}

static void run_direct_dns(struct controller *controller);

static enum ianus_command_application run_awg_work(struct controller *controller, const struct awg_work *work,
    uint8_t *buffers, struct awg_diagnosis *diagnosis, bool *connect_attempted)
{
    if (!executor_journal_prepare_provider(controller))
        return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            IANUS_AWG_EVENT_REASON_UNCONFIRMED);
    if (work->kind == AWG_POLICY) {
        const enum ianus_command_application policy = run_guarded_policy(controller, work);
        if (policy != IANUS_APPLICATION_CONFIRMED)
            note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_POLICY,
                policy == IANUS_APPLICATION_TIMEOUT ? IANUS_AWG_EVENT_REASON_DEADLINE :
                policy == IANUS_APPLICATION_REFUSED ? IANUS_AWG_EVENT_REASON_POLICY_REFUSED :
                IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        return policy;
    }
    if (work->kind == AWG_STOP || work->kind == AWG_REMOVE_ACTIVE) {
        if (!stop_awg(controller, work, false))
            return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_RETIREMENT,
                IANUS_AWG_EVENT_REASON_CLEANUP_UNCONFIRMED);
        if (work->kind == AWG_STOP) {
            if (!finish_recovery_guard(controller, work, RECOVERY_FINISH_OFF))
                return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_RETIREMENT,
                    IANUS_AWG_EVENT_REASON_CLEANUP_UNCONFIRMED);
            (void)pthread_mutex_lock(&controller->lock);
            controller->global_direct = false;
            controller->fallback.next_pass_ms = 0u;
            controller->wan_direct_recovery = false;
            controller->wan_rebuild_pending = false;
            if (controller->off_policy_unconfirmed && controller->dns_pending && same_work(controller, work) &&
                !controller->states[controller->current].metadata.vpn_enabled)
                run_direct_dns(controller);
            const enum ianus_command_application dns = controller->dns_application;
            const bool recovering_manager = controller->executor_manager_fenced;
            (void)pthread_mutex_unlock(&controller->lock);
            if (recovering_manager && (dns != IANUS_APPLICATION_CONFIRMED ||
                !verify_executor_direct(controller, work)))
                return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_DNS,
                    IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
            if (dns != IANUS_APPLICATION_CONFIRMED)
                return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_DNS,
                    IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
            return IANUS_APPLICATION_CONFIRMED;
        }
    }
    if (buffers == NULL)
        return awg_failure(diagnosis, IANUS_APPLICATION_REFUSED, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            IANUS_AWG_EVENT_REASON_RESOURCE_UNAVAILABLE);
    (void)pthread_mutex_lock(&controller->lock);
    struct ianus_metadata_model model = controller->states[controller->current].metadata;
    const bool fresh = same_work(controller, work);
    const bool uncertain = controller->runtime_unknown;
    const bool manual_switch = is_profile_switch(work->kind) && controller->awg_live.present;
    const struct ianus_awg_profile_ref previous = controller->awg_live.profile;
    const bool deleted_last = work->kind == AWG_REMOVE_ACTIVE && model.count == 0u;
    const bool delete_cleanup_proved = deleted_last && direct_dns_current(controller);
    (void)pthread_mutex_unlock(&controller->lock);
    if (!fresh)
        return awg_failure(diagnosis, IANUS_APPLICATION_SUPERSEDED, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            IANUS_AWG_EVENT_REASON_STALE);
    if (uncertain)
        return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_PREREQUISITES,
            IANUS_AWG_EVENT_REASON_UNCONFIRMED);
    if (deleted_last)
        return delete_cleanup_proved ? IANUS_APPLICATION_CONFIRMED :
            awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_DNS,
                IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
    struct ianus_awg_selection selection = {0};
    enum ianus_awg_trigger trigger = work->kind == AWG_MANUAL || work->kind == AWG_REPLACEMENT ||
        work->kind == AWG_NTP_RETRY ? IANUS_AWG_MANUAL : IANUS_AWG_START;
    const bool recovering = work->kind == AWG_RECOVER;
    if (recovering) {
        trigger = IANUS_AWG_LOSS;
        selection = controller->working_selection;
    }
    selection.last_serial = controller->awg_attempt_serial;
    const struct ianus_awg_profile_ref *first_candidate = work->kind == AWG_RECHECK ? NULL : &work->preferred;
    if (!ianus_awg_selection_start(&selection, &model, work->revision, trigger, first_candidate))
        return awg_failure(diagnosis, IANUS_APPLICATION_REFUSED, IANUS_AWG_EVENT_STAGE_PROFILE,
            IANUS_AWG_EVENT_REASON_PROFILE_UNAVAILABLE);
    if (work->kind == AWG_BOOT && !prepare_boot_direct(controller, work))
        return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_DNS,
            IANUS_AWG_EVENT_REASON_DNS_BASELINE_UNCONFIRMED);
    if (recovering || manual_switch) {
        const enum ianus_command_application prepared = prepare_awg_recovery(controller, work, manual_switch);
        if (prepared != IANUS_APPLICATION_CONFIRMED) {
            if (prepared == IANUS_APPLICATION_REFUSED && work->replacement.prior_lease) {
                (void)pthread_mutex_lock(&controller->lock);
                if (same_work(controller, work) && manual_source_current(controller, work, work->replacement.prior_lease)) {
                    controller->restored_for_generation = work->replacement.desired_generation;
                    controller->restored_lease = work->replacement.prior_lease;
                }
                (void)pthread_mutex_unlock(&controller->lock);
            }
            return awg_failure(diagnosis, prepared, IANUS_AWG_EVENT_STAGE_GUARD,
                prepared == IANUS_APPLICATION_REFUSED ? IANUS_AWG_EVENT_REASON_GUARD_REFUSED :
                IANUS_AWG_EVENT_REASON_UNCONFIRMED);
        }
    }
    enum ianus_command_application result = IANUS_APPLICATION_UNCHECKED;
    struct ianus_awg_attempt attempt;
    while (ianus_awg_selection_next(&selection, &model, work->revision, &attempt)) {
        controller->awg_attempt_serial = selection.last_serial;
        if (recovering) {
            const bool preferred = same_profile(work->preferred.id, attempt.profile.id);
            (void)pthread_mutex_lock(&controller->lock);
            controller->recovery_status.phase = preferred ? RECOVERY_RETRY : RECOVERY_RESERVE;
            controller->recovery_status.target = attempt.profile.id;
            controller->recovery_status.attempt = preferred ?
                IANUS_AWG_RECOVERY_ATTEMPTS - selection.first_attempts : 0u;
            (void)pthread_mutex_unlock(&controller->lock);
        }
        if (work->kind == AWG_MANUAL) *connect_attempted = true;
        result = apply_awg(controller, work, &attempt, buffers, buffers + IANUS_METADATA_ORIGINAL_LIMIT, diagnosis);
        if (result == IANUS_APPLICATION_CONFIRMED)
            record_working_selection(controller, work, &selection, &attempt);
        if (work->kind == AWG_NTP_RETRY) return result;
        if (work->kind == AWG_MANUAL && manual_switch && awg_attempt_failed(result)) {
            finish_failed_connect(controller, work, previous, buffers);
            return result;
        }
        if (work->kind == AWG_REPLACEMENT) {
            if (!work->replacement.prior_lease || !awg_attempt_failed(result)) return result;
            (void)pthread_mutex_lock(&controller->lock);
            const bool can_restore = same_work(controller, work) && !controller->runtime_unknown &&
                !controller->awg_proposed.present && !controller->awg_retiring.present &&
                recovery_dns_current(controller, work) && controller->awg_attempt_serial != UINT64_MAX;
            uint64_t serial = 0u;
            if (can_restore) serial = ++controller->awg_attempt_serial;
            (void)pthread_mutex_unlock(&controller->lock);
            if (!can_restore) return IANUS_APPLICATION_UNKNOWN;
            struct awg_work former = *work;
            former.replacement.restoring = true;
            const struct ianus_awg_attempt restore = {
                .profile = former.replacement.previous, .intent_revision = former.revision, .serial = serial,
            };
            const enum ianus_command_application restored = apply_awg(controller, &former, &restore,
                buffers, buffers + IANUS_METADATA_ORIGINAL_LIMIT, diagnosis);
            if (restored != IANUS_APPLICATION_CONFIRMED) return IANUS_APPLICATION_UNKNOWN;
            record_restored_working(controller, work, &restore);
            return result;
        }
        if (result == IANUS_APPLICATION_CONFIRMED || result == IANUS_APPLICATION_UNKNOWN ||
            result == IANUS_APPLICATION_SUPERSEDED) return result;
        (void)pthread_mutex_lock(&controller->lock);
        bool current = same_work(controller, work);
        model = controller->states[controller->current].metadata;
        (void)pthread_mutex_unlock(&controller->lock);
        if (!current) return IANUS_APPLICATION_SUPERSEDED;
        if (!ianus_awg_selection_complete(&selection, &model,
            &(struct ianus_awg_evidence){ .attempt = attempt }, IANUS_AWG_FAILED))
            return IANUS_APPLICATION_UNKNOWN;
    }
    if (manual_switch) return IANUS_APPLICATION_UNKNOWN;
    if (recovering && selection.phase == IANUS_AWG_EXHAUSTED &&
        !finish_recovery_guard(controller, work, RECOVERY_FINISH_RETRY))
        return awg_failure(diagnosis, IANUS_APPLICATION_UNKNOWN, IANUS_AWG_EVENT_STAGE_RETIREMENT,
            IANUS_AWG_EVENT_REASON_CLEANUP_UNCONFIRMED);
    if (starts_from_fallback(work->kind) && model.count != 0u && selection.phase == IANUS_AWG_EXHAUSTED) {
        (void)pthread_mutex_lock(&controller->lock);
        uint64_t now;
        if (same_work(controller, work) && fallback_direct_current(controller) && monotonic_ms(&now) &&
            now <= UINT64_MAX - GLOBAL_DIRECT_PASS_DELAY_MS)
            controller->fallback.next_pass_ms = now + GLOBAL_DIRECT_PASS_DELAY_MS;
        (void)pthread_mutex_unlock(&controller->lock);
    }
    if (result == IANUS_APPLICATION_UNCHECKED)
        note_awg_failure(diagnosis, IANUS_AWG_EVENT_STAGE_PROFILE, IANUS_AWG_EVENT_REASON_PROFILE_UNAVAILABLE);
    return result;
}

enum dns_fallback_work {
    DNS_FALLBACK_NONE, DNS_FALLBACK_REFRESH, DNS_FALLBACK_WAN_RETURN, DNS_FALLBACK_RU_REFUSED,
    DNS_FALLBACK_OFF,
};

struct dns_permit {
    struct controller *controller;
    const struct ianus_wan_readback_vnext *off_wan;
    const struct ianus_wan_readback_vnext *off_lan;
    uint64_t ticket;
    uint64_t revision;
    uint64_t wan_revision;
    uint64_t deadline;
    enum ianus_dns_runtime_mode mode;
    enum dns_fallback_work fallback;
};

static bool return_direct_allowed(const struct controller *controller)
{
    return controller->wan_direct_recovery && !controller->wan_retirement_pending && !controller->runtime_unknown &&
        !controller->uncertain_publication && controller->states[controller->current].metadata.vpn_enabled &&
        controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED && empty_direct_custody(controller) &&
        (controller->wan.phase == IANUS_WAN_PHASE_RECOVERING || controller->wan.phase == IANUS_WAN_PHASE_UP);
}

static bool off_dns_revalidation_allowed(const struct controller *controller)
{
    if (controller->executor_reboot_required || controller->executor_manager_fenced ||
        controller->executor_publication_fenced || controller->executor_effect_lost) return false;
    return controller->off_policy_unconfirmed && !controller->uncertain_publication &&
        !controller->states[controller->current].metadata.vpn_enabled && !controller->intent.has_target &&
        (!controller->runtime_unknown || controller->orphaned_network) &&
        !controller->network.started && !controller->recovery.guard.insert_dispatched &&
        !controller->awg_live.present && !controller->awg_proposed.present && !controller->awg_retiring.present &&
        !controller->dns_runtime.unresolved_effect && !controller->dns_runtime.pending_child &&
        !controller->wan_retirement_pending && direct_dns_available(&controller->wan_readback) &&
        (controller->wan.phase == IANUS_WAN_PHASE_UP || controller->wan.phase == IANUS_WAN_PHASE_RECOVERING);
}

static bool dns_current(const struct dns_permit *permit)
{
    const struct controller *controller = permit->controller;
    if (controller->executor_publication_fenced) return false;
    if (controller->awg_shutdown || controller->dns_ticket != permit->ticket ||
        controller->intent.revision != permit->revision || controller->wan_revision != permit->wan_revision)
        return false;
    if (permit->fallback == DNS_FALLBACK_OFF) return off_dns_revalidation_allowed(controller);
    if (controller->orphaned_network || controller->network.started) return false;
    if (permit->fallback == DNS_FALLBACK_REFRESH)
        return fallback_wan_changed(controller) && empty_direct_custody(controller) &&
            direct_dns_available(&controller->wan_readback);
    if (permit->fallback == DNS_FALLBACK_WAN_RETURN)
        return return_direct_allowed(controller) && direct_dns_available(&controller->wan_readback);
    if (permit->fallback == DNS_FALLBACK_RU_REFUSED)
        return ru_refusal_direct_allowed(controller) && direct_dns_available(&controller->wan_readback);
    if (permit->mode == IANUS_DNS_RUNTIME_DIRECT)
        return direct_dns_allowed(controller) && direct_dns_available(&controller->wan_readback);
    return !direct_dns_available(&controller->wan_readback) &&
        (direct_dns_allowed(controller) || quiesce_direct_dns(controller));
}

static void release_dns_permit(void *context)
{
    struct dns_permit *permit = context;
    (void)pthread_mutex_unlock(&permit->controller->lock);
    (void)pthread_mutex_unlock(&permit->controller->writer_lock);
}

static bool lock_dns_permit(struct dns_permit *permit)
{
    (void)pthread_mutex_lock(&permit->controller->writer_lock);
    (void)pthread_mutex_lock(&permit->controller->lock);
    if (dns_current(permit)) return true;
    release_dns_permit(permit);
    return false;
}

static bool read_off_dns_scope(const struct dns_permit *permit,
    const struct ianus_wan_readback_vnext *wan, const struct ianus_wan_readback_vnext *lan, uint64_t deadline)
{
    struct ianus_wan_observer_vnext *reader = &permit->controller->activation_reader;
    struct ianus_wan_readback_vnext observed, current_lan;
    ianus_wan_observer_vnext_read(reader, deadline, &observed);
    return same_wan_dns_view(wan, &observed) && ianus_lan_observer_vnext_read(reader, deadline, &current_lan) &&
        same_wan_dns_view(lan, &current_lan);
}

static bool claim_dns_permit(void *context)
{
    struct dns_permit *permit = context;
    if (permit->fallback == DNS_FALLBACK_OFF &&
        (!permit->off_wan || !permit->off_lan ||
         !read_off_dns_scope(permit, permit->off_wan, permit->off_lan, permit->deadline))) return false;
    if (!lock_dns_permit(permit)) return false;
    if (permit->fallback == DNS_FALLBACK_OFF && !executor_journal_prepare_locked(permit->controller)) {
        release_dns_permit(permit);
        return false;
    }
    return true;
}

static enum ianus_command_application dns_result(enum ianus_dns_runtime_result result)
{
    switch (result) {
    case IANUS_DNS_RUNTIME_APPLIED: return IANUS_APPLICATION_CONFIRMED;
    case IANUS_DNS_RUNTIME_REFUSED:
    case IANUS_DNS_RUNTIME_UNAVAILABLE: return IANUS_APPLICATION_REFUSED;
    case IANUS_DNS_RUNTIME_TIMEOUT: return IANUS_APPLICATION_TIMEOUT;
    case IANUS_DNS_RUNTIME_WAITING:
    case IANUS_DNS_RUNTIME_UNKNOWN: return IANUS_APPLICATION_UNKNOWN;
    }
    return IANUS_APPLICATION_UNKNOWN;
}

static void record_dns_event(struct controller *controller, struct ianus_event_vnext *event,
    enum ianus_event_kind_vnext kind, enum ianus_command_application result, enum ianus_dns_runtime_stage stage)
{
    if (!controller->event_journal) return;
    event->kind = kind;
    event->application = result;
    event->dns_stage = stage;
    if (monotonic_ms(&event->time_ms))
        ianus_event_journal_vnext_offer(controller->event_journal, event);
}

static bool read_fallback_wan(struct dns_permit *permit, const struct ianus_wan_readback_vnext *wan,
    const struct ianus_wan_readback_vnext *prior_lan, struct ianus_wan_readback_vnext *lan, uint64_t deadline)
{
    struct controller *controller = permit->controller;
    struct ianus_wan_readback_vnext observed;
    ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &observed);
    if (!same_wan_dns_view(wan, &observed) ||
        !ianus_lan_observer_vnext_read(&controller->activation_reader, deadline, lan) ||
        (prior_lan && !same_wan_dns_view(prior_lan, lan)) ||
        (permit->fallback == DNS_FALLBACK_OFF && !observe_awg_absence(controller)) ||
        !observe_direct_policy_empty(controller, permit->revision, &observed, lan, deadline)) return false;
    return permit->fallback != DNS_FALLBACK_OFF || read_off_dns_scope(permit, wan, lan, deadline);
}

/* Stock WAN and firewall can finish coming up after the first UP sample.
 * Repeat only readback while the same permit and original deadline hold. */
static bool confirm_fallback_wan(struct dns_permit *permit, const struct ianus_wan_readback_vnext *wan,
    const struct ianus_wan_readback_vnext *prior_lan, struct ianus_wan_readback_vnext *lan, uint64_t deadline)
{
    uint64_t now;
    unsigned int off_attempts = 0u;
    while (monotonic_ms(&now) && now < deadline && lock_dns_permit(permit)) {
        release_dns_permit(permit);
        if (read_fallback_wan(permit, wan, prior_lan, lan, deadline)) return true;
        if (permit->fallback == DNS_FALLBACK_OFF) {
            if (++off_attempts == 3u) return false;
        } else if (permit->fallback != DNS_FALLBACK_WAN_RETURN && permit->fallback != DNS_FALLBACK_RU_REFUSED &&
                   permit->fallback != DNS_FALLBACK_REFRESH) {
            return false;
        }
        const struct timespec pause = { .tv_nsec = 100000000L };
        (void)nanosleep(&pause, NULL);
    }
    return false;
}

/* Runs on the same effect worker as AWG with the controller lock held at
 * entry/exit. Reads and management commands stay independent during restart. */
static void run_direct_dns(struct controller *controller)
{
    const bool has_wan_dns = direct_dns_available(&controller->wan_readback);
    struct dns_permit permit = {
        .controller = controller, .ticket = controller->dns_ticket, .revision = controller->intent.revision,
        .wan_revision = controller->wan_revision,
        .mode = has_wan_dns ? IANUS_DNS_RUNTIME_DIRECT : IANUS_DNS_RUNTIME_NO_UPSTREAM,
    };
    if (has_wan_dns) {
        if (controller->off_policy_unconfirmed && !controller->states[controller->current].metadata.vpn_enabled)
            permit.fallback = DNS_FALLBACK_OFF;
        else if (fallback_wan_changed(controller)) permit.fallback = DNS_FALLBACK_REFRESH;
        else if (return_direct_allowed(controller)) permit.fallback = DNS_FALLBACK_WAN_RETURN;
        else if (ru_refusal_direct_allowed(controller)) permit.fallback = DNS_FALLBACK_RU_REFUSED;
    }
    const bool prove_fallback = permit.fallback != DNS_FALLBACK_NONE;
    struct ianus_event_vnext dns_event = {
        .wan_revision = permit.wan_revision,
        .attempt = permit.ticket,
        .wan_phase = controller->wan.phase,
        .dns_mode = permit.mode,
        .dns_confirmed = controller->wan_readback.dns_confirmed,
        .resolver_count = (uint8_t)controller->wan_readback.dns_count,
        .public_fallback = permit.mode == IANUS_DNS_RUNTIME_DIRECT && direct_public_dns_enabled(),
    };
    controller->dns_pending = false;
    if (!dns_current(&permit)) {
        controller->dns_application = permit.fallback == DNS_FALLBACK_OFF ?
            IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_SUPERSEDED;
        record_dns_event(controller, &dns_event, IANUS_EVENT_DNS_FINISHED,
            controller->dns_application, IANUS_DNS_STAGE_POLICY);
        return;
    }
    if (permit.fallback != DNS_FALLBACK_OFF && !executor_journal_prepare_locked(controller)) {
        controller->dns_application = IANUS_APPLICATION_UNKNOWN;
        record_dns_event(controller, &dns_event, IANUS_EVENT_DNS_FINISHED,
            IANUS_APPLICATION_UNKNOWN, IANUS_DNS_STAGE_POLICY);
        return;
    }
    struct ianus_wan_readback_vnext wan = controller->wan_readback;
    record_dns_event(controller, &dns_event, IANUS_EVENT_DNS_STARTED,
        IANUS_APPLICATION_PENDING, IANUS_DNS_STAGE_POLICY);
    controller->executor_provider_active = true;
    (void)pthread_mutex_unlock(&controller->lock);
    const uint64_t deadline = deadline_after(DNS_TIME_MS);
    struct ianus_wan_readback_vnext lan = {0};
    const bool can_bind = prove_fallback ? confirm_fallback_wan(&permit, &wan, NULL, &lan, deadline) :
        (permit.mode != IANUS_DNS_RUNTIME_DIRECT ||
            ianus_lan_observer_vnext_read(&controller->activation_reader, deadline, &lan));
    if (permit.fallback == DNS_FALLBACK_OFF && can_bind) {
        permit.off_wan = &wan;
        permit.off_lan = &lan;
        permit.deadline = deadline;
    }
    struct ianus_dns_runtime_policy policy = direct_dns_policy(&wan, lan.source_address);
    policy.mode = permit.mode;
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    const bool dispatched_to_dns = scratch && can_bind;
    enum ianus_dns_runtime_result outcome = !scratch || !can_bind ? IANUS_DNS_RUNTIME_UNAVAILABLE :
        ianus_dns_runtime_restart(&controller->dns_runtime, "ianus", &policy,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline,
            claim_dns_permit, &permit, release_dns_permit);
    free(scratch);
    const bool restarted = outcome == IANUS_DNS_RUNTIME_APPLIED;
    uint64_t now = 0u;
    if (prove_fallback && !can_bind) outcome = IANUS_DNS_RUNTIME_UNKNOWN;
    if (prove_fallback && restarted) {
        struct ianus_wan_readback_vnext current_lan;
        if (!confirm_fallback_wan(&permit, &wan, &lan, &current_lan, deadline) ||
            !monotonic_ms(&now) || now >= deadline || now > UINT64_MAX - GLOBAL_DIRECT_PASS_DELAY_MS)
            outcome = IANUS_DNS_RUNTIME_UNKNOWN;
    }
    (void)pthread_mutex_lock(&controller->lock);
    controller->executor_provider_active = false;
    const bool still_current = dns_current(&permit);
    if (restarted) controller->dns_mode = policy.mode;
    if (controller->dns_runtime.unresolved_effect) {
        controller->dns_application = IANUS_APPLICATION_UNKNOWN;
        controller->dns_stage = controller->dns_runtime.stage;
    } else if (still_current) {
        controller->dns_application = dns_result(outcome);
        controller->dns_stage = prove_fallback && !can_bind ? IANUS_DNS_STAGE_POLICY :
            (prove_fallback && restarted && outcome != IANUS_DNS_RUNTIME_APPLIED ?
                IANUS_DNS_STAGE_READBACK : controller->dns_runtime.stage);
        if (outcome == IANUS_DNS_RUNTIME_APPLIED) {
            controller->dns_wan_revision = permit.wan_revision;
            controller->dns_listener = policy.local_listener;
            if (permit.fallback == DNS_FALLBACK_OFF) {
                controller->off_policy_unconfirmed = false;
                if (controller->orphaned_network) {
                    controller->orphaned_network = false;
                    controller->runtime_unknown = false;
                }
            } else if (permit.fallback == DNS_FALLBACK_REFRESH) {
                controller->fallback.wan_revision = permit.wan_revision;
                controller->fallback.refresh_wan_dns = false;
                if (!controller->fallback.next_pass_ms && controller->states[controller->current].metadata.count)
                    controller->fallback.next_pass_ms = now + GLOBAL_DIRECT_PASS_DELAY_MS;
            } else if (permit.fallback == DNS_FALLBACK_WAN_RETURN) {
                publish_fallback(controller, now, 0u);
            } else if (permit.fallback == DNS_FALLBACK_RU_REFUSED) {
                controller->dns_ru_refusal_revision = permit.revision;
            }
        }
    } else if (controller->dns_ticket == permit.ticket) {
        controller->dns_application = IANUS_APPLICATION_SUPERSEDED;
        if (permit.fallback == DNS_FALLBACK_OFF && controller->executor_journal_poisoned)
            controller->dns_application = IANUS_APPLICATION_UNKNOWN;
    }
    if (still_current && outcome == IANUS_DNS_RUNTIME_APPLIED) (void)executor_journal_settled_empty(controller);
    enum ianus_dns_runtime_stage observed_stage = dispatched_to_dns ?
        controller->dns_runtime.stage : IANUS_DNS_STAGE_POLICY;
    if (restarted && outcome != IANUS_DNS_RUNTIME_APPLIED) observed_stage = IANUS_DNS_STAGE_READBACK;
    const enum ianus_command_application observed_result =
        controller->dns_runtime.unresolved_effect ? IANUS_APPLICATION_UNKNOWN :
        still_current ? controller->dns_application :
        controller->dns_ticket == permit.ticket ? controller->dns_application : IANUS_APPLICATION_SUPERSEDED;
    record_dns_event(controller, &dns_event, IANUS_EVENT_DNS_FINISHED, observed_result, observed_stage);
}

/* Native ownership and the round stay with the AWG worker. Status uses the
 * published epoch and expiry, never in-progress observations. */
static bool network_health_owner_current(const struct controller *controller)
{
    if (controller->executor_manager_fenced || controller->executor_publication_fenced) return false;
    const struct ianus_registry_state *state = &controller->states[controller->current];
    const struct ianus_awg_health_binding *binding = &controller->network.health.current.binding;
    return !controller->awg_shutdown && !controller->runtime_unknown && !controller->uncertain_publication &&
        !controller->awg_work.pending && !controller->wan_retirement_pending && !controller->dns_pending &&
        controller->network.result == IANUS_NETWORK_ACTIVATION_ACTIVE && controller->awg_live.confirmed &&
        controller->awg_live.lease.number == binding->evidence.native_instance &&
        controller->awg_live.instance.ifindex == binding->owner.ifindex &&
        state->metadata.vpn_enabled && controller->dns_mode == IANUS_DNS_RUNTIME_GUARDED &&
        controller->wan.phase == IANUS_WAN_PHASE_UP && wan_dns_available(controller) &&
        controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED &&
        controller->network_intent_revision == controller->intent.revision &&
        effective_scope_current(controller, state->metadata.generation) &&
        controller->network_dns_revision == state->dns.revision &&
        controller->network_overrides_revision == state->overrides.revision;
}

static bool network_health_current(const struct controller *controller)
{
    return controller->network_wan_revision == controller->wan_revision &&
        network_health_owner_current(controller);
}

static bool retained_wan_current(const struct controller *controller)
{
    return controller->retained_wan_pending &&
        controller->network_wan_revision != controller->wan_revision &&
        !controller->wan_direct_recovery && !controller->wan_rebuild_pending &&
        !controller->network.ip.unresolved && !controller->network.staged_nft_plan &&
        network_health_owner_current(controller) &&
        same_wan_dns_view(&controller->wan_readback, &controller->network.ip.plan.request.wan);
}

struct health_policy_permit {
    struct controller *controller;
    uint64_t lease;
    uint64_t generation;
    uint64_t wan_revision;
    uint64_t wan_since_ms;
    uint64_t intent_revision;
    bool retained_wan;
};

static bool health_scope_current(const struct health_policy_permit *permit)
{
    const struct controller *controller = permit->controller;
    return (permit->retained_wan ? retained_wan_current(controller) : network_health_current(controller)) &&
        controller->awg_live.lease.number == permit->lease &&
        controller->effective_generation == permit->generation &&
        controller->wan_revision == permit->wan_revision && controller->intent.revision == permit->intent_revision;
}

struct network_health_publish {
    const struct health_policy_permit *permit;
    uint64_t deadline;
};

static bool publish_network_health(void *context)
{
    const struct network_health_publish *publish = context;
    struct controller *controller = publish->permit->controller;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    uint64_t now;
    const uint64_t valid_until = network_health_valid_until(&controller->network.health);
    const bool current = health_scope_current(publish->permit) && monotonic_ms(&now) &&
        now < publish->deadline && now < valid_until;
    if (current) {
        if (publish->permit->retained_wan) {
            controller->network_wan_revision = publish->permit->wan_revision;
            controller->retained_wan_pending = false;
        }
        controller->network_proof_until = valid_until;
    }
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    return current;
}

struct network_health_workspace {
    struct ianus_registry_dns suffixes;
    char scratch[IANUS_DNS_RUNTIME_CONFIG_LIMIT];
};

static bool read_health_links(struct controller *controller, uint64_t deadline)
{
    struct ianus_wan_observer_vnext *reader = &controller->activation_reader;
    const struct ianus_ipv4_runtime_request *plan = &controller->network.ip.plan.request;
    struct ianus_wan_readback_vnext wan, lan;
    ianus_wan_observer_vnext_read(reader, deadline, &wan);
    return same_wan_dns_view(&wan, &plan->wan) &&
        ianus_lan_observer_vnext_read(reader, deadline, &lan) && lan.ifindex == plan->lan.ifindex &&
        lan.source_address == plan->lan.source && lan.source_prefix == plan->lan.prefix &&
        strcmp(lan.device, plan->lan.name) == 0;
}

static bool read_health_dependencies(struct controller *controller,
    const struct ianus_dns_runtime_policy *guarded, char *scratch, uint64_t deadline)
{
    return read_health_links(controller, deadline) && observe_applied_network(controller, guarded, scratch, deadline);
}

struct live_policy_work {
    struct controller *controller;
    const struct awg_work *work;
    struct ianus_registry_dns suffixes;
    struct ianus_ipv4_runtime_plan successor;
    uint64_t deadline;
    uint64_t generation;
    uint64_t dns_revision;
    uint64_t overrides_revision;
    uint64_t lease;
    bool current;
    char scratch[IANUS_DNS_RUNTIME_CONFIG_LIMIT];
};

static bool live_policy_restored(const struct live_policy_work *policy)
{
    const struct controller *controller = policy->controller;
    return policy->generation > 1u && policy->lease != 0u &&
        controller->restored_lease == policy->lease &&
        controller->restored_for_generation == policy->generation - 1u;
}

static bool live_policy_current(const struct live_policy_work *policy)
{
    const struct controller *controller = policy->controller;
    const struct ianus_registry_state *desired = &controller->states[controller->current];
    const struct ianus_metadata_profile *profile = find_profile(&desired->metadata, policy->work->preferred.id);
    return same_work(controller, policy->work) && guarded_policy_available(controller) &&
        !controller->awg_work.pending && desired->metadata.vpn_enabled &&
        controller->awg_live.lease.number == policy->lease &&
        same_profile(controller->awg_live.profile.id, policy->work->preferred.id) &&
        controller->awg_live.profile.revision == policy->work->preferred.revision &&
        desired->metadata.generation == policy->generation && profile &&
        (profile->revision == policy->work->preferred.revision ||
         (profile->revision > policy->work->preferred.revision && live_policy_restored(policy))) &&
        desired->dns.revision == policy->dns_revision && desired->overrides.revision == policy->overrides_revision;
}

static void release_live_policy(void *context)
{
    struct controller *controller = ((struct live_policy_work *)context)->controller;
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static bool claim_live_policy(void *context)
{
    struct live_policy_work *policy = context;
    (void)pthread_mutex_lock(&policy->controller->writer_lock);
    (void)pthread_mutex_lock(&policy->controller->lock);
    uint64_t now;
    if (live_policy_current(policy) && monotonic_ms(&now) && now < policy->deadline) return true;
    release_live_policy(context);
    return false;
}

static bool publish_live_policy(void *context)
{
    struct live_policy_work *policy = context;
    if (!claim_live_policy(context)) return false;
    struct controller *controller = policy->controller;
    controller->network_dns_revision = policy->dns_revision;
    controller->network_overrides_revision = policy->overrides_revision;
    /* The policy changed, while the restored AWG still uses its old original. */
    if (live_policy_restored(policy))
        controller->restored_for_generation = policy->generation;
    else
        controller->effective_generation = policy->generation;
    controller->dns_application = IANUS_APPLICATION_CONFIRMED;
    controller->dns_stage = controller->network.dns.stage;
    policy->current = true;
    release_live_policy(context);
    return true;
}

static bool same_live_dns_roles(const struct ianus_dns_runtime_roles *a, const struct ianus_dns_runtime_roles *b)
{
    return a->awg_source == b->awg_source && a->wan_source == b->wan_source &&
        a->awg.count == b->awg.count && a->wan.count == b->wan.count &&
        memcmp(a->awg.addresses, b->awg.addresses, a->awg.count * sizeof(a->awg.addresses[0])) == 0 &&
        memcmp(a->wan.addresses, b->wan.addresses, a->wan.count * sizeof(a->wan.addresses[0])) == 0;
}

static enum ianus_command_application restart_live_dns(struct live_policy_work *policy,
    struct ianus_dns_runtime_policy *guarded)
{
    struct controller *controller = policy->controller;
    struct ianus_network_activation *network = &controller->network;
    guarded->wan_suffixes = &policy->suffixes;
    const enum ianus_dns_runtime_result applied = ianus_dns_runtime_restart(&network->dns, network->dns_instance,
        guarded, policy->scratch, sizeof(policy->scratch), policy->deadline, claim_live_policy,
        policy, release_live_policy);
    if (applied == IANUS_DNS_RUNTIME_APPLIED) controller->guarded_suffixes = policy->suffixes;
    return dns_result(applied);
}

static bool change_live_dns_ip(struct live_policy_work *policy)
{
    return ianus_ipv4_effect_settle_wan_dns(&policy->controller->network.ip, &policy->successor,
        policy->scratch, sizeof(policy->scratch), policy->deadline, claim_live_policy,
        policy, release_live_policy) == IANUS_IPV4_EFFECT_IP_PREPARED;
}

static enum ianus_ipv4_nft_owner_result change_live_dns_output(struct live_policy_work *policy,
    const struct ianus_ipv4_runtime_plan *current)
{
    return ianus_ipv4_nft_owner_replace_wan_dns(&policy->controller->network.nft, current,
        &policy->successor, policy->scratch, sizeof(policy->scratch), policy->deadline,
        claim_live_policy, policy, release_live_policy);
}

static enum ianus_command_application add_live_wan_dns(struct live_policy_work *policy,
    struct ianus_dns_runtime_policy *guarded, struct ianus_ipv4_runtime_plan *stored)
{
    struct ianus_network_activation *network = &policy->controller->network;
    *stored = policy->successor;
    const enum ianus_ipv4_nft_owner_result output = change_live_dns_output(policy, &network->ip.plan);
    if (output != IANUS_IPV4_NFT_ACQUIRED) {
        free(stored);
        return network->nft.replace_dispatched ? IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_REFUSED;
    }
    /* OUTPUT guards both DNS roles before the new resolver may use WAN. */
    network->staged_nft_plan = stored;
    if (!change_live_dns_ip(policy)) return IANUS_APPLICATION_UNKNOWN;
    network->staged_nft_plan = NULL;
    free(stored);
    return restart_live_dns(policy, guarded);
}

static enum ianus_command_application remove_live_wan_dns(struct live_policy_work *policy,
    struct ianus_dns_runtime_policy *guarded, struct ianus_ipv4_runtime_plan *stored)
{
    struct ianus_network_activation *network = &policy->controller->network;
    *stored = network->ip.plan;
    /* Keep the old guarded paths until the old dnsmasq workers are gone. */
    const enum ianus_command_application dns = restart_live_dns(policy, guarded);
    if (dns != IANUS_APPLICATION_CONFIRMED || !change_live_dns_ip(policy)) {
        free(stored);
        return dns == IANUS_APPLICATION_CONFIRMED ? IANUS_APPLICATION_UNKNOWN : dns;
    }
    network->staged_nft_plan = stored;
    if (change_live_dns_output(policy, stored) != IANUS_IPV4_NFT_ACQUIRED) return IANUS_APPLICATION_UNKNOWN;
    network->staged_nft_plan = NULL;
    free(stored);
    return IANUS_APPLICATION_CONFIRMED;
}

static enum ianus_command_application replace_live_dns(struct live_policy_work *policy,
    struct ianus_dns_runtime_policy *guarded)
{
    struct ianus_network_activation *network = &policy->controller->network;
    size_t length;
    struct ianus_dns_runtime_roles roles;
    guarded->wan_suffixes = &policy->suffixes;
    if (!ianus_dns_runtime_render(guarded, policy->scratch, sizeof(policy->scratch), &length, &roles))
        return IANUS_APPLICATION_REFUSED;
    if (same_live_dns_roles(&roles, &network->ip.plan.request.dns)) return restart_live_dns(policy, guarded);
    struct ianus_ipv4_runtime_request request = network->ip.plan.request;
    request.overrides = &network->ip.plan.overrides;
    request.dns = roles;
    if (network->staged_nft_plan || !ianus_ipv4_runtime_plan(&request, &policy->successor) ||
        !ianus_ipv4_runtime_render_wan_dns_ip(&network->ip.plan, &policy->successor,
            policy->scratch, sizeof(policy->scratch), &length)) return IANUS_APPLICATION_REFUSED;
    struct ianus_ipv4_runtime_plan *stored = malloc(sizeof(*stored));
    if (!stored) return IANUS_APPLICATION_REFUSED;
    return roles.wan.count ? add_live_wan_dns(policy, guarded, stored) : remove_live_wan_dns(policy, guarded, stored);
}

static enum ianus_command_application replace_live_overrides(struct live_policy_work *policy)
{
    struct ianus_network_activation *network = &policy->controller->network;
    struct ianus_ipv4_runtime_plan *current = &network->ip.plan;
    const enum ianus_ipv4_nft_owner_result replaced = ianus_ipv4_nft_owner_replace_classifier(&network->nft,
        current, &policy->successor, policy->scratch, sizeof(policy->scratch), policy->deadline,
        claim_live_policy, policy, release_live_policy);
    if (replaced == IANUS_IPV4_NFT_ACQUIRED) {
        *current = policy->successor;
        return IANUS_APPLICATION_CONFIRMED;
    }
    if (replaced == IANUS_IPV4_NFT_REFUSED || replaced == IANUS_IPV4_NFT_UNAVAILABLE)
        return network->nft.replace_dispatched ? IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_REFUSED;
    if (replaced == IANUS_IPV4_NFT_TIMEOUT && !network->nft.replace_dispatched) return IANUS_APPLICATION_TIMEOUT;
    return IANUS_APPLICATION_UNKNOWN;
}

/* Only the network worker takes this path. Record a proved native successor
 * before checking publication authority so a later Off retires that owner. */
static enum ianus_command_application run_guarded_policy(struct controller *controller, const struct awg_work *work)
{
    struct live_policy_work *policy = calloc(1u, sizeof(*policy));
    if (!policy) return IANUS_APPLICATION_REFUSED;
    policy->controller = controller;
    policy->work = work;
    policy->deadline = deadline_after(DNS_TIME_MS);
    struct ianus_network_activation *network = &controller->network;
    const bool replace_dns = work->operation.kind == IANUS_COMMAND_DNS;
    (void)pthread_mutex_lock(&controller->lock);
    const struct ianus_registry_state *desired = &controller->states[controller->current];
    policy->lease = controller->awg_live.lease.number;
    policy->generation = desired->metadata.generation;
    policy->dns_revision = desired->dns.revision;
    policy->overrides_revision = desired->overrides.revision;
    policy->suffixes = desired->dns;
    policy->successor = network->ip.plan;
    policy->successor.overrides = desired->overrides;
    bool current = live_policy_current(policy);
    const bool unchanged_other = replace_dns ?
        network->ip.plan.overrides.revision == policy->overrides_revision :
        controller->guarded_suffixes.revision == policy->dns_revision;
    (void)pthread_mutex_unlock(&controller->lock);

    enum ianus_command_application result = IANUS_APPLICATION_SUPERSEDED;
    if (!current) goto done;
    result = IANUS_APPLICATION_REFUSED;
    if (!unchanged_other) goto done;
    struct ianus_dns_runtime_policy guarded = controller->guarded_dns;
    guarded.wan_suffixes = &controller->guarded_suffixes;
    if (!read_health_dependencies(controller, &guarded, policy->scratch, policy->deadline) ||
        ianus_fw4_lease_observe(&controller->forwarding, policy->deadline) != IANUS_FW4_LEASE_ACTIVE) {
        result = IANUS_APPLICATION_UNKNOWN;
        goto done;
    }
    result = replace_dns ? replace_live_dns(policy, &guarded) : replace_live_overrides(policy);
    if (result == IANUS_APPLICATION_CONFIRMED) {
        if (!read_health_dependencies(controller, &guarded, policy->scratch, policy->deadline)) {
            result = IANUS_APPLICATION_UNKNOWN;
        } else {
            (void)ianus_fw4_lease_observe_then(&controller->forwarding, policy->deadline, publish_live_policy, policy);
            if (!policy->current) {
                (void)pthread_mutex_lock(&controller->lock);
                current = live_policy_current(policy);
                (void)pthread_mutex_unlock(&controller->lock);
                result = current ? IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_SUPERSEDED;
            }
        }
    }
done:
    if (result == IANUS_APPLICATION_UNKNOWN) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->network_proof_until = 0u;
        controller->dns_application = IANUS_APPLICATION_UNKNOWN;
        controller->runtime_unknown = true;
        (void)pthread_mutex_unlock(&controller->lock);
    }
    free(policy);
    return result;
}

static void release_health_policy(void *context)
{
    struct controller *controller = ((struct health_policy_permit *)context)->controller;
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static bool claim_health_scope(void *context)
{
    const struct health_policy_permit *permit = context;
    struct controller *controller = permit->controller;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    if (health_scope_current(permit)) return true;
    release_health_policy(context);
    return false;
}

static bool claim_health_policy(void *context)
{
    if (!claim_health_scope(context)) return false;
    ((struct health_policy_permit *)context)->controller->network_proof_until = 0u;
    return true;
}

static size_t health_targets(const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS],
    struct ianus_ipv4_runtime_target targets[IANUS_AWG_HEALTH_ENDPOINTS])
{
    size_t count = 0u;
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        const struct ianus_awg_health_endpoint *candidate = &endpoints[i];
        if (candidate->address == 0u ||
            (count && targets[0].address == candidate->address && targets[0].port == candidate->port)) continue;
        targets[count++] = (struct ianus_ipv4_runtime_target){candidate->address, candidate->port};
    }
    return count;
}

static bool same_health_targets(const struct ianus_ipv4_runtime_request *request,
    const struct ianus_ipv4_runtime_target *targets, size_t count)
{
    if (request->health_count != count) return false;
    for (size_t i = 0u; i < count; ++i) {
        if (request->health[i].address != targets[i].address || request->health[i].port != targets[i].port)
            return false;
    }
    return true;
}

static bool apply_health_targets(struct health_policy_permit *permit,
    const struct ianus_dns_runtime_policy *guarded, char *scratch,
    const struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS])
{
    struct controller *controller = permit->controller;
    struct ianus_network_activation *network = &controller->network;
    struct ianus_ipv4_runtime_plan *original = malloc(sizeof(*original));
    struct ianus_ipv4_runtime_plan *successor = malloc(sizeof(*successor));
    if (!original || !successor || network->staged_nft_plan) {
        free(original);
        free(successor);
        return false;
    }
    *original = network->ip.plan;
    original->request.overrides = &original->overrides;
    struct ianus_ipv4_runtime_request request = original->request;
    request.health_count = health_targets(endpoints, request.health);
    bool applied = false;
    bool held = false;
    const uint64_t deadline = deadline_after(DNS_TIME_MS);
    if (!ianus_ipv4_runtime_plan(&request, successor) ||
        !read_health_dependencies(controller, guarded, scratch, deadline) ||
        ianus_fw4_lease_observe(&controller->forwarding, deadline) != IANUS_FW4_LEASE_ACTIVE) goto done;
    if (same_health_targets(&original->request, request.health, request.health_count)) {
        if (!claim_health_policy(permit)) goto done;
        memcpy(controller->health_endpoints, endpoints, sizeof(controller->health_endpoints));
        release_health_policy(permit);
        applied = true;
        goto done;
    }
    if (!executor_journal_prepare_provider(controller)) goto done;
    const enum ianus_ipv4_nft_owner_result stage = ianus_ipv4_nft_owner_stage_health(&network->nft,
        original, successor, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline,
        claim_health_policy, permit, release_health_policy);
    held = network->nft.health_guard.count != 0u || network->nft.replace_dispatched;
    if (stage != IANUS_IPV4_NFT_ACQUIRED) goto done;
    if (ianus_ipv4_effect_settle_health(&network->ip, successor, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT,
            deadline, claim_health_policy, permit, release_health_policy) != IANUS_IPV4_EFFECT_IP_PREPARED) goto done;
    if (ianus_ipv4_nft_owner_finish_health(&network->nft, original, successor,
            scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline,
            claim_health_policy, permit, release_health_policy) != IANUS_IPV4_NFT_ACQUIRED) goto done;
    held = false;
    memcpy(controller->health_endpoints, endpoints, sizeof(controller->health_endpoints));
    applied = true;
done:
    if (held) {
        network->staged_nft_plan = original;
        (void)pthread_mutex_lock(&controller->lock);
        controller->runtime_unknown = true;
        (void)pthread_mutex_unlock(&controller->lock);
    } else {
        free(original);
    }
    free(successor);
    return applied;
}

static bool prepare_fw4_receipt_refresh(void *context)
{
    if (!claim_health_scope(context)) return false;
    bool ready = true;
    const struct health_policy_permit *permit = context;
    ready = executor_journal_prepare_locked(permit->controller);
    release_health_policy(context);
    return ready;
}

static bool repair_retained_wan(struct health_policy_permit *permit,
    const struct ianus_dns_runtime_policy *guarded, char *scratch, uint64_t deadline)
{
    struct controller *controller = permit->controller;
    struct ianus_ipv4_effect *ip = &controller->network.ip;
    if (!read_health_links(controller, deadline)) return false;
    const enum ianus_ipv4_runtime_census_result census =
        ianus_ipv4_runtime_observe_wan_default(&ip->plan, deadline);
    if ((census != IANUS_IPV4_RUNTIME_CENSUS_EXACT && census != IANUS_IPV4_RUNTIME_CENSUS_PARTIAL) ||
        ianus_awg_runtime_inspect(&controller->awg_live.instance, deadline) != IANUS_AWG_RUNTIME_APPLIED ||
        ianus_fw4_lease_revalidate(&controller->forwarding, deadline,
            prepare_fw4_receipt_refresh, permit) != IANUS_FW4_LEASE_ACTIVE) return false;
    if (census == IANUS_IPV4_RUNTIME_CENSUS_EXACT) return true;
    if (!observe_applied_policy(controller, guarded, scratch, deadline)) return false;
    if (!executor_journal_prepare_provider(controller)) return false;
    const enum ianus_ipv4_effect_result restored = ianus_ipv4_effect_restore_wan_default(ip, scratch,
        IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline, claim_health_policy, permit, release_health_policy);
    if (ip->unresolved || ip->pending_child) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->runtime_unknown = true;
        (void)pthread_mutex_unlock(&controller->lock);
    }
    return restored == IANUS_IPV4_EFFECT_IP_PREPARED;
}

static bool renew_network_health(struct health_policy_permit *permit,
    struct network_health_workspace *workspace, uint64_t started, uint64_t previous_proof,
    bool *retained_awg_unusable)
{
    struct controller *controller = permit->controller;
    struct ianus_network_activation *network = &controller->network;
    struct ianus_awg_health_ticket ticket;
    if (!ianus_awg_health_reap(&network->round)) return false;
    if (network->health.pending) ianus_awg_health_forget_round(&network->health);
    struct ianus_dns_runtime_policy guarded = controller->guarded_dns;
    guarded.wan_suffixes = &workspace->suffixes;
    if (!ianus_ipv4_nft_owner_reap(&network->nft) || !ianus_fw4_lease_reap(&controller->forwarding)) {
        ianus_awg_health_forget_round(&network->health);
        return false;
    }
    if (permit->retained_wan &&
        (!repair_retained_wan(permit, &guarded, workspace->scratch, deadline_after(DNS_TIME_MS)) ||
         !monotonic_ms(&started))) return false;

    const uint64_t prepare_deadline = started + HEALTH_PREPARE_MS;
    if (ianus_dns_runtime_observe(&network->dns, network->dns_instance, &guarded, workspace->scratch,
            sizeof(workspace->scratch), prepare_deadline) != IANUS_DNS_RUNTIME_APPLIED) {
        ianus_awg_health_forget_round(&network->health);
        return false;
    }
    struct ianus_awg_health_endpoint endpoints[IANUS_AWG_HEALTH_ENDPOINTS];
    memcpy(endpoints, controller->health_endpoints, sizeof(endpoints));
    struct ianus_awg_health_endpoint resolved[IANUS_AWG_HEALTH_ENDPOINTS];
    memcpy(resolved, endpoints, sizeof(resolved));
    bool addresses_changed = false;
    bool budget_exhausted = true;
    for (size_t i = 0u; i < IANUS_AWG_HEALTH_ENDPOINTS; ++i) {
        struct ianus_awg_health_endpoint *target = &endpoints[i];
        uint32_t address;
        if (ianus_native_prefer_ipv4(&controller->activation_reader, target->hostname,
                target->address, prepare_deadline, &address)) {
            addresses_changed |= address != target->address;
            target->address = address;
            resolved[i].address = address;
        } else {
            uint64_t finished;
            budget_exhausted = budget_exhausted && monotonic_ms(&finished) && finished >= prepare_deadline;
            target->address = 0u;
        }
    }
    (void)pthread_mutex_lock(&controller->lock);
    const bool current = health_scope_current(permit);
    (void)pthread_mutex_unlock(&controller->lock);
    if (!current) return false;
    const bool use_admitted_targets = !endpoints[0].address && !endpoints[1].address;
    if (use_admitted_targets) {
        /* Guarded DNS can spend its entire budget on a silent tunnel. The
         * admitted targets let bound TLS collect fresh evidence for that round. */
        if (!budget_exhausted || permit->retained_wan || !resolved[0].address || !resolved[1].address ||
            controller->activation_reader.pending_child || network->ip.unresolved || network->ip.pending_child ||
            network->staged_nft_plan) return false;
        struct ianus_ipv4_runtime_target cached[IANUS_AWG_HEALTH_ENDPOINTS];
        const size_t count = health_targets(resolved, cached);
        if (!same_health_targets(&network->ip.plan.request, cached, count)) return false;
        memcpy(endpoints, resolved, sizeof(endpoints));
    }
    if (addresses_changed) {
        if (!apply_health_targets(permit, &guarded, workspace->scratch, resolved) || !monotonic_ms(&started))
            return false;
        previous_proof = 0u;
    }
    /* Failed rounds before the WAN return do not establish a sustained
     * failure on the returned path. Keep the existing native handshake. */
    if (permit->retained_wan && (network->health.current.started_ms < permit->wan_since_ms ||
        network->health.failure_since_ms < permit->wan_since_ms))
        network->health.failure_since_ms = 0u;
    if (!ianus_awg_health_begin(&network->health, started, UINT64_MAX, &ticket)) return false;
    if (!ianus_awg_health_run_guarded(&ticket, endpoints, &network->round,
            claim_health_scope, permit, release_health_policy)) return false;
    struct network_health_publish publish = { .permit = permit,
        .deadline = ticket.deadline_ms + IANUS_AWG_HEALTH_CLEANUP_MS + HEALTH_READBACK_MS };
    if (use_admitted_targets &&
        (!read_health_dependencies(controller, &guarded, workspace->scratch, publish.deadline) ||
         ianus_fw4_lease_observe(&controller->forwarding, publish.deadline) != IANUS_FW4_LEASE_ACTIVE)) {
        ianus_awg_health_forget_round(&network->health);
        return false;
    }
    if (!ianus_awg_health_complete(&network->health, &network->round)) return false;
    uint64_t now;
    if (!monotonic_ms(&now)) return false;
    const struct ianus_awg_health_status status = ianus_awg_health_status(&network->health, now);
    if (!status.working || now >= network_health_valid_until(&network->health) ||
        (!status.authenticated && (!status.probe_degraded || started >= previous_proof))) {
        const uint64_t failure_since = network->health.failure_since_ms;
        const uint64_t observed = network->round.finished_ms < ticket.deadline_ms ?
            network->round.finished_ms : ticket.deadline_ms;
        if (permit->retained_wan && status.unusable && failure_since != 0u &&
            failure_since >= permit->wan_since_ms && observed >= failure_since &&
            observed - failure_since >= IANUS_AWG_HEALTH_FAILURE_MS) {
            *retained_awg_unusable = read_health_dependencies(controller, &guarded, workspace->scratch,
                publish.deadline) &&
                ianus_fw4_lease_observe(&controller->forwarding, publish.deadline) == IANUS_FW4_LEASE_ACTIVE;
        }
        return false;
    }
    const bool verified = (use_admitted_targets ||
        read_health_dependencies(controller, &guarded, workspace->scratch, publish.deadline)) &&
        ianus_fw4_lease_observe_then(&controller->forwarding, publish.deadline, publish_network_health,
            &publish) == IANUS_FW4_LEASE_ACTIVE;
    if (!verified) ianus_awg_health_forget_round(&network->health);
    return verified;
}

static uint64_t network_health_due(const struct controller *controller, bool retained_wan)
{
    uint64_t due = controller->network.health.next_ms;
    if (retained_wan && controller->retained_wan_retry_ms > due) due = controller->retained_wan_retry_ms;
    /* A queued CONNECT gets the next idle slot. An active round keeps its
     * native permit until it finishes. */
    if (controller->executor_connect_wait_until > due) due = controller->executor_connect_wait_until;
    return due;
}

/* Called on the idle path with the controller lock held. */
static bool wait_for_network_health(struct controller *controller)
{
    uint64_t now;
    const bool retained_wan = retained_wan_current(controller);
    if ((!retained_wan && !network_health_current(controller)) || !monotonic_ms(&now)) return false;
    const uint64_t due = network_health_due(controller, retained_wan);
    if (now < due) {
        const struct timespec until = { .tv_sec = (time_t)(due / 1000u),
            .tv_nsec = (long)(due % 1000u) * 1000000L };
        (void)pthread_cond_timedwait(&controller->awg_changed, &controller->lock, &until);
        return true;
    }
    struct network_health_workspace *work = malloc(sizeof(*work));
    const uint64_t previous_proof = retained_wan ? 0u : controller->network_proof_until;
    struct health_policy_permit permit = {
        .controller = controller, .lease = controller->awg_live.lease.number,
        .generation = controller->effective_generation, .wan_revision = controller->wan_revision,
        .wan_since_ms = controller->wan.since_ms, .intent_revision = controller->intent.revision,
        .retained_wan = retained_wan,
    };
    if (work) work->suffixes = controller->guarded_suffixes;
    controller->executor_provider_active = true;
    (void)pthread_mutex_unlock(&controller->lock);
    bool retained_awg_unusable = false;
    const bool renewed = work && renew_network_health(&permit, work, now, previous_proof, &retained_awg_unusable);
    free(work);
    (void)pthread_mutex_lock(&controller->lock);
    controller->executor_provider_active = false;
    if (renewed) executor_journal_settled_guarded(controller);
    if (!renewed) {
        controller->network_proof_until = 0u;
        if (retained_wan && health_scope_current(&permit))
            controller->retained_wan_retry_ms = now + IANUS_AWG_HEALTH_CADENCE_MS;
        else if (controller->network.health.next_ms <= now)
            controller->network.health.next_ms = now + IANUS_AWG_HEALTH_CADENCE_MS;
        if ((network_health_current(controller) || (retained_awg_unusable && health_scope_current(&permit))) &&
            controller->network.health.unusable &&
            controller->working_selection.phase == IANUS_AWG_WORKING &&
            controller->working_selection.working.native_instance == controller->awg_live.lease.number) {
            controller->retained_wan_pending = false;
            controller->recovery_status = (struct awg_recovery_status){ .phase = RECOVERY_RETRY,
                .preferred = controller->awg_live.profile.id, .target = controller->awg_live.profile.id,
                .outcome = IANUS_APPLICATION_PENDING };
            schedule_awg(controller, AWG_RECOVER, controller->awg_live.profile, NULL);
        }
    }
    return true;
}

/* The idle worker owns the timer. An admitted pass tries each profile at
 * most once and re-arms only after known failures and scoped cleanup. */
static bool wait_for_fallback_pass(struct controller *controller)
{
    uint64_t now;
    const uint64_t due = controller->fallback.next_pass_ms;
    if (!due || controller->wan.phase != IANUS_WAN_PHASE_UP ||
        !fallback_direct_current(controller) || !direct_dns_current(controller) ||
        !monotonic_ms(&now)) return false;
    if (now < due) {
        const struct timespec until = { .tv_sec = (time_t)(due / 1000u),
            .tv_nsec = (long)(due % 1000u) * 1000000L };
        (void)pthread_cond_timedwait(&controller->awg_changed, &controller->lock, &until);
    } else {
        controller->fallback.next_pass_ms = 0u;
        schedule_awg(controller, AWG_RECHECK, (struct ianus_awg_profile_ref){0}, NULL);
    }
    return true;
}

static bool ntp_retry_direct_current(const struct controller *controller)
{
    if (controller->executor_reboot_required || controller->executor_effect_lost ||
        controller->executor_connect_wait_until) return false;
    const bool boot_pending = controller->boot_intent_revision != 0u &&
        controller->boot_intent_revision == controller->intent.revision;
    /* A WAN return while Off can leave wan_direct_recovery set even after
     * Direct is confirmed. Only pending work or a current fallback competes. */
    return controller->states[controller->current].metadata.vpn_enabled &&
        !controller->runtime_unknown && !controller->awg_unresolved.pending &&
        !controller->wan_retirement_pending && !controller->wan_rebuild_pending && !boot_pending &&
        !fallback_intent_current(controller) && empty_direct_custody(controller) &&
        direct_dns_current(controller);
}

static bool ntp_retry_current(const struct controller *controller)
{
    const struct awg_work *work = &controller->ntp_retry.work;
    const struct ianus_metadata_profile *profile = find_profile(
        &controller->states[controller->current].metadata, work->preferred.id);
    return controller->ntp_retry.expires_ms && !controller->awg_work.pending &&
        !controller->awg_busy.pending && same_work(controller, work) &&
        ntp_retry_direct_current(controller) && profile && profile->revision == work->preferred.revision;
}

/* Preserve the settled user operation. The one retry has no command ID and is
 * bound to the exact candidate and scope of the completed activation. */
static void arm_ntp_retry(struct controller *controller, const struct awg_work *work,
    const struct ianus_awg_profile_ref *profile, uint64_t activation_started_ms, uint64_t generation)
{
    uint64_t now;
    if (!activation_started_ms || !profile->revision ||
        (work->kind == AWG_MANUAL && (!same_profile(work->preferred.id, profile->id) ||
                                     work->preferred.revision != profile->revision)) ||
        !monotonic_ms(&now) || now > UINT64_MAX - AWG_NTP_RETRY_WINDOW_MS) return;
    controller->ntp_retry = (struct awg_ntp_retry) {
        .work = { .kind = AWG_NTP_RETRY, .preferred = *profile, .revision = work->revision,
            .wan_revision = work->wan_revision, .policy_generation = generation },
        .activation_started_ms = activation_started_ms,
        .expires_ms = now + AWG_NTP_RETRY_WINDOW_MS,
        .next_read_ms = now,
    };
    if (!ntp_retry_current(controller)) controller->ntp_retry.expires_ms = 0u;
}

/* Only an armed, still-current retry polls native history. Drop the control
 * lock for the bounded read so a user's new command can supersede it. */
static bool wait_for_ntp_retry(struct controller *controller)
{
    struct awg_ntp_retry *retry = &controller->ntp_retry;
    uint64_t now;
    if (!retry->expires_ms) return false;
    if (!ntp_retry_current(controller) || !monotonic_ms(&now) || now >= retry->expires_ms) {
        retry->expires_ms = 0u;
        return false;
    }
    if (now < retry->next_read_ms) {
        const uint64_t due = retry->next_read_ms;
        const struct timespec until = { .tv_sec = (time_t)(due / 1000u),
            .tv_nsec = (long)(due % 1000u) * 1000000L };
        (void)pthread_cond_timedwait(&controller->awg_changed, &controller->lock, &until);
        return true;
    }
    const uint64_t deadline = retry->expires_ms;
    (void)pthread_mutex_unlock(&controller->lock);
    struct ianus_ntp_history_vnext history;
    const bool observed = ianus_ntp_history_vnext_read(deadline, &history);
    (void)pthread_mutex_lock(&controller->lock);
    if (!ntp_retry_current(controller) || !monotonic_ms(&now) || now >= retry->expires_ms) {
        retry->expires_ms = 0u;
    } else if (observed && history.observed_mono_ms >= retry->activation_started_ms) {
        schedule_awg(controller, AWG_NTP_RETRY, retry->work.preferred, NULL);
    } else {
        const uint64_t remaining = retry->expires_ms - now;
        retry->next_read_ms = now + (remaining < AWG_NTP_RETRY_POLL_MS ? remaining : AWG_NTP_RETRY_POLL_MS);
    }
    return true;
}

static void *awg_supervisor(void *argument)
{
    struct controller *controller = argument;
    const size_t size = 2u * IANUS_METADATA_ORIGINAL_LIMIT;
    uint8_t *buffers = malloc(size);
    (void)pthread_mutex_lock(&controller->lock);
    while (!controller->awg_shutdown) {
        if (controller->wan_retirement_pending) {
            controller->wan_retirement_pending = false;
            controller->global_direct = false;
            controller->fallback.next_pass_ms = 0u;
            (void)pthread_mutex_unlock(&controller->lock);
            const bool closed = stop_awg(controller, NULL, true);
            (void)pthread_mutex_lock(&controller->lock);
            controller->application = closed ? IANUS_APPLICATION_UNCHECKED : IANUS_APPLICATION_UNKNOWN;
            controller->apply_stage = IANUS_AWG_STAGE_NONE;
            continue;
        }
        if (controller->dns_pending && (off_dns_revalidation_allowed(controller) ||
            (!controller->orphaned_network && !controller->network.started &&
            (controller->wan_direct_recovery || fallback_intent_current(controller) ||
            quiesce_direct_dns(controller) ||
            (controller->awg_work.pending && controller->awg_work.kind == AWG_STOP))))) {
            run_direct_dns(controller);
            continue;
        }
        if (controller->awg_work.pending && controller->awg_work.kind != AWG_STOP &&
            controller->awg_work.kind != AWG_POLICY &&
            controller->awg_work.kind != AWG_REMOVE_ACTIVE && controller->wan.phase != IANUS_WAN_PHASE_UP) {
            (void)pthread_cond_wait(&controller->awg_changed, &controller->lock);
            continue;
        }
        if (controller->wan_rebuild_pending && controller->wan.phase == IANUS_WAN_PHASE_UP &&
            fallback_direct_current(controller) && direct_dns_current(controller)) {
            controller->wan_rebuild_pending = false;
            controller->boot_intent_revision = 0u;
            if (controller->awg_work.pending && controller->awg_work.operation.id.sequence != 0u &&
                controller->awg_work.revision == controller->intent.revision)
                controller->awg_work.wan_revision = controller->wan_revision;
            else
                schedule_awg(controller, AWG_WAN_RETURN,
                    (struct ianus_awg_profile_ref){0}, NULL);
        }
        if (controller->wan_rebuild_pending && controller->awg_work.pending &&
            controller->awg_work.kind != AWG_STOP && controller->awg_work.kind != AWG_REMOVE_ACTIVE) {
            (void)pthread_cond_wait(&controller->awg_changed, &controller->lock);
            continue;
        }
        if (!controller->awg_work.pending) {
            if (controller->dns_pending && !controller->orphaned_network && !controller->network.started) {
                run_direct_dns(controller);
                continue;
            }
            if (controller->dns_pending && !controller->states[controller->current].metadata.vpn_enabled) {
                controller->dns_pending = false;
                controller->dns_application = IANUS_APPLICATION_UNKNOWN;
            }
            if (wait_for_network_health(controller)) continue;
            if (wait_for_fallback_pass(controller)) continue;
            if (wait_for_ntp_retry(controller)) continue;
            (void)pthread_cond_wait(&controller->awg_changed, &controller->lock);
            continue;
        }
        struct awg_work work = controller->awg_work;
        work.order_revision = controller->states[controller->current].metadata.order_revision;
        controller->awg_work.pending = false;
        controller->awg_busy = work;
        const uint64_t activation_generation = controller->states[controller->current].metadata.generation;
        uint64_t activation_started_ms = 0u;
        if (work.operation.id.sequence && (work.kind == AWG_START || work.kind == AWG_MANUAL) &&
            same_work(controller, &work) && ntp_retry_direct_current(controller))
            (void)monotonic_ms(&activation_started_ms);
        (void)pthread_mutex_unlock(&controller->lock);
        /* The first concrete failure belongs to this work item, even if a
         * later candidate or cleanup updates the shared status underneath it. */
        struct awg_diagnosis diagnosis = { .stage = IANUS_AWG_EVENT_STAGE_PREREQUISITES };
        bool connect_attempted = false;
        enum ianus_command_application result = run_awg_work(controller, &work, buffers, &diagnosis,
            &connect_attempted);
        if (buffers != NULL) mbedtls_platform_zeroize(buffers, size);
        (void)pthread_mutex_lock(&controller->lock);
        bool fresh = same_work(controller, &work) && !controller->awg_work.pending;
        if (work.kind == AWG_RECOVER) {
            controller->recovery_status.phase = RECOVERY_SETTLED;
            controller->recovery_status.outcome = fresh ? result : IANUS_APPLICATION_SUPERSEDED;
            if (result == IANUS_APPLICATION_UNKNOWN && controller->recovery.guard.insert_dispatched)
                controller->runtime_unknown = true;
        }
        if (is_profile_switch(work.kind) && controller->recovery.manual_revision == work.revision &&
            controller->recovery.guard.insert_dispatched && !controller->recovery.guard.retired)
            controller->runtime_unknown = true;
        const bool park = !connect_attempted && !controller->awg_shutdown && !controller->runtime_unknown &&
            !controller->uncertain_publication && !controller->awg_work.pending &&
            work.kind != AWG_STOP && work.kind != AWG_REMOVE_ACTIVE && work.kind != AWG_NTP_RETRY &&
            !observes_candidates(work.kind) &&
            work.revision == controller->intent.revision && work.wan_revision != controller->wan_revision &&
            controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED &&
            (result == IANUS_APPLICATION_SUPERSEDED || result == IANUS_APPLICATION_REFUSED);
        if (park) {
            work.wan_revision = controller->wan_revision;
            controller->awg_work = work;
            controller->awg_busy.pending = false;
            continue;
        }
        if (connect_attempted && result != IANUS_APPLICATION_UNKNOWN &&
            work.revision == controller->intent.revision)
            controller->intent.has_target = false;
        const bool settled_failed_connect = work.kind == AWG_MANUAL && awg_attempt_failed(result) &&
            !controller->runtime_unknown;
        if (fresh && (result == IANUS_APPLICATION_CONFIRMED || settled_failed_connect)) {
            executor_journal_settled_guarded(controller);
            (void)executor_journal_settled_empty(controller);
            if (controller->executor_journal_poisoned && result == IANUS_APPLICATION_CONFIRMED) {
                result = IANUS_APPLICATION_UNKNOWN;
                note_awg_failure(&diagnosis, IANUS_AWG_EVENT_STAGE_POLICY, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
            }
        }
        if (fresh) {
            controller->application = result;
            if ((work.kind == AWG_MANUAL || work.kind == AWG_REPLACEMENT) && result != IANUS_APPLICATION_UNKNOWN)
                controller->intent.has_target = false;
            uint64_t proof_now;
            if ((work.kind == AWG_REPLACEMENT && controller->restored_lease && !controller->runtime_unknown &&
                 effective_scope_current(controller, work.replacement.desired_generation)) ||
                (settled_failed_connect && network_health_current(controller) && monotonic_ms(&proof_now) &&
                 proof_now < controller->network_proof_until))
                controller->application = IANUS_APPLICATION_CONFIRMED;
        }
        else if (work.kind == AWG_NTP_RETRY && !controller->awg_work.pending &&
                 work.revision == controller->intent.revision &&
                 controller->application == IANUS_APPLICATION_PENDING) {
            controller->application = controller->runtime_unknown ?
                IANUS_APPLICATION_UNKNOWN : IANUS_APPLICATION_SUPERSEDED;
            controller->apply_stage = IANUS_AWG_STAGE_NONE;
        }
        const bool retained = result == IANUS_APPLICATION_UNKNOWN &&
            controller->runtime_unknown && !controller->awg_unresolved.pending;
        const bool known_connect_failure = connect_attempted && awg_attempt_failed(result);
        const enum ianus_command_application terminal = retained || fresh || known_connect_failure ?
            result : IANUS_APPLICATION_SUPERSEDED;
        if (work.operation.id.sequence != 0u) {
            if (terminal == IANUS_APPLICATION_CONFIRMED)
                diagnosis = (struct awg_diagnosis){ .stage = IANUS_AWG_EVENT_STAGE_COMPLETE };
            else if (terminal == IANUS_APPLICATION_SUPERSEDED)
                diagnosis.reason = IANUS_AWG_EVENT_REASON_STALE;
            else if (diagnosis.reason == IANUS_AWG_EVENT_REASON_NONE)
                diagnosis.reason = terminal == IANUS_APPLICATION_TIMEOUT ? IANUS_AWG_EVENT_REASON_DEADLINE :
                    IANUS_AWG_EVENT_REASON_UNCONFIRMED;
            const uint64_t wan_revision = work.wan_revision;
            record_awg_result_locked(controller, &work.operation, terminal, diagnosis.stage, diagnosis.reason,
                wan_revision);
        }
        uint64_t now;
        if (retained) {
            controller->awg_unresolved = work;
            if (controller->executor_native_owner && monotonic_ms(&now)) {
                settle_application(controller, work.operation, IANUS_APPLICATION_UNKNOWN, now);
                controller->awg_unresolved.operation = (struct ianus_command_result){0};
            }
        } else if (monotonic_ms(&now)) settle_application(controller, work.operation, terminal, now);
        controller->awg_busy.pending = false;
        if (fresh && (result == IANUS_APPLICATION_REFUSED || result == IANUS_APPLICATION_TIMEOUT))
            arm_ntp_retry(controller, &work, &diagnosis.ntp_retry_profile, activation_started_ms,
                activation_generation);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    const bool closed = stop_awg(controller, NULL, false);
    free(buffers);
    (void)pthread_mutex_lock(&controller->lock);
    if (closed) (void)executor_journal_settled_empty(controller);
    controller->awg_running = false;
    (void)pthread_cond_signal(&controller->clients_closed);
    (void)pthread_mutex_unlock(&controller->lock);
    return NULL;
}

static bool same_wan_path(const struct ianus_wan_readback_vnext *a, const struct ianus_wan_readback_vnext *b)
{
    return a->sample == b->sample && a->ifindex == b->ifindex && a->source_address == b->source_address &&
        a->source_prefix == b->source_prefix && a->gateway == b->gateway && strcmp(a->device, b->device) == 0;
}

static bool same_wan_resolvers(const struct ianus_wan_readback_vnext *a,
                              const struct ianus_wan_readback_vnext *b)
{
    return a->dns_confirmed == b->dns_confirmed && a->dns_count == b->dns_count &&
        memcmp(a->dns, b->dns, a->dns_count * sizeof(a->dns[0])) == 0;
}

static bool same_wan_dns_view(const struct ianus_wan_readback_vnext *a,
                             const struct ianus_wan_readback_vnext *b)
{
    return same_wan_path(a, b) && same_wan_resolvers(a, b);
}

static void reconcile_wan(struct controller *controller, const struct ianus_wan_readback_vnext *readback)
{
    if (readback->observed_ms <= controller->wan.latest_ms) return;
    const bool dns_changed = !same_wan_dns_view(&controller->wan_readback, readback);
    const enum ianus_wan_phase_vnext previous = controller->wan.phase;
    /* A confirmed Global Direct episode already owns a direct path. Reprove
     * empty tunnel policy and bind DNS to the replacement WAN snapshot. */
    const bool follow_dns = readback->sample == IANUS_WAN_SAMPLE_UP && fallback_intent_current(controller) &&
        (dns_changed || fallback_wan_changed(controller));
    const enum ianus_wan_transition_vnext transition =
        ianus_wan_vnext_observe(&controller->wan, readback->sample, readback->observed_ms);
    controller->wan_readback = *readback;
    controller->fallback.refresh_wan_dns = follow_dns && controller->wan.phase == IANUS_WAN_PHASE_UP;
    const bool starting_recovery = previous != IANUS_WAN_PHASE_RECOVERING &&
        controller->wan.phase == IANUS_WAN_PHASE_RECOVERING;
    const bool cancel_recovery = controller->wan_direct_recovery && readback->sample != IANUS_WAN_SAMPLE_UP &&
        (previous == IANUS_WAN_PHASE_RECOVERING || previous == IANUS_WAN_PHASE_UP);
    if (starting_recovery) controller->wan_direct_recovery = true;
    if (cancel_recovery)
        controller->wan_rebuild_pending = !controller->wan.outage_confirmed &&
            controller->states[controller->current].metadata.vpn_enabled;
    const bool first_up = controller->wan.phase == IANUS_WAN_PHASE_UP && !controller->wan_seen_up;
    const bool returned_before_outage = controller->wan.phase == IANUS_WAN_PHASE_UP &&
        (previous == IANUS_WAN_PHASE_DEGRADED || previous == IANUS_WAN_PHASE_UNCONFIRMED) &&
        controller->wan_seen_up;
    const bool restored_before_outage = returned_before_outage &&
        (!controller->awg_live.confirmed || controller->intent.has_target);
    if (first_up) controller->wan_seen_up = true;
    const bool depends_on_new_wan = readback->sample == IANUS_WAN_SAMPLE_UP &&
        controller->last_verified_wan.sample == IANUS_WAN_SAMPLE_UP &&
        !same_wan_dns_view(&controller->last_verified_wan, readback);
    const bool changed_wan_path = depends_on_new_wan &&
        !same_wan_path(&controller->last_verified_wan, readback);
    const bool changed_resolvers = depends_on_new_wan && readback->dns_confirmed &&
        !same_wan_resolvers(&controller->last_verified_wan, readback);
    if (readback->sample == IANUS_WAN_SAMPLE_UP) controller->last_verified_wan = *readback;
    const bool crossed_up = (previous == IANUS_WAN_PHASE_UP) != (controller->wan.phase == IANUS_WAN_PHASE_UP);
    /* Expiry opens AWG admission. The same already-proved WAN view does not
     * invalidate the Direct DNS restart or its in-flight confirmation. */
    const bool same_return_path = transition == IANUS_WAN_TRANSITION_REBUILD_POLICY && !dns_changed;
    if (!same_return_path &&
        (transition != IANUS_WAN_TRANSITION_NONE || depends_on_new_wan || crossed_up ||
            starting_recovery || cancel_recovery)) {
        if (controller->wan_revision == UINT64_MAX) {
            controller->runtime_unknown = true;
            return;
        }
        ++controller->wan_revision;
        if (controller->wan.phase != IANUS_WAN_PHASE_UP || changed_wan_path)
            controller->retained_wan_pending = false;
        if (returned_before_outage && !restored_before_outage && !changed_wan_path) {
            controller->retained_wan_pending = true;
            controller->retained_wan_retry_ms = 0u;
            controller->network_proof_until = 0u;
        }
    }
    if (depends_on_new_wan || previous != controller->wan.phase) {
        const struct ianus_event_vnext event = {
            .kind = IANUS_EVENT_WAN_CHANGED,
            .time_ms = readback->observed_ms,
            .wan_revision = controller->wan_revision,
            .wan_phase = controller->wan.phase,
            .resolver_count = (uint8_t)readback->dns_count,
            .path_changed = changed_wan_path,
            .dns_changed = changed_resolvers,
            .dns_confirmed = readback->dns_confirmed,
        };
        ianus_event_journal_vnext_offer(controller->event_journal, &event);
    }
    const bool recheck_off = controller->off_policy_unconfirmed &&
        !controller->states[controller->current].metadata.vpn_enabled && direct_dns_available(&controller->wan_readback) &&
        (dns_changed || starting_recovery || (crossed_up && !same_return_path));
    if (recheck_off || cancel_recovery || ((dns_changed || starting_recovery || (crossed_up && !same_return_path)) &&
        (direct_dns_allowed(controller) || quiesce_direct_dns(controller)))) schedule_direct_dns(controller);
    if (transition == IANUS_WAN_TRANSITION_RETIRE_AWG) {
        controller->wan_retirement_pending = true;
        controller->wan_rebuild_pending = false;
        (void)pthread_cond_signal(&controller->awg_changed);
    } else if (controller->executor_manager_fenced || controller->executor_publication_fenced) {
        /* Keep observing WAN and Direct. Only a current manager attach can
         * permit another AWG attempt during crash recovery. */
    } else if (transition == IANUS_WAN_TRANSITION_REBUILD_POLICY && controller->wan_direct_recovery) {
        controller->wan_rebuild_pending = controller->states[controller->current].metadata.vpn_enabled;
        (void)pthread_cond_signal(&controller->awg_changed);
    } else if (fallback_wan_changed(controller)) {
        if (controller->awg_work.pending && controller->awg_work.kind == AWG_RECHECK &&
            controller->awg_work.wan_revision != controller->wan_revision) {
            supersede_waiting_awg(controller);
            controller->application = IANUS_APPLICATION_SUPERSEDED;
            controller->apply_stage = IANUS_AWG_STAGE_NONE;
        }
    } else if (controller->wan_rebuild_pending) {
        if (controller->awg_work.pending && controller->awg_work.revision == controller->intent.revision)
            controller->awg_work.wan_revision = controller->wan_revision;
    } else if (controller->boot_intent_revision != 0u &&
               controller->boot_intent_revision == controller->intent.revision) {
        const uint64_t generation = controller->states[controller->current].metadata.generation;
        if (controller->wan.phase == IANUS_WAN_PHASE_UP && direct_dns_available(&controller->wan_readback) &&
            !controller->runtime_unknown && !controller->uncertain_publication &&
            controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED &&
            !controller->awg_work.pending && !controller->awg_busy.pending &&
            (controller->boot_attempt_wan_revision != controller->wan_revision ||
             controller->boot_attempt_generation != generation)) {
            controller->boot_attempt_wan_revision = controller->wan_revision;
            controller->boot_attempt_generation = generation;
            schedule_awg(controller, AWG_BOOT,
                (struct ianus_awg_profile_ref){0}, NULL);
        }
    } else if ((first_up || restored_before_outage || transition == IANUS_WAN_TRANSITION_REBUILD_POLICY ||
                (depends_on_new_wan && (!controller->awg_live.confirmed || controller->intent.has_target))) &&
               !controller->runtime_unknown &&
               !controller->uncertain_publication && controller->states[controller->current].metadata.vpn_enabled &&
               controller->ru_dataset == IANUS_IPV4_INPUT_CONFIRMED) {
        if (controller->awg_work.pending && controller->awg_work.revision == controller->intent.revision) {
            controller->awg_work.wan_revision = controller->wan_revision;
            (void)pthread_cond_signal(&controller->awg_changed);
        } else if (!controller->awg_busy.pending || controller->awg_busy.revision != controller->intent.revision) {
            if (controller->intent.has_target) {
                const struct ianus_awg_profile_ref target = { controller->intent.target, controller->intent.target_revision };
                schedule_awg(controller, AWG_MANUAL, target, NULL);
            } else {
                schedule_awg(controller, AWG_START,
                             (struct ianus_awg_profile_ref){0}, NULL);
            }
        }
    }
    if (crossed_up || (depends_on_new_wan && controller->retained_wan_pending))
        (void)pthread_cond_signal(&controller->awg_changed);
}

static void *wan_supervisor(void *argument)
{
    struct controller *controller = argument;
    struct ianus_wan_observer_vnext reader = {0};
    const enum ianus_ipv4_input_vnext dataset = ianus_native_load_ru(&reader, deadline_after(21000u));
    unsigned int ntp_contacts_left = NTP_WAN_READY_CONTACT_LIMIT;
    (void)pthread_mutex_lock(&controller->lock);
    controller->ru_dataset = dataset;
    while (!controller->awg_shutdown) {
        (void)pthread_mutex_unlock(&controller->lock);
        struct ianus_wan_readback_vnext readback;
        ianus_wan_observer_vnext_read(&reader, deadline_after(1500u), &readback);
        (void)pthread_mutex_lock(&controller->lock);
        if (controller->awg_shutdown) break;
        reconcile_wan(controller, &readback);
        /* The native provider may still be starting. Retry only the local
         * notification until it acknowledges delivery or the budget runs out. */
        if (ntp_contacts_left && wan_dns_available(controller) && direct_dns_current(controller) &&
            (controller->wan.phase == IANUS_WAN_PHASE_UP || controller->wan.phase == IANUS_WAN_PHASE_RECOVERING)) {
            --ntp_contacts_left;
            (void)pthread_mutex_unlock(&controller->lock);
            if (ianus_ntp_history_vnext_wan_ready(deadline_after(150u))) ntp_contacts_left = 0u;
            (void)pthread_mutex_lock(&controller->lock);
            if (controller->awg_shutdown) break;
        }
        struct timespec next;
        if (clock_gettime(CLOCK_MONOTONIC, &next) != 0) break;
        next.tv_sec += 2;
        (void)pthread_cond_timedwait(&controller->wan_changed, &controller->lock, &next);
    }
    if (reader.pending_child != 0) controller->runtime_unknown = true;
    controller->wan_running = false;
    (void)pthread_cond_signal(&controller->clients_closed);
    (void)pthread_mutex_unlock(&controller->lock);
    return NULL;
}

static bool supported_manager_command(enum ianus_command_kind kind)
{
    return kind == IANUS_COMMAND_RENAME || kind == IANUS_COMMAND_REORDER || kind == IANUS_COMMAND_ENABLE ||
        kind == IANUS_COMMAND_OFF || kind == IANUS_COMMAND_CONNECT || kind == IANUS_COMMAND_DELETE || is_capture(kind) ||
        policy_command(kind);
}

static unsigned int upload_body_end(int fd, uint64_t deadline)
{
    uint8_t extra;
    while (wait_fd(fd, POLLIN, deadline)) {
        ssize_t count = recv(fd, &extra, 1u, 0);
        if (count >= 0) return count == 0 ? 200u : 400u;
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return 400u;
    }
    return 408u;
}

static unsigned int prepare_upload(const uint8_t *body, size_t size, uid_t owner, uint64_t deadline,
                                   struct ianus_command *command, int *sealed)
{
    if (size < 4u) return 400u;
    const size_t name_size = ((size_t)body[0] << 8u) | (size_t)body[1];
    if (name_size == 0u || name_size > IANUS_METADATA_NAME_LIMIT || size <= 2u + name_size)
        return 400u;
    const size_t profile_size = size - 2u - name_size;
    if (profile_size > IANUS_CAPTURE_LIMIT)
        return 413u;

    *command = (struct ianus_command){ .kind = IANUS_COMMAND_CAPTURE_ADD };
    command->data.capture.name.length = name_size;
    memcpy(command->data.capture.name.bytes, body + 2u, name_size);
    if (!ianus_metadata_name_valid(&command->data.capture.name))
        return 400u;
    command->data.capture.size = (uint32_t)profile_size;
    const enum ianus_capture_result staged = ianus_capture_seal_upload(body + 2u + name_size,
        profile_size, owner, deadline, command->data.capture.sha256, sealed);
    if (staged == IANUS_CAPTURE_OK) return 200u;
    return staged == IANUS_CAPTURE_TIMEOUT ? 408u : 503u;
}

static void serve_upload(struct controller *controller, int fd, uint8_t *body, size_t size,
                         uint64_t deadline, struct ianus_command *command)
{
    int sealed = -1;
    unsigned int status = upload_body_end(fd, deadline);
    if (status == 200u)
        status = prepare_upload(body, size, controller->uid, deadline, command, &sealed);
    mbedtls_platform_zeroize(body, size);
    free(body);
    if (status == 200u) {
        execute(controller, fd, command, &sealed);
        if (sealed >= 0) (void)close(sealed);
    } else {
        abandon(controller, IANUS_COMMAND_CAPTURE_ADD);
        const char *outcome = status == 400u ? "invalid" : status == 413u ? "oversize" :
            status == 408u ? "incomplete" : "unavailable";
        reply_simple(fd, status, outcome);
    }
}

static void serve_mutation(struct controller *controller, int fd, const struct header *header)
{
    if (controller->manager_bridge && !supported_manager_command(header->kind)) {
        record_admission(controller, header->kind, IANUS_COMMAND_UNAVAILABLE, IANUS_AWG_EVENT_REASON_REJECTED);
        reply_simple(fd, 503u, "unavailable");
        return;
    }
    if (controller->manager_bridge && (is_capture(header->kind) || header->kind == IANUS_COMMAND_DELETE))
        manager_retry_content_release(controller);
    if (!reserve(controller, header->kind)) {
        reply_simple(fd, 409u, "busy");
        return;
    }
    uint8_t *body = malloc(header->bytes);
    struct ianus_command *commands = malloc((header->upload ? 1u : 2u) * sizeof(*commands));
    if (body == NULL || commands == NULL) {
        abandon(controller, header->kind);
        record_admission(controller, header->kind, IANUS_COMMAND_UNAVAILABLE, IANUS_AWG_EVENT_REASON_RESOURCE_UNAVAILABLE);
        reply_simple(fd, 503u, "unavailable");
    } else {
        char ready[] = "100\n";
        uint64_t deadline = deadline_after(INPUT_TIME_MS);
        if (transfer(fd, ready, sizeof(ready) - 1u, deadline, true) &&
            transfer(fd, body, header->bytes, deadline, false)) {
            if (header->upload) {
                serve_upload(controller, fd, body, header->bytes, deadline, &commands[0]);
                body = NULL;
            } else {
                enum ianus_command_codec_result decoded = ianus_command_decode(header->kind, body, header->bytes,
                                                                           &commands[0], &commands[1]);
                free(body);
                body = NULL;
                if (decoded == IANUS_COMMAND_CODEC_OK) execute(controller, fd, &commands[0], NULL);
                else {
                    abandon(controller, header->kind);
                    record_admission(controller, header->kind, IANUS_COMMAND_INVALID, IANUS_AWG_EVENT_REASON_REJECTED);
                    reply_simple(fd, 400u, decoded == IANUS_COMMAND_CODEC_PARSE ? "parse" : "invalid");
                }
            }
        } else {
            if (header->upload) mbedtls_platform_zeroize(body, header->bytes);
            abandon(controller, header->kind);
            record_admission(controller, header->kind, IANUS_COMMAND_TIMEOUT, IANUS_AWG_EVENT_REASON_UNCONFIRMED);
            reply_simple(fd, 408u, "incomplete");
        }
    }
    free(body);
    free(commands);
}

static void client_closed(struct controller *controller)
{
    (void)pthread_mutex_lock(&controller->lock);
    --controller->clients;
    (void)pthread_cond_signal(&controller->clients_closed);
    (void)pthread_mutex_unlock(&controller->lock);
}

static void *serve_client(void *argument)
{
    struct client client = *(struct client *)argument;
    free(argument);
    char text[HEADER_LIMIT];
    struct header header = {0};
    unsigned int result = read_header(client.fd, text) ? parse_header(text, &header) : 400u;
    if (result != 200u) reply_simple(client.fd, result, result == 413u ? "oversize" : "invalid");
    else if (header.route == ROUTE_STATUS) serve_status(client.controller, client.fd);
    else if (header.route == ROUTE_RESULT) serve_result(client.controller, client.fd, header.id);
    else if (header.route == ROUTE_EVENTS) serve_events(client.controller, client.fd, header.events_before);
    else serve_mutation(client.controller, client.fd, &header);
    (void)close(client.fd);
    client_closed(client.controller);
    return NULL;
}

static void dispatch_client(struct controller *controller, int fd, pthread_attr_t *attributes)
{
    struct ucred peer;
    socklen_t length = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0 || length != sizeof(peer) ||
        peer.uid != controller->uid) {
        (void)close(fd);
        return;
    }
    (void)pthread_mutex_lock(&controller->lock);
    bool capacity = controller->clients < MAX_CLIENTS;
    if (capacity) ++controller->clients;
    (void)pthread_mutex_unlock(&controller->lock);
    if (!capacity) {
        static const char busy[] = "409\n{\"outcome\":\"busy\"}\n";
        (void)send(fd, busy, sizeof(busy) - 1u, MSG_NOSIGNAL);
        (void)close(fd);
        return;
    }
    struct client *client = malloc(sizeof(*client));
    if (client != NULL) {
        *client = (struct client){ controller, fd };
        pthread_t thread;
        sigset_t signals, old_mask;
        (void)sigemptyset(&signals);
        (void)sigaddset(&signals, SIGTERM);
        (void)sigaddset(&signals, SIGINT);
        if (pthread_sigmask(SIG_BLOCK, &signals, &old_mask) == 0) {
            int started = pthread_create(&thread, attributes, serve_client, client);
            (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
            if (started == 0) return;
        }
    }
    free(client);
    (void)close(fd);
    client_closed(controller);
}

static int private_directory_at(int parent, const char *name, uid_t uid)
{
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat value;
    if (fd >= 0 && (fstat(fd, &value) != 0 || value.st_uid != uid || (value.st_mode & 07777u) != 0700u)) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int open_listener(int run)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = SOCKET_NAME };
    /* fchdir binds the listener to the held private directory, independent of a
     * later pathname check. This is done once, before starting any threads. */
    if (fchdir(run) != 0) return -1;
    struct stat old;
    if (fstatat(run, SOCKET_NAME, &old, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(old.st_mode) || old.st_uid != geteuid() || unlinkat(run, SOCKET_NAME, 0) != 0) return -1;
    } else if (errno != ENOENT) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, (int)MAX_CLIENTS) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static bool initialize_locks(struct controller *controller)
{
    pthread_condattr_t attributes;
    if (pthread_mutex_init(&controller->lock, NULL) != 0 ||
        pthread_mutex_init(&controller->writer_lock, NULL) != 0 || pthread_condattr_init(&attributes) != 0)
        return false;
    bool ready = pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC) == 0 &&
                 pthread_cond_init(&controller->clients_closed, &attributes) == 0 &&
                 pthread_cond_init(&controller->awg_changed, &attributes) == 0;
    ready = ready && pthread_cond_init(&controller->wan_changed, &attributes) == 0;
    (void)pthread_condattr_destroy(&attributes);
    return ready;
}

static bool pending_threads(const struct controller *controller)
{
    if (controller->wan_running) return true;
    return controller->clients != 0u || controller->awg_running;
}

static bool wait_clients(struct controller *controller)
{
    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) return false;
    deadline.tv_sec += STOP_TIME_S;
    (void)pthread_mutex_lock(&controller->lock);
    int wait_result = 0;
    while (pending_threads(controller) && wait_result == 0)
        wait_result = pthread_cond_timedwait(&controller->clients_closed, &controller->lock, &deadline);
    bool empty = !pending_threads(controller);
    (void)pthread_mutex_unlock(&controller->lock);
    return empty;
}

static bool start_supervisor(struct controller *controller, pthread_attr_t *attributes,
                             void *(*entry)(void *), bool *running)
{
    sigset_t signals, former;
    (void)sigemptyset(&signals);
    (void)sigaddset(&signals, SIGTERM);
    (void)sigaddset(&signals, SIGINT);
    if (pthread_sigmask(SIG_BLOCK, &signals, &former) != 0) return false;
    pthread_t thread;
    *running = true;
    int started = pthread_create(&thread, attributes, entry, controller);
    (void)pthread_sigmask(SIG_SETMASK, &former, NULL);
    if (started != 0) *running = false;
    return started == 0;
}

static void attach_network_custody(struct controller *controller)
{
    const bool proposed_closed = recover_slot(controller, IANUS_AWG_PROPOSED, &controller->awg_proposed);
    const bool live_closed = recover_slot(controller, IANUS_AWG_LIVE, &controller->awg_live);
    const bool retiring_closed = recover_slot(controller, IANUS_AWG_RETIRING, &controller->awg_retiring);
    controller->runtime_unknown = !proposed_closed || !live_closed || !retiring_closed;
    struct ianus_awg_instance namespace_identity;
    if (!ianus_awg_runtime_reserve(1u, &namespace_identity) ||
        ianus_ipv4_nft_recovery_absence(&controller->recovery.guard, namespace_identity.namespace_device,
            namespace_identity.namespace_inode, deadline_after(2000u)) != IANUS_IPV4_NFT_RETIRED)
        controller->runtime_unknown = true;
    controller->orphaned_network = controller->runtime_unknown;
    if (controller->states[controller->current].metadata.vpn_enabled) {
        controller->intent.revision = 1u;
        controller->boot_intent_revision = controller->intent.revision;
    }
    if (controller->runtime_unknown) controller->application = IANUS_APPLICATION_UNKNOWN;
}

static bool attach_settings_writer(struct controller *controller, int root,
    struct ianus_store_readback *readback)
{
    return ianus_registry_store_open(&controller->store, root, controller->uid, &controller->store_workspace) &&
        ianus_registry_store_attach(&controller->store, &controller->writer,
            &controller->states[controller->current], readback);
}

struct manager_bridge {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    struct ianus_manager_publication_vnext publication;
    struct ianus_executor_ipc_message_vnext outbound;
    struct ianus_executor_ipc_message_vnext response;
    uint64_t transport_deadline;
    uint64_t ordinal;
    uint64_t publication_sequence;
    uint64_t status_deadline;
    int status_fd;
    enum ianus_executor_ipc_result_vnext sent;
    enum ianus_command_application application;
    bool queued;
    bool reported;
    bool replied;
    bool closed;
};

struct executor_registry_view {
    struct controller *controller;
    int settings;
    bool writer;
    bool started;
    bool reconstructing;
    unsigned int verified_slot;
    uint64_t incident;
    uint64_t ticket;
    struct ianus_store_readback verified_registry;
    struct ianus_executor_publication_vnext publication;
    struct ianus_executor_ipc_message_vnext pending_prepare;
    struct ianus_command_intent prior_intent;
    struct ianus_metadata_id prior_live;
    pthread_attr_t *client_threads;
};

static bool manager_bridge_init(struct manager_bridge *bridge)
{
    bridge->status_fd = -1;
    pthread_condattr_t options;
    if (pthread_mutex_init(&bridge->lock, NULL) != 0 || pthread_condattr_init(&options) != 0) return false;
    const bool initialized = pthread_condattr_setclock(&options, CLOCK_MONOTONIC) == 0 &&
        pthread_cond_init(&bridge->changed, &options) == 0;
    (void)pthread_condattr_destroy(&options);
    return initialized;
}

#define EXECUTOR_STATUS_TIME_MS UINT64_C(750)

static char *manager_read_projection(struct controller *controller, size_t *length)
{
    struct manager_bridge *bridge = controller->manager_bridge;
    int endpoints[2];
    char *native = NULL;
    *length = 0u;
    const uint64_t deadline = deadline_after(EXECUTOR_STATUS_TIME_MS);
    if (deadline && socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, endpoints) == 0) {
        (void)pthread_mutex_lock(&bridge->lock);
        const bool admitted = !bridge->closed && bridge->status_fd < 0;
        if (admitted) {
            bridge->status_fd = endpoints[1];
            bridge->status_deadline = deadline;
        }
        (void)pthread_mutex_unlock(&bridge->lock);
        if (admitted) {
            native = malloc(IANUS_EXECUTOR_STATUS_VNEXT_LIMIT);
            if (native)
                (void)ianus_executor_status_vnext_read(endpoints[0], deadline, native,
                    IANUS_EXECUTOR_STATUS_VNEXT_LIMIT, length);
        } else {
            (void)close(endpoints[1]);
        }
        (void)close(endpoints[0]);
    }
    return native;
}

static bool manager_decode_content(const char *data, size_t length, uint64_t generation, uint64_t revision,
    struct ianus_executor_content_vnext *custody)
{
    if (!data || !length) return false;
    json_t *json = json_loadb(data, length, JSON_REJECT_DUPLICATES, NULL);
    const bool known = json && ianus_executor_content_vnext_extract(json, generation, revision, custody);
    json_decref(json);
    return known;
}

static bool manager_content(struct controller *controller, uint64_t generation, uint64_t revision,
    struct ianus_executor_content_vnext *custody)
{
    size_t length;
    char *native = manager_read_projection(controller, &length);
    const bool known = manager_decode_content(native, length, generation, revision, custody);
    free(native);
    return known;
}

static void manager_release_observed_content(struct controller *controller, const char *data, size_t length)
{
    if (!data || !length || pthread_mutex_trylock(&controller->writer_lock) != 0) return;
    const struct ianus_writer_owned retired = controller->writer.replaced_object;
    const struct ianus_registry_state *current = &controller->states[controller->current];
    struct ianus_executor_content_vnext custody;
    (void)pthread_mutex_lock(&controller->lock);
    const uint64_t revision = controller->intent.revision;
    const bool ready = controller->blocked_content && !controller->uncertain_publication &&
        !controller->writer.candidate_object.occupied && retired.occupied;
    (void)pthread_mutex_unlock(&controller->lock);
    bool released = ready && manager_decode_content(data, length, current->metadata.generation, revision, &custody);
    for (size_t i = 0u; released && i < custody.held_count; ++i)
        if (same_profile(retired.file.object, custody.held[i])) released = false;
    for (size_t i = 0u; released && i < current->metadata.count; ++i)
        if (same_profile(retired.file.object, current->metadata.profiles[i].content.object)) released = false;
    if (released && ianus_registry_writer_release_object(&controller->writer, retired.file, retired.identity,
            retired.release_ticket) == IANUS_WRITER_CLEANED) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->blocked_content = false;
        (void)pthread_mutex_unlock(&controller->lock);
    }
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static void manager_retry_content_release(struct controller *controller)
{
    (void)pthread_mutex_lock(&controller->lock);
    const bool blocked = controller->blocked_content && !controller->uncertain_publication;
    (void)pthread_mutex_unlock(&controller->lock);
    if (!blocked) return;
    size_t length;
    char *native = manager_read_projection(controller, &length);
    manager_release_observed_content(controller, native, length);
    free(native);
}

static char *manager_status(struct controller *controller)
{
    size_t length;
    char *native = manager_read_projection(controller, &length);
    manager_release_observed_content(controller, native, length);
    char *base = encode_status(controller);
    char *composed = base && length ? ianus_executor_status_vnext_compose(base, strlen(base), native, length) : NULL;
    free(native);
    if (!composed) return base;
    free(base);
    return composed;
}

static enum ianus_executor_ipc_result_vnext manager_exchange(struct manager_bridge *bridge,
    const struct ianus_executor_ipc_message_vnext *message, enum ianus_executor_ipc_kind_vnext expected,
    uint64_t deadline, uint64_t *ordinal, struct ianus_executor_ipc_message_vnext *response)
{
    const struct timespec until = { .tv_sec = (time_t)(deadline / 1000u),
        .tv_nsec = (long)(deadline % 1000u) * 1000000L };
    (void)pthread_mutex_lock(&bridge->lock);
    if (bridge->closed) {
        (void)pthread_mutex_unlock(&bridge->lock);
        return IANUS_EXECUTOR_IPC_CLOSED;
    }
    bridge->outbound = *message;
    bridge->transport_deadline = deadline;
    bridge->queued = true;
    bridge->reported = false;
    bridge->replied = false;
    bridge->ordinal = 0u;
    int wait = 0;
    while (!bridge->closed && (!bridge->reported || (bridge->sent == IANUS_EXECUTOR_IPC_OK && !bridge->replied)) &&
        wait == 0) wait = pthread_cond_timedwait(&bridge->changed, &bridge->lock, &until);
    bridge->queued = false;
    *ordinal = bridge->ordinal;
    enum ianus_executor_ipc_result_vnext result = bridge->reported ? bridge->sent : IANUS_EXECUTOR_IPC_EXPIRED;
    if (result == IANUS_EXECUTOR_IPC_OK) {
        const bool expected_kind = bridge->response.kind == expected ||
            (expected == IANUS_EXECUTOR_IPC_PUBLICATION_GRANT &&
             bridge->response.kind == IANUS_EXECUTOR_IPC_PUBLICATION_BUSY);
        if (bridge->replied && expected_kind && bridge->response.response_to == *ordinal &&
            bridge->response.operation.value == message->operation.value) *response = bridge->response;
        else result = bridge->closed ? IANUS_EXECUTOR_IPC_CLOSED : IANUS_EXECUTOR_IPC_EXPIRED;
    }
    if (result != IANUS_EXECUTOR_IPC_OK && (!bridge->reported || *ordinal != 0u)) bridge->closed = true;
    (void)pthread_mutex_unlock(&bridge->lock);
    return result;
}

static enum ianus_executor_ipc_result_vnext manager_claim(void *context,
    const struct ianus_executor_ipc_message_vnext *request, uint64_t *ordinal,
    struct ianus_executor_ipc_message_vnext *grant)
{
    return manager_exchange(context, request, IANUS_EXECUTOR_IPC_PUBLICATION_GRANT,
        request->publication.expires_ms, ordinal, grant);
}

static enum ianus_executor_ipc_result_vnext manager_observe(void *context,
    const struct ianus_executor_ipc_message_vnext *message, uint64_t deadline)
{
    struct ianus_executor_ipc_message_vnext resolved;
    uint64_t ordinal;
    struct manager_bridge *bridge = context;
    const enum ianus_executor_ipc_result_vnext observed =
        manager_exchange(bridge, message, IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED, deadline, &ordinal, &resolved);
    bridge->application = observed == IANUS_EXECUTOR_IPC_OK ? resolved.application : IANUS_APPLICATION_UNKNOWN;
    return observed;
}

static uint64_t publication_window(enum ianus_command_kind command, uint64_t prior_intent,
                                   uint64_t candidate_intent)
{
    /* CONNECT and inactive DELETE can wait longer for native work to finish.
     * The executor still validates the target before granting the fence. */
    const bool inactive_delete = command == IANUS_COMMAND_DELETE && prior_intent == candidate_intent;
    return command == IANUS_COMMAND_CONNECT || inactive_delete ? NETWORK_DRAIN_PUBLICATION_MS : INPUT_TIME_MS;
}

static enum ianus_command_outcome publish_manager_command(struct controller *controller,
    const struct ianus_registry_state *current, const struct ianus_registry_state *next,
    const struct ianus_command_intent *intent, struct ianus_writer_bytes original,
    const struct ianus_command *command, struct ianus_command_result *operation_result)
{
    struct manager_bridge *bridge = controller->manager_bridge;
    const uint64_t command_sequence = operation_result->id.sequence;
    const uint64_t window = publication_window(command->kind, controller->intent.revision, intent->revision);
    /* Leave room in the HTTP relay's 10-second reply budget for the custody read
     * and sending the result. */
    const uint64_t observation = window == NETWORK_DRAIN_PUBLICATION_MS ?
        NETWORK_DRAIN_OBSERVATION_MS : INPUT_TIME_MS;
    const uint64_t expires = deadline_after(window);
    if (expires == 0u || expires > UINT64_MAX - observation || bridge->publication_sequence == UINT64_MAX)
        return IANUS_COMMAND_UNAVAILABLE;
    const struct ianus_executor_effect_key_vnext key = {
        .executor_runtime_id = controller->manager_effects.runtime_id, .operation_sequence = command_sequence,
        .generation = next ? next->metadata.generation : current->metadata.generation,
        .intent_revision = intent->revision,
    };
    (void)pthread_mutex_lock(&controller->lock);
    const bool admitted = ianus_executor_effect_expect(&controller->manager_effects, &key, operation_result->id);
    (void)pthread_mutex_unlock(&controller->lock);
    if (!admitted) {
        record_publication_busy(controller, operation_result, IANUS_AWG_EVENT_REASON_TRACKING_BUSY);
        return IANUS_COMMAND_BUSY;
    }
    const uint64_t operation = ++bridge->publication_sequence;
    struct ianus_manager_publication_request_vnext request = {
        .current = current, .candidate = next, .original = original, .encoded = controller->encoded,
        .capacity = sizeof(controller->encoded), .operation = operation, .command_sequence = command_sequence,
        .prior_intent = controller->intent.revision,
        .candidate_intent = intent->revision, .expires_ms = expires, .observation_deadline_ms = expires + observation,
        .command = command->kind,
    };
    if (command->kind == IANUS_COMMAND_CONNECT) {
        request.target = command->data.connect.profile_id;
        request.target_revision = command->data.connect.expected_revision;
    } else if (command->kind == IANUS_COMMAND_DELETE) {
        request.target = command->data.metadata.data.remove.id;
        request.target_revision = command->data.metadata.data.remove.expected_revision;
    } else if (command->kind == IANUS_COMMAND_CAPTURE_REPLACE) {
        request.target = command->data.capture.profile_id;
        request.target_revision = command->data.capture.expected_revision;
    }
    const struct ianus_manager_publication_port_vnext port = {
        .context = bridge, .claim = manager_claim, .observe = manager_observe,
    };
    const struct ianus_manager_publication_result_vnext result = ianus_manager_publication_vnext_run(
        &bridge->publication, &controller->store, &controller->writer, &request, &port);
    if (result.observation_submitted)
        (void)ianus_manager_publication_vnext_confirm(&bridge->publication, operation, result.prepare_ordinal,
            result.grant_ordinal, result.outcome);
    if (result.denied_busy) {
        /* The executor records the blocker when it denies CONNECT. */
        if (command->kind != IANUS_COMMAND_CONNECT)
            record_publication_busy(controller, operation_result, IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY);
        return IANUS_COMMAND_BUSY;
    }
    if (result.outcome == IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED)
        operation_result->application = result.observation_submitted ? bridge->application : IANUS_APPLICATION_UNKNOWN;
    if (result.writer_called) {
        const enum ianus_command_outcome outcome = ianus_command_writer_outcome(result.writer_outcome);
        if (outcome == IANUS_COMMAND_BUSY)
            record_publication_busy(controller, operation_result, IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY);
        return outcome;
    }
    if (result.intent_only && result.outcome == IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED)
        return result.observation_submitted ? IANUS_COMMAND_INTENT : IANUS_COMMAND_UNKNOWN;
    return IANUS_COMMAND_NOT_SAVED;
}

static bool manager_take_client(void *context, int fd)
{
    struct executor_registry_view *view = context;
    struct manager_bridge *bridge = view->controller->manager_bridge;
    (void)pthread_mutex_lock(&bridge->lock);
    const bool live = !bridge->closed;
    (void)pthread_mutex_unlock(&bridge->lock);
    if (!live) return false;
    dispatch_client(view->controller, fd, view->client_threads);
    return true;
}

static bool manager_native_attached(void *context, uint64_t intent_revision)
{
    struct controller *controller = ((struct executor_registry_view *)context)->controller;
    controller->intent.revision = intent_revision;
    return true;
}

static bool manager_alive(void *context)
{
    struct manager_bridge *bridge = ((struct executor_registry_view *)context)->controller->manager_bridge;
    (void)pthread_mutex_lock(&bridge->lock);
    const bool live = !bridge->closed;
    (void)pthread_mutex_unlock(&bridge->lock);
    return live;
}

static bool manager_input(void *context, const struct ianus_executor_ipc_message_vnext *message)
{
    struct executor_registry_view *view = context;
    struct controller *controller = view->controller;
    if (message->kind == IANUS_EXECUTOR_IPC_NATIVE_APPLICATION) {
        const struct ianus_executor_effect_vnext effect = {
            .key = { controller->manager_effects.runtime_id, message->operation.value,
                message->generation.value, message->stamp.value },
            .application = message->application,
        };
        uint64_t now;
        (void)pthread_mutex_lock(&controller->lock);
        const bool matched = monotonic_ms(&now) && ianus_executor_effect_observe(&controller->manager_effects,
            &controller->ledger, &effect, now);
        if (matched && message->application != IANUS_APPLICATION_UNKNOWN &&
            controller->intent.revision == message->stamp.value) {
            struct ianus_command_result result;
            const struct ianus_command_id id = { controller->ledger.epoch, message->operation.value };
            if (ianus_command_lookup(&controller->ledger, id, now, &result) &&
                (result.kind == IANUS_COMMAND_CONNECT || result.kind == IANUS_COMMAND_CAPTURE_REPLACE))
                controller->intent.has_target = false;
        }
        (void)pthread_mutex_unlock(&controller->lock);
        return matched;
    }
    struct manager_bridge *bridge = controller->manager_bridge;
    (void)pthread_mutex_lock(&bridge->lock);
    const bool valid = !bridge->closed && bridge->reported && bridge->sent == IANUS_EXECUTOR_IPC_OK &&
        !bridge->replied && message->response_to == bridge->ordinal &&
        message->operation.value == bridge->outbound.operation.value;
    if (valid) {
        bridge->response = *message;
        bridge->replied = true;
        (void)pthread_cond_signal(&bridge->changed);
    }
    (void)pthread_mutex_unlock(&bridge->lock);
    return valid;
}

static bool manager_next_output(void *context, struct ianus_executor_ipc_message_vnext *message, uint64_t *deadline)
{
    struct manager_bridge *bridge = ((struct executor_registry_view *)context)->controller->manager_bridge;
    (void)pthread_mutex_lock(&bridge->lock);
    const bool queued = !bridge->closed && (bridge->queued || bridge->status_fd >= 0);
    if (queued && bridge->queued) {
        *message = bridge->outbound;
        *deadline = bridge->transport_deadline;
        bridge->queued = false;
    } else if (queued) {
        *message = (struct ianus_executor_ipc_message_vnext) {
            .kind = IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY, .client = bridge->status_fd,
            .stamp = { bridge->status_deadline },
        };
        *deadline = bridge->status_deadline;
        bridge->status_fd = -1;
    }
    (void)pthread_mutex_unlock(&bridge->lock);
    return queued;
}

static void manager_sent(void *context, enum ianus_executor_ipc_result_vnext result, uint64_t ordinal)
{
    struct manager_bridge *bridge = ((struct executor_registry_view *)context)->controller->manager_bridge;
    (void)pthread_mutex_lock(&bridge->lock);
    bridge->reported = true;
    bridge->sent = result;
    bridge->ordinal = ordinal;
    (void)pthread_cond_signal(&bridge->changed);
    (void)pthread_mutex_unlock(&bridge->lock);
}

static void manager_closed(void *context)
{
    struct manager_bridge *bridge = ((struct executor_registry_view *)context)->controller->manager_bridge;
    (void)pthread_mutex_lock(&bridge->lock);
    bridge->closed = true;
    if (bridge->status_fd >= 0) {
        (void)close(bridge->status_fd);
        bridge->status_fd = -1;
    }
    (void)pthread_cond_broadcast(&bridge->changed);
    (void)pthread_mutex_unlock(&bridge->lock);
}

static bool executor_registry_read(struct executor_registry_view *view, struct ianus_store_readback *readback)
{
    struct controller *controller = view->controller;
    if (view->writer) return attach_settings_writer(controller, view->settings, readback);
    (void)pthread_mutex_lock(&controller->writer_lock);
    view->verified_slot = 1u - controller->current;
    const bool loaded = ianus_registry_store_read_published_at(view->settings, controller->uid,
        &controller->store_workspace, &controller->states[view->verified_slot], readback) == IANUS_STORE_READ_OK;
    (void)pthread_mutex_unlock(&controller->writer_lock);
    return loaded;
}

static bool executor_exact_command(struct executor_registry_view *view, struct ianus_registry_state *next,
    const struct ianus_executor_ipc_publication_vnext *publication, const struct ianus_writer_fingerprint *observed,
    struct ianus_executor_command_delta_vnext *delta)
{
    struct controller *controller = view->controller;
    const struct ianus_registry_state *former = &controller->states[controller->current];
    *delta = (struct ianus_executor_command_delta_vnext){0};
    if (publication->command == IANUS_COMMAND_CONNECT) {
        const struct ianus_command connect = { .kind = IANUS_COMMAND_CONNECT,
            .data.connect = { publication->target, publication->target_revision },
        };
        if (ianus_command_prepare(former, &view->prior_intent, &connect, next, &delta->intent) != IANUS_COMMAND_INTENT)
            return false;
    } else if (!ianus_executor_command_vnext_verify(publication->command, former, next, &view->prior_intent,
        (view->prior_live.high || view->prior_live.low) ? &view->prior_live : NULL,
        observed, controller->encoded, sizeof(controller->encoded), delta)) return false;
    if (publication->command == IANUS_COMMAND_DELETE &&
        find_profile(&next->metadata, publication->target)) return false;
    if (publication->command == IANUS_COMMAND_CAPTURE_REPLACE &&
        !same_profile(delta->capture_profile, publication->target)) return false;
    return delta->intent.revision == publication->candidate_intent;
}

static bool executor_target_current(const struct controller *controller,
    const struct ianus_executor_ipc_publication_vnext *publication)
{
    const enum ianus_command_kind kind = publication->command;
    if (kind != IANUS_COMMAND_CONNECT && kind != IANUS_COMMAND_DELETE && kind != IANUS_COMMAND_CAPTURE_REPLACE)
        return true;
    const struct ianus_metadata_model *metadata = &controller->states[controller->current].metadata;
    const struct ianus_metadata_profile *profile = find_profile(metadata, publication->target);
    if (!profile || profile->revision != publication->target_revision) return false;
    const bool live = controller->awg_live.present && same_profile(controller->awg_live.profile.id, profile->id);
    const bool target = controller->intent.has_target && same_profile(controller->intent.target, profile->id);
    bool advances;
    if (kind == IANUS_COMMAND_CONNECT) {
        if (!metadata->vpn_enabled) return false;
        advances = true;
    } else if (kind == IANUS_COMMAND_DELETE) {
        advances = live || target;
    } else {
        advances = metadata->vpn_enabled && (controller->intent.has_target ? target : live);
    }
    return (!advances || controller->intent.revision < UINT64_MAX) &&
        publication->candidate_intent == controller->intent.revision + (advances ? 1u : 0u);
}

/* Caller holds controller->lock. Wake a worker waiting to start health once
 * the queued CONNECT has been resolved or its manager has disconnected. */
static void executor_set_connect_wait(struct controller *controller, uint64_t until)
{
    if (controller->executor_connect_wait_until && !until) (void)pthread_cond_signal(&controller->awg_changed);
    controller->executor_connect_wait_until = until;
}

static enum ianus_awg_event_reason executor_connect_blocker(const struct controller *controller, bool same_target)
{
    if (controller->executor_reboot_required) return IANUS_AWG_EVENT_REASON_PUBLICATION_REBOOT_REQUIRED;
    if (!same_target) return IANUS_AWG_EVENT_REASON_PUBLICATION_TARGET_CHANGED;
    if (controller->runtime_unknown) return IANUS_AWG_EVENT_REASON_PUBLICATION_RUNTIME_UNKNOWN;
    if (controller->wan_retirement_pending) return IANUS_AWG_EVENT_REASON_PUBLICATION_WAN_RETIREMENT;
    if (controller->awg_busy.pending) return IANUS_AWG_EVENT_REASON_PUBLICATION_AWG_ACTIVE;
    if (controller->awg_work.pending) return IANUS_AWG_EVENT_REASON_PUBLICATION_AWG_PENDING;
    if (controller->dns_pending) return IANUS_AWG_EVENT_REASON_PUBLICATION_DNS_PENDING;
    if (controller->executor_provider_active) return IANUS_AWG_EVENT_REASON_PUBLICATION_PROVIDER_ACTIVE;
    return IANUS_AWG_EVENT_REASON_PUBLICATION_BUSY;
}

static bool executor_grant_publication(struct executor_registry_view *view,
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_ipc_message_vnext *request,
    uint64_t deadline)
{
    struct controller *controller = view->controller;
    uint64_t now;
    const uint64_t window = publication_window(request->publication.command, request->publication.prior_intent,
        request->publication.candidate_intent);
    if (!monotonic_ms(&now) || now >= deadline || driver->ipc.sent == UINT64_MAX ||
        now >= request->publication.expires_ms || request->publication.expires_ms - now > window ||
        !supported_manager_command(request->publication.command) ||
        ((request->publication.candidate_generation == request->publication.prior_generation) !=
         (request->publication.command == IANUS_COMMAND_CONNECT))) return false;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    const bool current = !controller->executor_manager_fenced && !view->publication.operation &&
        controller->states[controller->current].metadata.generation == request->publication.prior_generation &&
        controller->intent.revision == request->publication.prior_intent &&
        memcmp(view->publication.fingerprint.sha256, request->publication.prior_sha256,
            sizeof(view->publication.fingerprint.sha256)) == 0;
    const bool settled = !controller->runtime_unknown && !controller->awg_work.pending && !controller->awg_busy.pending &&
        !controller->executor_provider_active && !controller->dns_pending && !controller->wan_retirement_pending;
    /* OFF can revoke work already in flight. The publication fence denies
     * stale promotion, while the same native worker retains its exact cleanup. */
    const bool same_target = executor_target_current(controller, &request->publication);
    const bool can_fence = !controller->executor_reboot_required && same_target &&
        (settled || request->publication.command == IANUS_COMMAND_OFF);
    /* Observations and current native work can take a short time to drain.
     * Queue at most the exact PREPARE and keep enough monotonic time to
     * complete preflight and publication after the grant. */
    const bool defer = current && !can_fence && !controller->runtime_unknown && same_target &&
        !controller->executor_reboot_required &&
        request->publication.expires_ms - now > 2000u;
    const bool held = current && can_fence && ianus_executor_publication_vnext_begin(&view->publication, &driver->ipc.identity,
        request->operation.value, request->ordinal, &request->publication, now) == IANUS_EXECUTOR_PUBLICATION_HELD;
    if (held) {
        controller->executor_publication_fenced = true;
        view->prior_intent = controller->intent;
        view->prior_live = controller->awg_live.present ? controller->awg_live.profile.id : (struct ianus_metadata_id){0};
    }
    const bool granted = held && ianus_executor_publication_vnext_grant(&view->publication, &driver->ipc.identity,
        request->operation.value, request->ordinal, driver->ipc.sent + 1u, can_fence, now) ==
        IANUS_EXECUTOR_PUBLICATION_GRANTED;
    const bool connect = request->publication.command == IANUS_COMMAND_CONNECT;
    executor_set_connect_wait(controller, connect && defer ? request->publication.expires_ms : 0u);
    if (connect && current && !can_fence && !defer) {
        const struct ianus_command_result rejected = {
            .id.sequence = request->publication.command_sequence,
            .kind = IANUS_COMMAND_CONNECT, .outcome = IANUS_COMMAND_BUSY,
        };
        record_awg_result_locked(controller, &rejected, IANUS_APPLICATION_UNCHECKED,
            IANUS_AWG_EVENT_STAGE_PUBLICATION, executor_connect_blocker(controller, same_target),
            controller->wan_revision);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    if (defer) {
        view->pending_prepare = *request;
        return true;
    }
    view->pending_prepare.kind = 0;
    if (!current || (!granted && can_fence)) return false;
    struct ianus_executor_ipc_message_vnext response = *request;
    response.kind = granted ? IANUS_EXECUTOR_IPC_PUBLICATION_GRANT : IANUS_EXECUTOR_IPC_PUBLICATION_BUSY;
    response.response_to = request->ordinal;
    return ianus_executor_supervisor_vnext_send(driver, &response, deadline) == IANUS_EXECUTOR_IPC_OK;
}

static bool executor_resolve_publication(struct executor_registry_view *view,
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_ipc_message_vnext *message,
    uint64_t deadline)
{
    struct ianus_store_readback readback;
    if (message->publication.outcome == IANUS_EXECUTOR_IPC_PUBLICATION_UNCERTAIN ||
        !executor_registry_read(view, &readback)) return false;
    struct controller *controller = view->controller;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    struct ianus_registry_state *next = &controller->states[view->verified_slot];
    const struct ianus_registry_state *previous = &controller->states[controller->current];
    struct ianus_executor_command_delta_vnext delta;
    const bool verified = message->publication.outcome != IANUS_EXECUTOR_IPC_PUBLICATION_COMMITTED ||
        executor_exact_command(view, next, &message->publication, &readback.registry, &delta);
    uint64_t now;
    const enum ianus_executor_publication_result_vnext result =
        verified && monotonic_ms(&now) && now < deadline &&
            (now < message->publication.expires_ms || now - message->publication.expires_ms < INPUT_TIME_MS) ?
        ianus_executor_publication_vnext_resolve(&view->publication, &driver->ipc.identity,
            message->operation.value, message->response_to, &message->publication, IANUS_STORE_READ_OK,
            next->metadata.generation, &readback.registry, true, now) : IANUS_EXECUTOR_PUBLICATION_REFUSED;
    const bool settled = result == IANUS_EXECUTOR_PUBLICATION_COMMITTED || result == IANUS_EXECUTOR_PUBLICATION_ABORTED;
    struct ianus_command_result application = {
        .id = { driver->ipc.identity.runtime_id, message->publication.command_sequence },
        .kind = message->publication.command, .generation = next->metadata.generation,
        .outcome = message->publication.command == IANUS_COMMAND_CONNECT ? IANUS_COMMAND_INTENT : IANUS_COMMAND_SAVED,
        .application = IANUS_APPLICATION_UNCHECKED,
    };
    if (result == IANUS_EXECUTOR_PUBLICATION_COMMITTED) {
        controller->current = view->verified_slot;
        controller->executor_registry = readback.registry;
        if (delta.capture_reapply) {
            controller->intent = delta.intent;
            application.intent_revision = delta.intent.revision;
            schedule_awg(controller, AWG_REPLACEMENT,
                (struct ianus_awg_profile_ref){ delta.capture_profile, delta.capture_revision }, &application);
            hold_replacement_source(controller, previous,
                (struct ianus_awg_profile_ref){ delta.capture_profile, delta.capture_revision });
        } else {
            reconcile_committed_command(controller, previous, next, &delta.intent,
                application.kind, delta.removes_live, &application);
        }
        if (application.application != IANUS_APPLICATION_PENDING)
            record_awg_result_locked(controller, &application, application.application,
                IANUS_AWG_EVENT_STAGE_PUBLICATION, IANUS_AWG_EVENT_REASON_NONE, 0u);
    }
    if (settled) {
        controller->executor_publication_fenced = false;
        (void)pthread_cond_signal(&controller->awg_changed);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    if (!settled) return false;
    struct ianus_executor_ipc_message_vnext response = *message;
    response.kind = IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED;
    response.response_to = message->ordinal;
    response.application = application.application;
    return ianus_executor_supervisor_vnext_send(driver, &response, deadline) == IANUS_EXECUTOR_IPC_OK;
}

static bool executor_status_query(struct controller *controller, struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_ipc_message_vnext *message, uint64_t deadline);

static bool executor_control(void *context, struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_ipc_message_vnext *message, uint64_t deadline)
{
    struct executor_registry_view *view = context;
    if (message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE)
        return executor_grant_publication(view, driver, message, deadline);
    if (message->kind == IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED)
        return executor_resolve_publication(view, driver, message, deadline);
    if (message->kind == IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY)
        return executor_status_query(view->controller, driver, message, deadline);
    return false;
}

static bool executor_flush(void *context, struct ianus_executor_supervisor_vnext *driver, uint64_t deadline)
{
    struct executor_registry_view *view = context;
    struct controller *controller = view->controller;
    receive_journal_notices(controller);
    if (view->pending_prepare.kind) {
        const struct ianus_executor_ipc_message_vnext prepare = view->pending_prepare;
        if (!executor_grant_publication(view, driver, &prepare, deadline)) return false;
    }
    struct ianus_executor_effect_vnext effect;
    (void)pthread_mutex_lock(&controller->lock);
    const bool lost = controller->executor_effect_lost;
    const bool pending = ianus_executor_effect_queue_peek(&controller->executor_effects, &effect);
    (void)pthread_mutex_unlock(&controller->lock);
    if (lost || (pending && effect.key.executor_runtime_id != driver->ipc.identity.runtime_id)) return false;
    if (!pending) return true;
    const struct ianus_executor_ipc_message_vnext message = {
        .kind = IANUS_EXECUTOR_IPC_NATIVE_APPLICATION, .client = -1, .application = effect.application,
        .operation = { effect.key.operation_sequence }, .generation = { effect.key.generation },
        .stamp = { effect.key.intent_revision },
    };
    const enum ianus_executor_ipc_result_vnext sent = ianus_executor_supervisor_vnext_send(driver, &message, deadline);
    if (sent == IANUS_EXECUTOR_IPC_AGAIN || sent == IANUS_EXECUTOR_IPC_EXPIRED) return true;
    if (sent != IANUS_EXECUTOR_IPC_OK) return false;
    (void)pthread_mutex_lock(&controller->lock);
    const bool released = ianus_executor_effect_queue_pop(&controller->executor_effects, &effect);
    (void)pthread_mutex_unlock(&controller->lock);
    return released;
}

static bool executor_attachment(void *context, uint64_t deadline, struct ianus_executor_entry_proof *proof)
{
    struct executor_registry_view *view = context;
    struct ianus_store_readback readback;
    uint64_t now;
    if (!monotonic_ms(&now) || now >= deadline || !executor_registry_read(view, &readback) ||
        !readback.registry.present || !monotonic_ms(&now) || now >= deadline) return false;
    const unsigned int slot = view->writer ? view->controller->current : view->verified_slot;
    proof->generation.value = view->controller->states[slot].metadata.generation;
    if (view->writer) {
        struct controller *controller = view->controller;
        controller->blocked_registry = !clear_registry_temp(controller);
        controller->blocked_content = controller->writer.candidate_object.occupied ||
            controller->writer.replaced_object.occupied;
    }
    view->verified_registry = readback;
    memcpy(proof->registry_sha256, readback.registry.sha256, sizeof(proof->registry_sha256));
    return true;
}

static bool executor_status_payload(void *context, uint64_t deadline, char *payload, size_t capacity, size_t *size)
{
    struct executor_registry_view *view = context;
    uint64_t now;
    if (!monotonic_ms(&now) || now >= deadline) return false;
    char *encoded = encode_status(view->controller);
    if (!encoded) return false;
    const size_t length = strlen(encoded);
    const bool fits = length > 0u && length <= capacity && monotonic_ms(&now) && now < deadline;
    if (fits) {
        memcpy(payload, encoded, length);
        *size = length;
    }
    free(encoded);
    return fits;
}

struct executor_status_work {
    struct controller *controller;
    uint64_t deadline;
    int stream;
};

static void executor_status_exit(struct controller *controller, int stream)
{
    (void)pthread_mutex_lock(&controller->lock);
    controller->executor_status_running = false;
    (void)pthread_mutex_unlock(&controller->lock);
    /* A reader consumes the frame at EOF and can immediately request status again. */
    (void)close(stream);
    client_closed(controller);
}

static void *executor_status_worker(void *argument)
{
    const struct executor_status_work work = *(struct executor_status_work *)argument;
    free(argument);
    char *payload = encode_status_projection(work.controller, true);
    if (payload) (void)ianus_executor_status_vnext_write(work.stream, work.deadline, payload, strlen(payload));
    free(payload);
    executor_status_exit(work.controller, work.stream);
    return NULL;
}

static bool executor_status_query(struct controller *controller, struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_ipc_message_vnext *message, uint64_t deadline)
{
    struct ianus_executor_supervisor_projection_vnext projection;
    struct ucred peer;
    socklen_t size = sizeof(peer);
    if (ianus_executor_supervisor_vnext_project(driver, &projection) != IANUS_OPENWRT_SUPERVISOR_OK ||
        getsockopt(message->client, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer) ||
        peer.uid != controller->uid || peer.pid != projection.child_pid) return false;
    uint64_t now;
    if (!monotonic_ms(&now) || message->stamp.value <= now || message->stamp.value > deadline ||
        message->stamp.value - now > EXECUTOR_STATUS_TIME_MS) {
        (void)close(message->client);
        return true;
    }
    (void)pthread_mutex_lock(&controller->lock);
    const bool admitted = !controller->executor_status_running && controller->clients < MAX_CLIENTS;
    if (admitted) {
        ++controller->clients;
        controller->executor_status_running = true;
    }
    (void)pthread_mutex_unlock(&controller->lock);
    if (!admitted) {
        (void)close(message->client);
        return true;
    }
    struct executor_status_work *work = malloc(sizeof(*work));
    pthread_attr_t attr;
    if (work && pthread_attr_init(&attr) == 0) {
        *work = (struct executor_status_work){ controller, message->stamp.value, message->client };
        pthread_t worker;
        sigset_t signals, former;
        (void)sigemptyset(&signals);
        (void)sigaddset(&signals, SIGTERM);
        (void)sigaddset(&signals, SIGINT);
        bool started = false;
        if (pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0 &&
            pthread_sigmask(SIG_BLOCK, &signals, &former) == 0) {
            started = pthread_create(&worker, &attr, executor_status_worker, work) == 0;
            (void)pthread_sigmask(SIG_SETMASK, &former, NULL);
        }
        (void)pthread_attr_destroy(&attr);
        if (started) return true;
    }
    free(work);
    executor_status_exit(controller, message->client);
    return true;
}

static bool executor_boot_uuid(char uuid[38])
{
    const int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    const ssize_t length = read(fd, uuid, 38u);
    if (close(fd) != 0 || length != 37 || uuid[36] != '\n') return false;
    uuid[36] = '\0';
    return true;
}

static bool executor_boot_id(uint64_t *id)
{
    char uuid[38];
    return executor_boot_uuid(uuid) && ianus_openwrt_boot_id_v1_parse(uuid, id);
}

static bool executor_journal_identity(struct ianus_executor_journal_context_vnext *identity)
{
    char uuid[38];
    const char hex[] = "0123456789abcdef";
    struct ianus_awg_instance netns;
    uint64_t boot;
    if (!executor_boot_uuid(uuid) || !ianus_openwrt_boot_id_v1_parse(uuid, &boot) ||
        !ianus_awg_runtime_reserve(1u, &netns)) return false;
    *identity = (struct ianus_executor_journal_context_vnext) {
        .netns_dev = netns.namespace_device, .netns_ino = netns.namespace_inode,
    };
    size_t digit = 0u;
    for (size_t i = 0u; i < 36u; ++i) {
        if (uuid[i] == '-') continue;
        const char *value = strchr(hex, uuid[i]);
        if (!value) return false;
        const unsigned int shift = digit % 2u == 0u ? 4u : 0u;
        identity->boot_id[digit / 2u] |= (uint8_t)((unsigned int)(value - hex) << shift);
        ++digit;
    }
    return digit == 32u;
}

static bool executor_empty_reservation(struct controller *controller, uint64_t deadline, bool *waiting)
{
    if (!observe_awg_absence(controller)) return false;
    const uint64_t dev = controller->executor_journal.netns_dev;
    const uint64_t ino = controller->executor_journal.netns_ino;
    if (ianus_ipv4_runtime_observe_reservation_empty(dev, ino, deadline) != IANUS_IPV4_RUNTIME_CENSUS_EMPTY ||
        ianus_ipv4_nft_active_absence(&controller->network.nft, dev, ino, deadline) != IANUS_IPV4_NFT_RETIRED ||
        ianus_ipv4_nft_recovery_absence(&controller->recovery.guard, dev, ino, deadline) != IANUS_IPV4_NFT_RETIRED)
        return false;
    const enum ianus_fw4_lease_result fw4 = waiting ?
        ianus_fw4_lease_vnext_initial_absence(&controller->forwarding, dev, ino, deadline) :
        ianus_fw4_lease_absence(&controller->forwarding, dev, ino, deadline);
    if (waiting) *waiting = fw4 == IANUS_FW4_LEASE_BUSY;
    return fw4 == IANUS_FW4_LEASE_EMPTY;
}

static bool executor_read_base_dns(struct controller *controller, bool prior, uint64_t deadline, bool *waiting)
{
    struct ianus_dns_runtime dns = {0};
    const uint8_t *record = controller->executor_checkpoint;
    if (prior) {
        const uint64_t jail = executor_checkpoint_get(record + 1u);
        const uint64_t master = executor_checkpoint_get(record + 9u);
        if (jail < 2u || master < 2u || jail == master || jail > INT_MAX || master > INT_MAX) return false;
        dns = (struct ianus_dns_runtime) {
            .stage = IANUS_DNS_STAGE_COMPLETE, .jail_pid = (int)jail, .master_pid = (int)master,
            .jail_start = executor_checkpoint_get(record + 17u), .master_start = executor_checkpoint_get(record + 25u),
        };
        if (!dns.jail_start || !dns.master_start ||
            (record[0] != IANUS_DNS_RUNTIME_DIRECT && record[0] != IANUS_DNS_RUNTIME_NO_UPSTREAM)) return false;
    }
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!scratch) return false;
    enum ianus_dns_runtime_result observed = IANUS_DNS_RUNTIME_UNKNOWN;
    bool direct_waitable = true;
    struct ianus_dns_runtime_policy policy = { .mode = IANUS_DNS_RUNTIME_NO_UPSTREAM };
    struct ianus_wan_readback_vnext wan, lan;
    if (!prior || record[0] == IANUS_DNS_RUNTIME_DIRECT) {
        ianus_wan_observer_vnext_read(&controller->activation_reader, deadline, &wan);
        if (direct_dns_available(&wan) &&
            ianus_lan_observer_vnext_read(&controller->activation_reader, deadline, &lan)) {
            policy = direct_dns_policy(&wan, lan.source_address);
            observed = (prior ? ianus_dns_runtime_observe : ianus_dns_runtime_vnext_observe_boot)(&dns, "ianus",
                &policy, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline);
            direct_waitable = observed == IANUS_DNS_RUNTIME_WAITING;
        }
    }
    if (observed != IANUS_DNS_RUNTIME_APPLIED && (!prior || record[0] == IANUS_DNS_RUNTIME_NO_UPSTREAM)) {
        policy = (struct ianus_dns_runtime_policy){ .mode = IANUS_DNS_RUNTIME_NO_UPSTREAM };
        observed = (prior ? ianus_dns_runtime_observe : ianus_dns_runtime_vnext_observe_boot)(&dns, "ianus",
            &policy, scratch, IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline);
    }
    /* Keep read-only helper custody even after a failed typed observation. */
    controller->dns_runtime = dns;
    const bool valid = observed == IANUS_DNS_RUNTIME_APPLIED;
    if (valid) controller->dns_mode = policy.mode;
    if (waiting) *waiting = direct_waitable && observed == IANUS_DNS_RUNTIME_WAITING &&
        !dns.pending_child && !dns.unresolved_effect && !controller->activation_reader.pending_child;
    free(scratch);
    return valid;
}

static bool executor_attach_empty_network(struct controller *controller, bool prior, uint64_t deadline)
{
    if (prior) return executor_empty_reservation(controller, deadline, NULL) &&
        executor_read_base_dns(controller, true, deadline, NULL);

    /* Only a missing journal can wait for stock startup. Recheck the entire
     * empty reservation after a typed transient, before acquiring custody. */
    enum { BOOT_WAIT_MS = 10000, BOOT_RECHECK_MS = 100 };
    const uint64_t limit = deadline_after(BOOT_WAIT_MS);
    const uint64_t retry_until = limit < deadline ? limit : deadline;
    uint64_t read_deadline = deadline;
    const struct timespec pause = { .tv_nsec = BOOT_RECHECK_MS * 1000000L };
    for (;;) {
        if (stopping) return false;
        bool waiting = false;
        uint64_t now;
        if (executor_empty_reservation(controller, read_deadline, &waiting) &&
            executor_read_base_dns(controller, false, read_deadline, &waiting))
            return !stopping && monotonic_ms(&now) && now < read_deadline;
        if (!waiting || stopping || !monotonic_ms(&now) || now >= retry_until ||
            retry_until - now <= BOOT_RECHECK_MS) return false;
        (void)nanosleep(&pause, NULL);
        if (stopping || !monotonic_ms(&now) || now >= retry_until) return false;
        read_deadline = retry_until;
    }
}

static bool executor_rebuild_owned_guarded(struct controller *controller, uint64_t deadline,
    const struct ianus_executor_native_checkpoint_vnext *saved)
{
    const struct ianus_registry_state *settings = &controller->states[controller->current];
    const struct ianus_metadata_profile *profile = find_profile(&settings->metadata, saved->profile.id);
    struct awg_owner live = { .profile = saved->profile, .present = true };
    struct ianus_awg_lease other;
    if (!profile || profile->revision != saved->profile.revision || !same_profile(profile->content.object,
            saved->lease.original) || ianus_awg_lease_read(controller->run, IANUS_AWG_LIVE, &live.lease) !=
            IANUS_AWG_RECORD_HELD ||
        ianus_awg_lease_read(controller->run, IANUS_AWG_PROPOSED, &other) != IANUS_AWG_RECORD_ABSENT ||
        ianus_awg_lease_read(controller->run, IANUS_AWG_RETIRING, &other) != IANUS_AWG_RECORD_ABSENT ||
        !ianus_awg_runtime_reserve(live.lease.number, &live.instance)) return false;
    live.instance.ifindex = saved->awg_ifindex;
    live.instance.prepared_mark = IANUS_IPV4_RUNTIME_MARK_OUTER;
    const size_t limit = IANUS_METADATA_ORIGINAL_LIMIT;
    uint8_t *original = malloc(limit * 2u);
    char *scratch = malloc(IANUS_DNS_RUNTIME_CONFIG_LIMIT);
    if (!original || !scratch) {
        free(original);
        free(scratch);
        return false;
    }
    struct ianus_awg_network_vnext fields;
    const size_t original_size = profile->content.original_size;
    size_t native_size;
    bool known = ianus_registry_store_read_original_at(controller->executor_settings, controller->uid,
        &controller->store_workspace, &profile->content, original, limit) &&
        ianus_awg_profile_prepare(original, original_size, original + limit, limit, &native_size) == IANUS_AWG_PROFILE_OK &&
        ianus_awg_network_vnext_parse(original, original_size, &fields) && fields.address_count && !fields.endpoint_ipv6 &&
        ianus_awg_runtime_match(&live.instance, original + limit, native_size, deadline) == IANUS_AWG_RUNTIME_APPLIED;
    mbedtls_platform_zeroize(original, limit * 2u);
    free(original);
    if (!known) goto done;
    struct ianus_wan_observer_vnext *reader = &controller->activation_reader;
    struct ianus_wan_readback_vnext wan, lan;
    ianus_wan_observer_vnext_read(reader, deadline, &wan);
    known = wan.sample == IANUS_WAN_SAMPLE_UP && wan.dns_confirmed && wan.dns_count &&
        ianus_lan_observer_vnext_read(reader, deadline, &lan) &&
        ianus_native_verify_ru(reader, deadline) == IANUS_IPV4_INPUT_CONFIRMED &&
        ianus_ipv4_nft_recovery_absence(&controller->recovery.guard, saved->lease.namespace_device,
            saved->lease.namespace_inode, deadline) == IANUS_IPV4_NFT_RETIRED;
    if (!known) goto done;
    struct ianus_ipv4_runtime_target endpoint;
    known = ianus_awg_runtime_endpoint_ipv4(&live.instance, deadline, &endpoint.address, &endpoint.port) ==
        IANUS_AWG_RUNTIME_APPLIED && endpoint.address == saved->endpoint.address && endpoint.port == saved->endpoint.port;
    if (!known) goto done;
    struct ianus_ipv4_runtime_interface lan_interface = {
        .ifindex = lan.ifindex, .source = lan.source_address, .prefix = lan.source_prefix,
    };
    memcpy(lan_interface.name, lan.device, sizeof(lan_interface.name));
    struct ianus_dns_runtime_policy policy = {
        .mode = IANUS_DNS_RUNTIME_GUARDED, .wan_suffixes = &settings->dns,
        .profile = { .count = fields.dns_count }, .wan = { .count = wan.dns_count },
        .awg_device = live.instance.name, .wan_device = wan.device,
        .awg_source = fields.addresses[0].address, .wan_source = wan.source_address,
        .local_listener = lan.source_address,
    };
    memcpy(policy.profile.addresses, fields.dns, sizeof(fields.dns));
    memcpy(policy.wan.addresses, wan.dns, sizeof(wan.dns));
    if (fields.endpoint_name[0]) {
        const size_t length = strlen(fields.endpoint_name);
        policy.endpoint_count = 1u;
        policy.endpoints[0].length = (uint8_t)length;
        memcpy(policy.endpoints[0].bytes, fields.endpoint_name, length);
    }
    const struct ianus_executor_native_checkpoint_evidence_vnext evidence = {
        .settings = settings, .registry = &controller->executor_registry, .live_lease = &live.lease,
        .profile = live.profile, .awg = &live.instance, .lan = &lan_interface, .wan = &wan, .dns = &policy,
    };
    uint64_t now;
    known = ianus_executor_native_checkpoint_vnext_rebuild(saved, &evidence, scratch,
            IANUS_DNS_RUNTIME_CONFIG_LIMIT, &controller->network, &controller->forwarding) &&
        observe_applied_network(controller, &policy, scratch, deadline) &&
        ianus_fw4_lease_observe(&controller->forwarding, deadline) == IANUS_FW4_LEASE_ACTIVE &&
        monotonic_ms(&now) && now < deadline && deadline - now > ACTIVATION_TIME_MS &&
        executor_journal_prepare_locked(controller);
    if (!known) goto done;

    controller->awg_live = live;
    controller->wan_readback = wan;
    controller->last_verified_wan = wan;
    controller->wan_revision = 1u;
    controller->intent.revision = 1u;
    controller->dns_listener = lan.source_address;
    (void)ianus_wan_vnext_observe(&controller->wan, wan.sample, wan.observed_ms);
    const struct ianus_dns_runtime_policy direct = direct_dns_policy(&wan, lan.source_address);
    controller->executor_cleanup_deadline = deadline;
    known = stop_awg(controller, NULL, false) &&
        observe_direct_policy_empty(controller, controller->intent.revision, &wan, &lan, deadline) &&
        ianus_dns_runtime_observe(&controller->dns_runtime, "ianus", &direct, scratch,
            IANUS_DNS_RUNTIME_CONFIG_LIMIT, deadline) == IANUS_DNS_RUNTIME_APPLIED;
    controller->executor_cleanup_deadline = 0u;
    if (known) known = executor_journal_settled_empty(controller);
done:
    free(scratch);
    return known;
}

static bool executor_attach_native_journal(struct controller *controller, uint64_t deadline)
{
    if (!executor_journal_identity(&controller->executor_journal)) return false;
    const enum ianus_executor_journal_result_vnext loaded = ianus_executor_journal_vnext_read(
        controller->run, &controller->executor_journal, &controller->executor_record,
        controller->executor_checkpoint, sizeof(controller->executor_checkpoint));
    if (loaded != IANUS_EXECUTOR_JOURNAL_OK && loaded != IANUS_EXECUTOR_JOURNAL_MISSING) return false;
    controller->executor_journal_enabled = true;
    const bool known_empty_format = controller->executor_record.phase == IANUS_EXECUTOR_JOURNAL_SETTLED &&
        controller->executor_record.size == EXECUTOR_DNS_CHECKPOINT_SIZE;
    if (loaded == IANUS_EXECUTOR_JOURNAL_MISSING || known_empty_format)
        return executor_attach_empty_network(controller, known_empty_format, deadline);
    if (loaded != IANUS_EXECUTOR_JOURNAL_OK ||
        controller->executor_record.phase != IANUS_EXECUTOR_JOURNAL_SETTLED) return false;
    struct ianus_executor_native_checkpoint_vnext checkpoint;
    return ianus_executor_native_checkpoint_vnext_decode(controller->executor_checkpoint,
        controller->executor_record.size, &checkpoint) && executor_rebuild_owned_guarded(controller, deadline, &checkpoint);
}

static void *executor_allocate(void *context, size_t bytes)
{
    (void)context;
    return malloc(bytes);
}

static void executor_deallocate(void *context, void *memory)
{
    (void)context;
    free(memory);
}

static bool executor_stopping(void *context)
{
    (void)context;
    return stopping != 0;
}

static bool executor_native_intent(void *context, const ianus_respawn_permit_v1 *launch,
    uint64_t deadline, uint64_t *revision)
{
    struct executor_registry_view *view = context;
    struct controller *controller = view->controller;
    uint64_t now;
    (void)pthread_mutex_lock(&controller->lock);
    const bool current = ianus_executor_publication_vnext_authority(&view->publication, launch) != 0u &&
        view->publication.intent == controller->intent.revision && monotonic_ms(&now) && now < deadline;
    if (current) *revision = controller->intent.revision;
    (void)pthread_mutex_unlock(&controller->lock);
    return current;
}

static void executor_observe_lifecycle(void *context, const struct ianus_executor_supervisor_event_vnext *event)
{
    struct executor_registry_view *view = context;
    if (event->kind != IANUS_EXECUTOR_SUPERVISOR_CHANNEL_FAILED &&
        event->kind != IANUS_EXECUTOR_SUPERVISOR_CUSTODY_LOST) return;
    struct controller *controller = view->controller;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    controller->executor_manager_fenced = true;
    executor_set_connect_wait(controller, 0u);
    controller->network_proof_until = 0u;
    (void)pthread_cond_signal(&controller->awg_changed);
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
}

static bool proved_executor_direct(const struct controller *controller)
{
    return controller->executor_direct_stamp != 0u && controller->executor_direct_wan == controller->wan_revision &&
        !controller->runtime_unknown && controller->wan.phase == IANUS_WAN_PHASE_UP &&
        empty_direct_custody(controller) && direct_dns_current(controller);
}

static bool executor_recovery_ticket(void *context, const struct ianus_executor_supervisor_event_vnext *event,
    uint64_t deadline, ianus_crash_safety_ticket_v1 *ticket)
{
    struct executor_registry_view *view = context;
    struct controller *controller = view->controller;
    if (!view->started || !event->fact.observation_stamp.value) return false;
    view->pending_prepare.kind = 0;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    controller->executor_manager_fenced = true;
    executor_set_connect_wait(controller, 0u);
    ianus_executor_effect_queue_reset(&controller->executor_effects, 0u);
    controller->executor_effect_lost = false;
    if (view->publication.live) {
        const ianus_respawn_permit_v1 previous = {
            .contract_version = event->fact.contract_version, .boot_id = event->fact.boot_id,
            .incident_id = event->fact.incident_id, .attempt = event->fact.attempt,
            .runtime_id = event->fact.runtime_id, .permit_id = event->fact.permit_id,
        };
        if (!ianus_executor_publication_vnext_reap(&view->publication, &previous)) {
            (void)pthread_mutex_unlock(&controller->lock);
            (void)pthread_mutex_unlock(&controller->writer_lock);
            return false;
        }
    }
    controller->executor_publication_fenced = false;
    controller->executor_direct_stamp = 0u;
    controller->network_proof_until = 0u;
    controller->boot_intent_revision = 0u;
    view->reconstructing = false;
    const bool valid = controller->intent.revision < UINT64_MAX;
    if (valid) {
        controller->intent = (struct ianus_command_intent){ .revision = controller->intent.revision + 1u };
        schedule_awg(controller, AWG_STOP, (struct ianus_awg_profile_ref){0}, NULL);
        schedule_direct_dns(controller);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    if (!valid) return false;

    const struct timespec pause = { .tv_nsec = 50000000L };
    uint64_t now;
    while (!stopping && monotonic_ms(&now) && now < deadline) {
        (void)pthread_mutex_lock(&controller->lock);
        const bool settled = !controller->awg_work.pending && !controller->awg_busy.pending;
        const uint64_t direct = settled && proved_executor_direct(controller) ? controller->executor_direct_stamp : 0u;
        (void)pthread_mutex_unlock(&controller->lock);
        if (direct >= event->fact.observation_stamp.value) {
            if (view->ticket == UINT64_MAX || (event->new_incident && view->incident == UINT64_MAX)) return false;
            if (event->new_incident) ++view->incident;
            else view->incident = event->fact.incident_id;
            *ticket = (ianus_crash_safety_ticket_v1){
                .contract_version = IANUS_SUPERVISOR_COORDINATOR_V1_VERSION,
                .boot_id = event->fact.boot_id, .incident_id = view->incident,
                .ticket_id = ++view->ticket, .target_contract_id = 1u,
                .crash_stamp = event->fact.observation_stamp, .direct_safe_confirmation_stamp = { direct },
            };
            return view->incident != 0u;
        }
        if (settled) return false;
        (void)nanosleep(&pause, NULL);
    }
    return false;
}

static bool executor_reattach(void *context, const ianus_respawn_permit_v1 *launch,
    const struct ianus_executor_entry_proof *proof, uint64_t deadline)
{
    struct executor_registry_view *view = context;
    struct controller *controller = view->controller;
    uint64_t now;
    if (!monotonic_ms(&now) || now >= deadline || !view->verified_registry.registry.present ||
        memcmp(proof->registry_sha256, view->verified_registry.registry.sha256, sizeof(proof->registry_sha256)) != 0)
        return false;
    (void)pthread_mutex_lock(&controller->writer_lock);
    (void)pthread_mutex_lock(&controller->lock);
    bool exact = controller->states[view->verified_slot].metadata.generation == proof->generation.value &&
        (launch->attempt == 0u ? !view->started : proved_executor_direct(controller));
    if (exact && launch->attempt != 0u) {
        struct ianus_registry_state *next = &controller->states[view->verified_slot];
        struct ianus_executor_command_delta_vnext delta;
        const bool safe = next->metadata.generation == view->publication.generation ||
            executor_exact_command(view, next, &view->publication.transition, &view->verified_registry.registry, &delta);
        exact = ianus_executor_publication_vnext_recover(&view->publication, launch, controller->intent.revision,
            IANUS_STORE_READ_OK, proof->generation.value, &view->verified_registry.registry, true, safe) ==
            IANUS_EXECUTOR_PUBLICATION_RECOVERED;
    }
    if (exact) {
        controller->current = view->verified_slot;
        controller->executor_registry = view->verified_registry.registry;
        ianus_executor_effect_queue_reset(&controller->executor_effects, launch->runtime_id);
    }
    (void)pthread_mutex_unlock(&controller->lock);
    (void)pthread_mutex_unlock(&controller->writer_lock);
    if (!exact || launch->attempt != 0u) return exact;
    if (stopping) return false;

    const bool journal_ready = executor_attach_native_journal(controller, deadline);
    if (stopping) return false;
    if (journal_ready) attach_network_custody(controller);
    if (stopping) return false;
    uint64_t ready_at;
    if (!journal_ready || controller->runtime_unknown || !monotonic_ms(&ready_at) || ready_at >= deadline) {
        (void)pthread_mutex_lock(&controller->lock);
        controller->runtime_unknown = true;
        controller->executor_reboot_required = true;
        (void)pthread_mutex_unlock(&controller->lock);
        return false;
    }
    if (!ianus_executor_publication_vnext_init(&view->publication, launch,
            proof->generation.value, controller->intent.revision, &view->verified_registry.registry)) return false;
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) return false;
    const bool started = !stopping && pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) == 0 &&
        start_supervisor(controller, &attributes, awg_supervisor, &controller->awg_running) &&
        !stopping && start_supervisor(controller, &attributes, wan_supervisor, &controller->wan_running);
    (void)pthread_attr_destroy(&attributes);
    view->started = started;
    return started;
}

static bool executor_recovery_proof(void *context, const ianus_respawn_permit_v1 *launch,
    ianus_controller_ack_kind_v1 kind, uint64_t deadline, struct ianus_executor_supervisor_proof_vnext *proof)
{
    struct executor_registry_view *view = context;
    struct controller *controller = view->controller;
    const struct timespec pause = { .tv_nsec = 50000000L };
    uint64_t now;
    while (!stopping && monotonic_ms(&now) && now < deadline) {
        (void)pthread_mutex_lock(&controller->lock);
        const bool direct = proved_executor_direct(controller);
        const bool on = controller->states[controller->current].metadata.vpn_enabled;
        const bool settled = !controller->awg_work.pending && !controller->awg_busy.pending &&
            !controller->runtime_unknown && controller->application != IANUS_APPLICATION_UNKNOWN;
        const bool fallback = settled && fallback_direct_current(controller);
        struct ianus_executor_supervisor_proof_vnext candidate = {
            .launch = *launch, .verified_at = { now }, .cleanup_confirmed = direct,
            .direct_baseline_confirmed = direct,
        };
        bool ready = false;
        if (kind == IANUS_CONTROLLER_ACK_SAFE_READY) {
            ready = direct && controller->executor_manager_fenced;
        } else if (direct && !on) {
            candidate.disposition = IANUS_RECOVERY_DISPOSITION_STABLE_DIRECT_SAFE;
            controller->executor_manager_fenced = false;
            ready = true;
        } else if (on && direct && !view->reconstructing) {
            controller->executor_manager_fenced = false;
            view->reconstructing = true;
            schedule_awg(controller, AWG_BOOT,
                (struct ianus_awg_profile_ref){0}, NULL);
        } else if (on && view->reconstructing && settled && controller->executor_direct_stamp &&
                   controller->executor_direct_wan == controller->wan_revision &&
                   (network_health_current(controller) || fallback)) {
            const bool working = network_health_current(controller) && now < controller->network_proof_until;
            candidate.cleanup_confirmed = true;
            candidate.direct_baseline_confirmed = true;
            candidate.disposition = working ? IANUS_RECOVERY_DISPOSITION_NORMAL_POLICY :
                IANUS_RECOVERY_DISPOSITION_GLOBAL_DIRECT;
            candidate.generation.value = controller->states[controller->current].metadata.generation;
            candidate.operation.value = view->ticket;
            ready = working || fallback;
        }
        (void)pthread_mutex_unlock(&controller->lock);
        if (ready) {
            *proof = candidate;
            return true;
        }
        if (kind == IANUS_CONTROLLER_ACK_SAFE_READY) return false;
        (void)nanosleep(&pause, NULL);
    }
    return false;
}

static int start_executor_entry(const struct ianus_executor_entry_application *application,
    char *settings_path, const char *runtime_path)
{
    char executable[PATH_MAX];
    const ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1u);
    if (length <= 0 || (size_t)length >= sizeof(executable) - 1u || executable[0] != '/') return 1;
    executable[length] = '\0';
    struct executor_registry_view *view = application->context;
    char *args[] = { executable, IANUS_EXECUTOR_MANAGER_ARGUMENT, settings_path,
        "--commands", (char *)runtime_path, NULL };
    char *environment[] = { "LC_ALL=C", NULL };
    const ianus_allocator allocator = { .allocate = executor_allocate, .deallocate = executor_deallocate };
    const struct ianus_executor_entry_recovery recovery = {
        .ticket = executor_recovery_ticket, .reattach = executor_reattach,
        .verify = executor_recovery_proof, .terminal_status = executor_status_payload,
    };
    struct ianus_executor_entry_config config = {
        .application = *application, .client_uid = geteuid(), .stopping = executor_stopping,
        .recovery = &recovery, .observe = executor_observe_lifecycle,
        .on_control = executor_control,
        .flush = executor_flush,
        .native_intent = executor_native_intent,
        .supervisor = {
            .executable = executable, .argv = args, .envp = environment,
            .initial_runtime_id = 1u, .initial_permit_id = 1u,
            .i8 = { .allocator = &allocator, .first_runtime_id = 2u, .first_permit_id = 2u },
        },
    };
    if (!executor_boot_id(&config.supervisor.boot_id) ||
        !ianus_openwrt_supervisor_posix_ports_v1(&config.supervisor.i8.ledger_store,
            &config.supervisor.i8.boot_marker)) return 1;
    const int run = private_directory_at(AT_FDCWD, runtime_path, config.client_uid);
    if (run < 0) return 1;
    if (flock(run, LOCK_EX | LOCK_NB) != 0) {
        (void)close(run);
        return 1;
    }
    view->controller->run = run;
    view->controller->executor_native_owner = true;
    view->controller->executor_settings = view->settings;
    struct sigaction action = { .sa_handler = stop_signal };
    (void)sigemptyset(&action.sa_mask);
    config.listener_fd = open_listener(run);
    int result = 1;
    if (config.listener_fd >= 0) {
        if (sigaction(SIGTERM, &action, NULL) == 0 && sigaction(SIGINT, &action, NULL) == 0) {
            view->controller->event_journal = ianus_event_journal_vnext_start(run);
            if (view->controller->event_journal)
                view->controller->journal_notice_fd = open_journal_notice(run, true);
            result = ianus_executor_entry_run(&config);
        }
        (void)close(config.listener_fd);
        if (unlinkat(run, SOCKET_NAME, 0) != 0) result = 1;
    }
    struct controller *controller = view->controller;
    (void)pthread_mutex_lock(&controller->lock);
    controller->awg_shutdown = true;
    (void)pthread_cond_signal(&controller->awg_changed);
    (void)pthread_cond_signal(&controller->wan_changed);
    (void)pthread_mutex_unlock(&controller->lock);
    if (!wait_clients(controller)) _Exit(1);
    if (controller->runtime_unknown) result = 1;
    if (view->controller->journal_notice_fd >= 0) {
        (void)close(view->controller->journal_notice_fd);
        (void)unlinkat(run, JOURNAL_NOTICE_NAME, 0);
    }
    ianus_event_journal_vnext_stop(view->controller->event_journal);
    (void)close(run);
    return result;
}

static int executor_role_main(bool manager, char *settings_path,
    const char *role_argument, const char *manager_runtime)
{
    if (settings_path[0] != '/') return 2;
    (void)umask(0077u);
    struct controller *controller = calloc(1u, sizeof(*controller));
    if (!controller) return 1;
    controller->uid = geteuid();
    controller->inbox = -1;
    controller->private_capture = -1;
    controller->event_directory = -1;
    controller->journal_notice_fd = -1;
    controller->store.settings_fd = -1;
    controller->store.objects_fd = -1;
    struct executor_registry_view view = {
        .controller = controller, .writer = manager,
        .settings = private_directory_at(AT_FDCWD, settings_path, controller->uid),
    };
    const struct ianus_executor_entry_manager_control control = {
        .alive = manager_alive, .native_attached = manager_native_attached, .admit_client = manager_take_client,
        .on_input = manager_input, .next_output = manager_next_output,
        .outcome = manager_sent, .closed = manager_closed,
    };
    const struct ianus_executor_entry_application application = {
        .context = &view, .attach = executor_attachment, .status = executor_status_payload,
        .control = manager ? &control : NULL,
    };
    int result = 1;
    if (view.settings >= 0 && initialize_locks(controller)) {
        if (manager) {
            struct manager_bridge bridge = {0};
            pthread_attr_t attributes;
            uint64_t epoch;
            ianus_respawn_permit_v1 identity;
            const int run = manager_runtime && manager_runtime[0] == '/' ?
                private_directory_at(AT_FDCWD, manager_runtime, controller->uid) : -1;
            if (run >= 0) {
                controller->inbox = private_directory_at(run, "inbox", controller->uid);
                controller->private_capture = private_directory_at(run, "capture", controller->uid);
                controller->event_directory = run;
                controller->journal_notice_fd = open_journal_notice(run, false);
            }
            if (controller->inbox >= 0 && controller->private_capture >= 0 &&
                manager_bridge_init(&bridge) && pthread_attr_init(&attributes) == 0) {
                if (pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) == 0 &&
                    ianus_controller_child_vnext_parse_identity_argument(role_argument, &identity) &&
                    getrandom(&epoch, sizeof(epoch), 0) == (ssize_t)sizeof(epoch) && epoch != 0u) {
                    ianus_command_ledger_init(&controller->ledger, epoch);
                    ianus_executor_effect_projection_reset(&controller->manager_effects, identity.runtime_id);
                    controller->manager_bridge = &bridge;
                    view.client_threads = &attributes;
                    result = ianus_executor_entry_manager(role_argument, &application);
                    if (!wait_clients(controller)) _Exit(1);
                }
                (void)pthread_attr_destroy(&attributes);
            }
        } else {
            result = start_executor_entry(&application, settings_path, role_argument);
        }
        if (manager && !ianus_registry_store_close(&controller->store)) result = 1;
    }
    if (controller->private_capture >= 0) (void)close(controller->private_capture);
    if (controller->inbox >= 0) (void)close(controller->inbox);
    if (controller->journal_notice_fd >= 0) (void)close(controller->journal_notice_fd);
    if (controller->event_directory >= 0) (void)close(controller->event_directory);
    if (view.settings >= 0) (void)close(view.settings);
    free(controller);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 6 && strcmp(argv[1], IANUS_EXECUTOR_MANAGER_ARGUMENT) == 0 && strcmp(argv[3], "--commands") == 0)
        return executor_role_main(true, argv[2], argv[5], argv[4]);
    if ((argc == 3 || argc == 4) && strcmp(argv[1], "--resolve-ipv4") == 0)
        return ianus_native_resolver_entry(argv[2], argc == 4 ? argv[3] : NULL);
    if (argc == 4 && strcmp(argv[1], "--resolve-ipv4-prefer") == 0)
        return ianus_native_resolver_prefer_entry(argv[2], argv[3]);
    if (argc != 3) return 2;
    return executor_role_main(false, argv[1], argv[2], NULL);
}
