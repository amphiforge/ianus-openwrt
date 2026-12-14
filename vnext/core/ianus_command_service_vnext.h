#ifndef IANUS_COMMAND_SERVICE_VNEXT_H
#define IANUS_COMMAND_SERVICE_VNEXT_H

#include "ianus_command_codec_vnext.h"
#include "ianus_registry_writer_vnext.h"

#define IANUS_COMMAND_ID_LENGTH 32u
#define IANUS_COMMAND_RESULTS_LIMIT 64u
#define IANUS_COMMAND_RESULT_JSON_LIMIT 2048u
#define IANUS_COMMAND_RESULTS_TTL_MS UINT64_C(900000)

enum ianus_command_outcome {
    IANUS_COMMAND_BUSY,
    IANUS_COMMAND_INVALID,
    IANUS_COMMAND_STALE,
    IANUS_COMMAND_NOT_SAVED,
    IANUS_COMMAND_UNKNOWN,
    IANUS_COMMAND_SAVED,
    IANUS_COMMAND_INTENT,
    IANUS_COMMAND_CAPTURED,
    IANUS_COMMAND_INPUT_MISMATCH,
    IANUS_COMMAND_TIMEOUT,
    IANUS_COMMAND_UNAVAILABLE,
    IANUS_COMMAND_IN_PROGRESS,
};

struct ianus_command_id { uint64_t epoch; uint64_t sequence; };

enum ianus_command_application {
    IANUS_APPLICATION_UNCHECKED,
    IANUS_APPLICATION_PENDING,
    IANUS_APPLICATION_CONFIRMED,
    IANUS_APPLICATION_REFUSED,
    IANUS_APPLICATION_TIMEOUT,
    IANUS_APPLICATION_UNKNOWN,
    IANUS_APPLICATION_SUPERSEDED,
};

struct ianus_command_result {
    struct ianus_command_id id;
    enum ianus_command_kind kind;
    enum ianus_command_outcome outcome;
    uint64_t generation;
    uint64_t intent_revision;
    enum ianus_command_application application;
};

enum ianus_command_lane {
    IANUS_COMMAND_LANE_MUTATION,
    IANUS_COMMAND_LANE_OFF,
    IANUS_COMMAND_LANE_CAPTURE,
    IANUS_COMMAND_LANE_COUNT,
};

struct ianus_command_live {
    struct ianus_command_result result;
    bool occupied;
    bool retained;
};

struct ianus_command_terminal {
    struct ianus_command_result result;
    uint64_t settled_ms;
};

struct ianus_command_ledger {
    uint64_t epoch;
    uint64_t sequence;
    size_t oldest;
    size_t count;
    struct ianus_command_live live[IANUS_COMMAND_LANE_COUNT];
    struct ianus_command_terminal entries[IANUS_COMMAND_RESULTS_LIMIT];
};

struct ianus_command_intent {
    uint64_t revision;
    struct ianus_metadata_id target;
    uint64_t target_revision;
    bool has_target;
};

/* Serialize ledger access. A lease reserves capacity before a body read, and
 * begin assigns the operation ID after typed input and dependency validation.
 * Abandon releases only a lease that has never received an operation ID.
 */
void ianus_command_ledger_init(struct ianus_command_ledger *, uint64_t epoch);
enum ianus_command_lane ianus_command_lane(enum ianus_command_kind kind);
bool ianus_command_reserve(struct ianus_command_ledger *, enum ianus_command_kind kind);
bool ianus_command_abandon(struct ianus_command_ledger *, enum ianus_command_kind kind);
bool ianus_command_begin(struct ianus_command_ledger *, enum ianus_command_kind kind,
                         uint64_t generation, uint64_t intent_revision,
                         struct ianus_command_result *out);
bool ianus_command_finish(struct ianus_command_ledger *, const struct ianus_command_result *,
                          uint64_t now_ms, bool retain);
/* Only the matching owner can call resolve after proven relinquishment. */
bool ianus_command_resolve(struct ianus_command_ledger *, const struct ianus_command_result *,
                           uint64_t now_ms);
bool ianus_command_lookup(const struct ianus_command_ledger *, struct ianus_command_id,
                          uint64_t now_ms, struct ianus_command_result *out);
/* Move a completed save/intent out of input admission into one caller-owned
 * application slot. The caller exposes that slot until it settles exactly
 * once into the terminal result ledger. Pending work never consumes a terminal entry. */
bool ianus_command_handoff_application(struct ianus_command_ledger *, const struct ianus_command_result *);
void ianus_command_settle_application(struct ianus_command_ledger *, struct ianus_command_result,
                                      enum ianus_command_application, uint64_t now_ms);
bool ianus_command_id_parse(const char text[static IANUS_COMMAND_ID_LENGTH],
                            struct ianus_command_id *out);
void ianus_command_id_format(struct ianus_command_id id,
                             char out[static IANUS_COMMAND_ID_LENGTH + 1u]);

/* Prepare against the exact current snapshot. For metadata and section changes,
 * SAVED is a candidate classification only. The writer determines the outcome.
 * For captures, IN_PROGRESS authorizes the worker, with no publication. */
enum ianus_command_outcome ianus_command_prepare(const struct ianus_registry_state *current,
    const struct ianus_command_intent *intent, const struct ianus_command *command,
    struct ianus_registry_state *next, struct ianus_command_intent *next_intent);
enum ianus_command_outcome ianus_command_writer_outcome(enum ianus_writer_outcome outcome);
const char *ianus_command_outcome_name(enum ianus_command_outcome outcome);

#endif
