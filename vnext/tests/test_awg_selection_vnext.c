#include "ianus_awg_selection_vnext.h"

#include <stdio.h>

#define CHECK(condition) do {                                                  \
    if (!(condition)) {                                                        \
        (void)fprintf(stderr, "AWG selection check failed at line %d\n", __LINE__); \
        return false;                                                          \
    }                                                                          \
} while (0)

static struct ianus_metadata_model model;

static void fixture(size_t count)
{
    model = (struct ianus_metadata_model){
        .schema = IANUS_METADATA_SCHEMA,
        .generation = 1u,
        .last_issued_profile_id = { .high = 19u },
        .vpn_enabled = true,
        .count = count,
    };
    for (size_t i = 0; i < count; ++i) {
        struct ianus_metadata_profile *profile = &model.profiles[i];
        /* A and B have distinct high halves with the same low half. */
        profile->id = (struct ianus_metadata_id){ .high = i % 2u, .low = i / 2u + 1u };
        profile->revision = i + 2u;
        profile->content.object.low = i + 1u;
        profile->content.original_size = 1;
    }
}

static struct ianus_awg_profile_ref ref(size_t index)
{
    return (struct ianus_awg_profile_ref){ model.profiles[index].id, model.profiles[index].revision };
}

static bool same_ref(struct ianus_awg_profile_ref a, struct ianus_awg_profile_ref b)
{
    return a.id.high == b.id.high && a.id.low == b.id.low && a.revision == b.revision;
}

static bool next(struct ianus_awg_selection *selection, struct ianus_awg_evidence *evidence,
                 struct ianus_awg_profile_ref expected, uint64_t intent_revision)
{
    evidence->native_instance = 0u;
    return ianus_awg_selection_next(selection, &model, intent_revision, &evidence->attempt) &&
           same_ref(evidence->attempt.profile, expected) && evidence->attempt.intent_revision == intent_revision;
}

static bool test_start_preference_and_order(void)
{
    fixture(3);
    struct ianus_awg_selection selection = {0};
    struct ianus_awg_evidence evidence;
    struct ianus_awg_profile_ref prior_working = ref(1);
    prior_working.revision = 1u;
    CHECK(ianus_awg_selection_start(&selection, &model, 0u, IANUS_AWG_START, &prior_working));
    ++model.profiles[1].revision;
    CHECK(next(&selection, &evidence, ref(1), 0u));
    CHECK(!ianus_awg_selection_next(&selection, &model, 0u, &evidence.attempt));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));

    CHECK(next(&selection, &evidence, ref(0), 0u));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    CHECK(next(&selection, &evidence, ref(2), 0u));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    CHECK(!ianus_awg_selection_next(&selection, &model, 0u, &evidence.attempt));
    CHECK(selection.phase == IANUS_AWG_EXHAUSTED && selection.last_serial == 3u);
    CHECK(!ianus_awg_selection_start(&selection, &model, 0u, IANUS_AWG_RETRY, NULL));
    CHECK(ianus_awg_selection_start(&selection, &model, 1u, IANUS_AWG_RETRY, NULL));
    CHECK(next(&selection, &evidence, ref(0), 1u));
    CHECK(evidence.attempt.serial == 4u);
    return true;
}

static void swap_first_two_profiles(void)
{
    struct ianus_metadata_profile first = model.profiles[0];
    model.profiles[0] = model.profiles[1];
    model.profiles[1] = first;
    ++model.order_revision;
    ++model.generation;
}

static bool test_order_revocation(void)
{
    fixture(3);
    struct ianus_awg_selection selection = {0};
    struct ianus_awg_evidence evidence;
    const struct ianus_awg_profile_ref first = ref(0);
    const struct ianus_awg_profile_ref second = ref(1);

    CHECK(ianus_awg_selection_start(&selection, &model, 1u, IANUS_AWG_START, NULL));
    CHECK(next(&selection, &evidence, first, 1u));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    swap_first_two_profiles();
    CHECK(!ianus_awg_selection_next(&selection, &model, 1u, &evidence.attempt));
    CHECK(selection.phase == IANUS_AWG_STALE && selection.last_serial == 1u);

    CHECK(ianus_awg_selection_start(&selection, &model, 2u, IANUS_AWG_START, NULL));
    CHECK(next(&selection, &evidence, second, 2u));
    evidence.native_instance = 12u;
    CHECK(ianus_awg_selection_applied(&selection, &model, &evidence));
    swap_first_two_profiles();
    CHECK(!ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_UNKNOWN));
    CHECK(selection.phase == IANUS_AWG_PENDING && selection.pending.native_instance == 12u);
    CHECK(!ianus_awg_selection_next(&selection, &model, 2u, &evidence.attempt));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    CHECK(selection.phase == IANUS_AWG_STALE && selection.pending.native_instance == 0u);

    CHECK(ianus_awg_selection_start(&selection, &model, 3u, IANUS_AWG_START, NULL));
    CHECK(next(&selection, &evidence, first, 3u));
    swap_first_two_profiles();
    evidence.native_instance = 13u;
    CHECK(!ianus_awg_selection_applied(&selection, &model, &evidence));
    CHECK(selection.phase == IANUS_AWG_PENDING);
    CHECK(ianus_awg_selection_stop(&selection, 4u));
    CHECK(!ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    return true;
}

static bool test_manual_and_real_loss(void)
{
    fixture(3);
    struct ianus_awg_selection selection = {0};
    struct ianus_awg_evidence evidence;
    const struct ianus_awg_profile_ref reserve = ref(1);
    const struct ianus_awg_profile_ref first = ref(0);
    CHECK(ianus_awg_selection_start(&selection, &model, 1u, IANUS_AWG_START, &reserve));
    CHECK(next(&selection, &evidence, reserve, 1u));
    evidence.native_instance = 12u;
    CHECK(!ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(ianus_awg_selection_applied(&selection, &model, &evidence));
    CHECK(!ianus_awg_selection_applied(&selection, &model, &evidence));
    struct ianus_awg_evidence wrong = evidence;
    ++wrong.native_instance;
    CHECK(!ianus_awg_selection_complete(&selection, &model, &wrong, IANUS_AWG_CONFIRMED_WORKING));
    ++model.generation; /* Metadata-only change leaves the accepted effect tuple current. */
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(selection.phase == IANUS_AWG_WORKING);
    CHECK(!ianus_awg_selection_next(&selection, &model, 1u, &evidence.attempt));
    CHECK(!ianus_awg_selection_start(&selection, &model, 2u, IANUS_AWG_RETRY, NULL));
    CHECK(!ianus_awg_selection_start(&selection, &model, 1u, IANUS_AWG_LOSS, &first));

    CHECK(ianus_awg_selection_start(&selection, &model, 2u, IANUS_AWG_MANUAL, &first));
    CHECK(next(&selection, &evidence, first, 2u));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_RETAIN_WORKING));
    CHECK(selection.phase == IANUS_AWG_WORKING && same_ref(selection.working.attempt.profile, reserve));

    CHECK(ianus_awg_selection_start(&selection, &model, 3u, IANUS_AWG_MANUAL, &first));
    CHECK(next(&selection, &evidence, first, 3u));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    CHECK(selection.phase == IANUS_AWG_EXHAUSTED);
    CHECK(!ianus_awg_selection_next(&selection, &model, 3u, &evidence.attempt));

    CHECK(ianus_awg_selection_start(&selection, &model, 4u, IANUS_AWG_MANUAL, &reserve));
    swap_first_two_profiles();
    CHECK(next(&selection, &evidence, reserve, 4u));
    evidence.native_instance = 13u;
    CHECK(ianus_awg_selection_applied(&selection, &model, &evidence));
    swap_first_two_profiles();
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(selection.phase == IANUS_AWG_WORKING && same_ref(selection.working.attempt.profile, reserve));

    CHECK(ianus_awg_selection_start(&selection, &model, 4u, IANUS_AWG_LOSS, &reserve));
    CHECK(!ianus_awg_selection_start(&selection, &model, 4u, IANUS_AWG_LOSS, &reserve));
    CHECK(selection.working.native_instance == 0u);
    for (unsigned int i = 0; i < IANUS_AWG_RECOVERY_ATTEMPTS; ++i) {
        CHECK(next(&selection, &evidence, reserve, 4u));
        CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    }
    CHECK(next(&selection, &evidence, first, 4u));
    evidence.native_instance = 14u;
    CHECK(ianus_awg_selection_applied(&selection, &model, &evidence));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(selection.phase == IANUS_AWG_WORKING && same_ref(selection.working.attempt.profile, first));
    return true;
}

static bool test_revocation_and_stale_content(void)
{
    fixture(2);
    struct ianus_awg_selection selection = {0};
    struct ianus_awg_evidence evidence;
    struct ianus_awg_profile_ref selected = ref(0);
    CHECK(ianus_awg_selection_start(&selection, &model, 1u, IANUS_AWG_MANUAL, &selected));
    CHECK(next(&selection, &evidence, selected, 1u));
    evidence.native_instance = 2u;
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_UNKNOWN));
    CHECK(selection.phase == IANUS_AWG_PENDING && selection.pending.native_instance == 2u);
    CHECK(!ianus_awg_selection_next(&selection, &model, 1u, &evidence.attempt));
    CHECK(!ianus_awg_selection_stop(&selection, 1u));

    ++model.profiles[0].revision;
    CHECK(!ianus_awg_selection_applied(&selection, &model, &evidence));
    CHECK(!ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    struct ianus_awg_evidence wrong = evidence;
    ++wrong.native_instance;
    CHECK(!ianus_awg_selection_complete(&selection, &model, &wrong, IANUS_AWG_FAILED));
    CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    CHECK(selection.phase == IANUS_AWG_STALE);
    CHECK(!ianus_awg_selection_next(&selection, &model, 1u, &evidence.attempt));
    CHECK(!ianus_awg_selection_start(&selection, &model, 2u, IANUS_AWG_MANUAL, &selected));
    selected = ref(0);
    CHECK(ianus_awg_selection_start(&selection, &model, 2u, IANUS_AWG_MANUAL, &selected));
    CHECK(next(&selection, &evidence, selected, 2u));
    evidence.native_instance = 3u;
    CHECK(ianus_awg_selection_applied(&selection, &model, &evidence));
    CHECK(ianus_awg_selection_start(&selection, &model, 3u, IANUS_AWG_START, NULL));
    CHECK(!ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(next(&selection, &evidence, selected, 3u));
    evidence.native_instance = 4u;
    CHECK(ianus_awg_selection_applied(&selection, &model, &evidence));
    model.vpn_enabled = false;
    CHECK(!ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_CONFIRMED_WORKING));
    CHECK(ianus_awg_selection_stop(&selection, 4u));
    CHECK(!ianus_awg_selection_start(&selection, &model, 5u, IANUS_AWG_START, &selected));
    CHECK(!ianus_awg_selection_next(&selection, &model, 4u, &evidence.attempt));
    CHECK(selection.phase == IANUS_AWG_DISABLED && selection.working.native_instance == 0u);
    return true;
}

static bool test_empty_and_full_order(void)
{
    fixture(IANUS_METADATA_PROFILE_LIMIT);
    struct ianus_awg_selection selection = {0};
    struct ianus_awg_evidence evidence;
    const struct ianus_awg_profile_ref removed = { .id = { .high = 7u } };
    CHECK(ianus_awg_selection_start(&selection, &model, 0u, IANUS_AWG_START, &removed));
    for (size_t i = 0; i < IANUS_METADATA_PROFILE_LIMIT; ++i) {
        CHECK(next(&selection, &evidence, ref(i), 0u));
        CHECK(ianus_awg_selection_complete(&selection, &model, &evidence, IANUS_AWG_FAILED));
    }
    CHECK(!ianus_awg_selection_next(&selection, &model, 0u, &evidence.attempt));
    CHECK(selection.phase == IANUS_AWG_EXHAUSTED && selection.last_serial == IANUS_METADATA_PROFILE_LIMIT);

    fixture(0);
    struct ianus_awg_selection after_restart = {0};
    CHECK(ianus_awg_selection_start(&after_restart, &model, 0u, IANUS_AWG_START, NULL));
    CHECK(!ianus_awg_selection_next(&after_restart, &model, 0u, &evidence.attempt));
    CHECK(after_restart.phase == IANUS_AWG_EXHAUSTED && after_restart.last_serial == 0u);
    return true;
}

int main(void)
{
    if (!test_start_preference_and_order() || !test_order_revocation() || !test_manual_and_real_loss() ||
        !test_revocation_and_stale_content() || !test_empty_and_full_order()) return 1;

    (void)puts("PASS AWG selection order, revision fences, single manual attempt, recovery3, Off, empty and full registry");
    return 0;
}
