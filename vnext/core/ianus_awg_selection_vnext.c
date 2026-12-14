#include "ianus_awg_selection_vnext.h"

static bool same_id(struct ianus_metadata_id a, struct ianus_metadata_id b)
{
    return a.high == b.high && a.low == b.low;
}

static bool same_profile(struct ianus_awg_profile_ref a, struct ianus_awg_profile_ref b)
{
    return same_id(a.id, b.id) && a.revision == b.revision;
}

static const struct ianus_metadata_profile *find_profile(const struct ianus_metadata_model *model,
    struct ianus_metadata_id id)
{
    for (size_t i = 0; i < model->count; ++i) {
        if (same_id(model->profiles[i].id, id)) return &model->profiles[i];
    }
    return NULL;
}

static struct ianus_awg_profile_ref profile_ref(const struct ianus_metadata_profile *profile)
{
    return (struct ianus_awg_profile_ref){ profile->id, profile->revision };
}

static bool current_profile(const struct ianus_metadata_model *model,
    struct ianus_awg_profile_ref profile)
{
    const struct ianus_metadata_profile *current = find_profile(model, profile.id);
    return current != NULL && current->revision == profile.revision;
}

static bool order_current(const struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model)
{
    return selection->trigger == IANUS_AWG_MANUAL || model->order_revision == selection->order_revision;
}

static void reset_pass(struct ianus_awg_selection *selection, uint64_t intent_revision)
{
    selection->intent_revision = intent_revision;
    selection->initialized = true;
    selection->first_attempts = 0u;
    selection->visited_count = 0u;
    selection->pending = (struct ianus_awg_evidence){0};
    selection->applied = false;
}

bool ianus_awg_selection_start(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, uint64_t intent_revision,
    enum ianus_awg_trigger trigger, const struct ianus_awg_profile_ref *preferred)
{
    if (selection == NULL || !ianus_metadata_validate(model) || !model->vpn_enabled ||
        (selection->initialized && intent_revision < selection->intent_revision) ||
        (selection->initialized && intent_revision == selection->intent_revision && trigger != IANUS_AWG_LOSS))
        return false;

    struct ianus_awg_profile_ref first = {0};
    unsigned int attempts = 0u;
    switch (trigger) {
    case IANUS_AWG_START: {
        const struct ianus_metadata_profile *candidate = preferred == NULL ? NULL : find_profile(model, preferred->id);
        if (candidate != NULL) {
            first = profile_ref(candidate);
            attempts = 1u;
        }
        break;
    }
    case IANUS_AWG_MANUAL:
        if (preferred == NULL || !current_profile(model, *preferred)) return false;
        first = *preferred;
        attempts = 1u;
        break;
    case IANUS_AWG_LOSS:
        if (selection->phase != IANUS_AWG_WORKING || preferred == NULL ||
            !same_profile(selection->working.attempt.profile, *preferred)) return false;
        if (current_profile(model, *preferred)) {
            first = *preferred;
            attempts = IANUS_AWG_RECOVERY_ATTEMPTS;
        }
        selection->working = (struct ianus_awg_evidence){0};
        break;
    case IANUS_AWG_RETRY:
        if (selection->phase != IANUS_AWG_EXHAUSTED || preferred != NULL) return false;
        break;
    default:
        return false;
    }

    reset_pass(selection, intent_revision);
    selection->order_revision = model->order_revision;
    selection->phase = IANUS_AWG_SELECTING;
    selection->trigger = trigger;
    selection->first = first;
    selection->first_attempts = attempts;
    return true;
}

bool ianus_awg_selection_stop(struct ianus_awg_selection *selection, uint64_t intent_revision)
{
    if (selection == NULL || (selection->initialized &&
        (intent_revision < selection->intent_revision ||
         (intent_revision == selection->intent_revision && selection->phase != IANUS_AWG_DISABLED))))
        return false;

    reset_pass(selection, intent_revision);
    selection->phase = IANUS_AWG_DISABLED;
    selection->working = (struct ianus_awg_evidence){0};
    return true;
}

static bool visited(const struct ianus_awg_selection *selection, struct ianus_metadata_id id)
{
    for (size_t i = 0; i < selection->visited_count; ++i) {
        if (same_id(selection->visited[i], id)) return true;
    }
    return false;
}

static void visit(struct ianus_awg_selection *selection, struct ianus_metadata_id id)
{
    if (!visited(selection, id)) selection->visited[selection->visited_count++] = id;
}

static const struct ianus_metadata_profile *next_ordinary_profile(
    const struct ianus_awg_selection *selection, const struct ianus_metadata_model *model)
{
    for (size_t i = 0; i < model->count; ++i) {
        if (!visited(selection, model->profiles[i].id)) return &model->profiles[i];
    }
    return NULL;
}

bool ianus_awg_selection_next(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, uint64_t intent_revision,
    struct ianus_awg_attempt *attempt)
{
    if (selection == NULL || attempt == NULL || selection->phase != IANUS_AWG_SELECTING ||
        intent_revision != selection->intent_revision || !ianus_metadata_validate(model) ||
        !model->vpn_enabled) return false;

    if (!order_current(selection, model)) {
        selection->phase = IANUS_AWG_STALE;
        return false;
    }

    if (selection->last_serial == UINT64_MAX) {
        selection->phase = IANUS_AWG_EXHAUSTED;
        return false;
    }

    const struct ianus_metadata_profile *first = selection->first_attempts == 0u ? NULL :
        find_profile(model, selection->first.id);
    bool stale_first = selection->first_attempts != 0u && selection->trigger == IANUS_AWG_MANUAL &&
                       (first == NULL || first->revision != selection->first.revision);
    if (stale_first) {
        selection->phase = IANUS_AWG_STALE;
        return false;
    }
    if (first != NULL && selection->trigger == IANUS_AWG_LOSS && first->revision != selection->first.revision)
        first = NULL;

    const struct ianus_metadata_profile *chosen = first;
    if (first) {
        --selection->first_attempts;
    } else {
        selection->first_attempts = 0u;
        chosen = selection->visited_count < IANUS_METADATA_PROFILE_LIMIT ?
            next_ordinary_profile(selection, model) : NULL;
    }
    if (chosen == NULL) {
        selection->phase = IANUS_AWG_EXHAUSTED;
        return false;
    }

    visit(selection, chosen->id);
    selection->pending = (struct ianus_awg_evidence){
        .attempt = { profile_ref(chosen), intent_revision, ++selection->last_serial },
    };
    selection->phase = IANUS_AWG_PENDING;
    *attempt = selection->pending.attempt;
    return true;
}

static bool matches_pending(const struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, const struct ianus_awg_evidence *evidence)
{
    if (selection == NULL || evidence == NULL || selection->phase != IANUS_AWG_PENDING ||
        !ianus_metadata_validate(model) || !model->vpn_enabled) return false;

    const struct ianus_awg_evidence *pending = &selection->pending;
    return same_profile(pending->attempt.profile, evidence->attempt.profile) &&
           pending->attempt.intent_revision == evidence->attempt.intent_revision &&
           pending->attempt.serial == evidence->attempt.serial &&
           (pending->native_instance == 0u || pending->native_instance == evidence->native_instance);
}

bool ianus_awg_selection_applied(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, const struct ianus_awg_evidence *evidence)
{
    if (!matches_pending(selection, model, evidence) || evidence->native_instance == 0u ||
        selection->applied || !order_current(selection, model) ||
        !current_profile(model, evidence->attempt.profile)) return false;

    selection->pending.native_instance = evidence->native_instance;
    selection->applied = true;
    return true;
}

bool ianus_awg_selection_complete(struct ianus_awg_selection *selection,
    const struct ianus_metadata_model *model, const struct ianus_awg_evidence *evidence,
    enum ianus_awg_completion completion)
{
    if (!matches_pending(selection, model, evidence)) return false;

    const bool current_order = order_current(selection, model);
    switch (completion) {
    case IANUS_AWG_CONFIRMED_WORKING:
        if (!selection->applied || !current_order || !current_profile(model, evidence->attempt.profile)) return false;
        selection->phase = IANUS_AWG_WORKING;
        selection->working = *evidence;
        break;
    case IANUS_AWG_FAILED:
        if (!current_order) {
            selection->phase = IANUS_AWG_STALE;
        } else if (selection->trigger == IANUS_AWG_MANUAL) {
            selection->phase = current_profile(model, evidence->attempt.profile) ?
                IANUS_AWG_EXHAUSTED : IANUS_AWG_STALE;
        } else {
            selection->phase = IANUS_AWG_SELECTING;
        }
        break;
    case IANUS_AWG_RETAIN_WORKING:
        if (!current_order || selection->trigger != IANUS_AWG_MANUAL || selection->visited_count != 1u ||
            selection->working.native_instance == 0u ||
            find_profile(model, selection->working.attempt.profile.id) == NULL) return false;
        selection->phase = IANUS_AWG_WORKING;
        break;
    case IANUS_AWG_UNKNOWN:
        selection->pending.native_instance = evidence->native_instance;
        return true;
    default:
        return false;
    }

    selection->pending = (struct ianus_awg_evidence){0};
    selection->applied = false;
    return true;
}
