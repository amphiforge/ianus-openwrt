#include "ianus_executor_content_vnext.h"
#include "ianus_command_service_vnext.h"

#include <inttypes.h>
#include <stdio.h>

static bool present(struct ianus_metadata_id id)
{
    return id.high || id.low;
}

static bool valid(const struct ianus_executor_content_vnext *custody)
{
    if (!custody->generation || custody->held_count > IANUS_EXECUTOR_CONTENT_LIMIT ||
        custody->has_live_profile != present(custody->live_profile) ||
        (!custody->known && (custody->has_live_profile || custody->held_count)) ||
        (custody->has_live_profile && !custody->held_count)) return false;
    for (size_t i = 0; i < custody->held_count; ++i) {
        if (!present(custody->held[i])) return false;
        for (size_t j = 0; j < i; ++j)
            if (custody->held[i].high == custody->held[j].high &&
                custody->held[i].low == custody->held[j].low) return false;
    }
    return true;
}

static json_t *revision(uint64_t number)
{
    char text[21];
    const int count = snprintf(text, sizeof(text), "%" PRIu64, number);
    return count > 0 && (size_t)count < sizeof(text) ? json_stringn(text, (size_t)count) : NULL;
}

static json_t *identifier(struct ianus_metadata_id id)
{
    char text[IANUS_COMMAND_ID_LENGTH + 1u];
    ianus_command_id_format((struct ianus_command_id){id.high, id.low}, text);
    return json_stringn(text, IANUS_COMMAND_ID_LENGTH);
}

bool ianus_executor_content_vnext_inject(json_t *status, const struct ianus_executor_content_vnext *custody)
{
    if (!json_is_object(status) || json_object_get(status, IANUS_EXECUTOR_CONTENT_FIELD) ||
        !custody || !valid(custody)) return false;
    json_t *object = json_object(), *held = json_array();
    bool ok = object && held;
    for (size_t i = 0; ok && i < custody->held_count; ++i)
        ok = json_array_append_new(held, identifier(custody->held[i])) == 0;
    ok = ok && json_object_set_new(object, "generation", revision(custody->generation)) == 0 &&
        json_object_set_new(object, "intent_revision", revision(custody->intent_revision)) == 0 &&
        json_object_set_new(object, "known", json_boolean(custody->known)) == 0 &&
        json_object_set_new(object, "live_profile",
            custody->has_live_profile ? identifier(custody->live_profile) : json_null()) == 0 &&
        json_object_set(object, "held", held) == 0 && json_object_set(status, IANUS_EXECUTOR_CONTENT_FIELD, object) == 0;
    json_decref(held);
    json_decref(object);
    return ok;
}

static bool read_revision(const json_t *value, uint64_t *out)
{
    const char *text = json_string_value(value);
    const size_t length = json_string_length(value);
    if (!text || !length || length > 20u || (length > 1u && text[0] == '0')) return false;
    uint64_t number = 0;
    for (size_t i = 0; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return false;
        const unsigned int digit = (unsigned int)(text[i] - '0');
        if (number > (UINT64_MAX - digit) / 10u) return false;
        number = number * 10u + digit;
    }
    *out = number;
    return true;
}

static bool read_id(const json_t *value, struct ianus_metadata_id *out)
{
    const char *text = json_string_value(value);
    if (!text || json_string_length(value) != IANUS_COMMAND_ID_LENGTH) return false;
    /* Profile/object identifiers may have a zero high or low word. The
     * command-id parser requires both words nonzero, so parse the two words
     * here and enforce the metadata ID rule. */
    uint64_t words[2] = {0};
    for (size_t i = 0; i < IANUS_COMMAND_ID_LENGTH; ++i) {
        const char symbol = text[i];
        uint64_t digit;
        if (symbol >= '0' && symbol <= '9') digit = (uint64_t)(symbol - '0');
        else if (symbol >= 'a' && symbol <= 'f') digit = (uint64_t)(symbol - 'a') + 10u;
        else return false;
        words[i / 16u] = (words[i / 16u] << 4u) | digit;
    }
    *out = (struct ianus_metadata_id){words[0], words[1]};
    return present(*out);
}

bool ianus_executor_content_vnext_extract(const json_t *status, uint64_t expected_generation,
    uint64_t expected_intent_revision, struct ianus_executor_content_vnext *out)
{
    const json_t *object = json_object_get(status, IANUS_EXECUTOR_CONTENT_FIELD);
    if (!out || !json_is_object(object) || json_object_size(object) != 5u ||
        !json_is_true(json_object_get(object, "known"))) return false;
    struct ianus_executor_content_vnext result = {.known = true};
    if (!read_revision(json_object_get(object, "generation"), &result.generation) ||
        !read_revision(json_object_get(object, "intent_revision"), &result.intent_revision) ||
        result.generation != expected_generation || result.intent_revision != expected_intent_revision) return false;
    const json_t *live = json_object_get(object, "live_profile"), *held = json_object_get(object, "held");
    result.has_live_profile = !json_is_null(live);
    if ((result.has_live_profile && !read_id(live, &result.live_profile)) || !json_is_array(held))
        return false;
    result.held_count = json_array_size(held);
    if (result.held_count > IANUS_EXECUTOR_CONTENT_LIMIT) return false;
    for (size_t i = 0; i < result.held_count; ++i)
        if (!read_id(json_array_get(held, i), &result.held[i])) return false;
    if (!valid(&result)) return false;
    *out = result;
    return true;
}
