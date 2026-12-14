#include "ianus_command_codec_vnext.h"

#include <jansson.h>
#include <string.h>

struct wire_shape {
    size_t depth;
    size_t containers;
    size_t separators;
    size_t strings;
};

size_t ianus_command_wire_limit(enum ianus_command_kind kind)
{
    switch (kind) {
    case IANUS_COMMAND_DNS:
        return IANUS_COMMAND_DNS_LIMIT;
    case IANUS_COMMAND_OVERRIDES:
        return IANUS_COMMAND_OVERRIDES_LIMIT;
    case IANUS_COMMAND_RENAME:
    case IANUS_COMMAND_REORDER:
    case IANUS_COMMAND_DELETE:
    case IANUS_COMMAND_OFF:
    case IANUS_COMMAND_ENABLE:
    case IANUS_COMMAND_CONNECT:
    case IANUS_COMMAND_CAPTURE_ADD:
    case IANUS_COMMAND_CAPTURE_REPLACE:
        return IANUS_COMMAND_CONTROL_LIMIT;
    }
    return 0;
}

static struct wire_shape shape_limit(enum ianus_command_kind kind)
{
    switch (kind) {
    case IANUS_COMMAND_DNS:
        return (struct wire_shape){
            2u, 2u, IANUS_REGISTRY_DNS_LIMIT + 2u, IANUS_REGISTRY_DNS_LIMIT + 3u,
        };
    case IANUS_COMMAND_OVERRIDES:
        return (struct wire_shape){
            3u, IANUS_REGISTRY_RULE_LIMIT + 2u, 4u * IANUS_REGISTRY_RULE_LIMIT + 2u,
            4u * IANUS_REGISTRY_RULE_LIMIT + 3u,
        };
    case IANUS_COMMAND_REORDER:
        return (struct wire_shape){
            2u, 2u, IANUS_METADATA_PROFILE_LIMIT + 2u, IANUS_METADATA_PROFILE_LIMIT + 3u,
        };
    default:
        return (struct wire_shape){1u, 1u, 9u, 9u};
    }
}

/* Bound token storage and DOM shape before allocation. Jansson checks JSON
 * syntax and UTF-8. Spaces outside strings are charged only to the wire cap.
 */
static bool preflight(const uint8_t *bytes, size_t size, struct wire_shape limit)
{
    struct wire_shape observed = {0};
    uint8_t opening[3];
    size_t string_size = 0;
    size_t atom_size = 0;
    bool in_string = false;
    bool escaped = false;

    for (size_t i = 0; i < size; ++i) {
        const uint8_t byte = bytes[i];
        if (byte == 0) {
            return false;
        }
        if (in_string) {
            if (!escaped && byte == '"') {
                in_string = false;
                continue;
            }
            if (++string_size > 6u * IANUS_REGISTRY_DNS_NAME_LIMIT) {
                return false;
            }
            escaped = !escaped && byte == '\\';
            continue;
        }
        switch (byte) {
        case '"':
            if (++observed.strings > limit.strings) {
                return false;
            }
            string_size = 0;
            in_string = true;
            break;
        case '{':
        case '[':
            if (observed.depth == limit.depth || ++observed.containers > limit.containers) {
                return false;
            }
            opening[observed.depth++] = byte;
            break;
        case '}':
        case ']':
            if (observed.depth == 0 || opening[--observed.depth] != (byte == '}' ? '{' : '[')) {
                return false;
            }
            break;
        case ',':
        case ':':
            if (++observed.separators > limit.separators) {
                return false;
            }
            break;
        case ' ':
        case '\t':
        case '\n':
        case '\r':
            break;
        default:
            if (++atom_size > 20u) {
                return false;
            }
            continue;
        }
        atom_size = 0;
    }
    return observed.depth == 0 && !in_string;
}

static bool overlap(const void *left, size_t left_size, const void *right, size_t right_size)
{
    const uintptr_t a = (uintptr_t)left;
    const uintptr_t b = (uintptr_t)right;
    return left_size > UINTPTR_MAX - a || right_size > UINTPTR_MAX - b ||
           (a < b + right_size && b < a + left_size);
}

static bool has_fields(const json_t *object, size_t count)
{
    return json_is_object(object) && json_object_size(object) == count;
}

static bool read_revision(const json_t *item, uint64_t *out)
{
    const char *text = json_string_value(item);
    const size_t size = json_string_length(item);
    if (text == NULL || size == 0 || size > 20u || (size > 1u && text[0] == '0')) {
        return false;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i) {
        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        const uint64_t digit = (uint64_t)(text[i] - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return true;
}

static int hex_nibble(char byte)
{
    if (byte >= '0' && byte <= '9') {
        return byte - '0';
    }
    return byte >= 'a' && byte <= 'f' ? byte - 'a' + 10 : -1;
}

static bool read_hex(const json_t *item, uint8_t *out, size_t size)
{
    const char *text = json_string_value(item);
    if (text == NULL || json_string_length(item) != 2u * size) {
        return false;
    }
    for (size_t i = 0; i < size; ++i) {
        const int high = hex_nibble(text[2u * i]);
        const int low = hex_nibble(text[2u * i + 1u]);
        if (high < 0 || low < 0) {
            return false;
        }
        out[i] = (uint8_t)(16 * high + low);
    }
    return true;
}

static bool id_equal(struct ianus_metadata_id first, struct ianus_metadata_id second)
{
    return first.high == second.high && first.low == second.low;
}

static bool read_id(const json_t *item, struct ianus_metadata_id *id)
{
    uint8_t raw[16];
    if (!read_hex(item, raw, sizeof(raw))) {
        return false;
    }
    *id = (struct ianus_metadata_id){0};
    for (size_t i = 0; i < 8u; ++i) {
        id->high = (id->high << 8u) | raw[i];
        id->low = (id->low << 8u) | raw[i + 8u];
    }
    return !id_equal(*id, (struct ianus_metadata_id){0});
}

static bool read_target(const json_t *object, struct ianus_metadata_id *id, uint64_t *revision)
{
    return read_id(json_object_get(object, "profile_id"), id) &&
           read_revision(json_object_get(object, "expected_revision"), revision);
}

static bool read_name(const json_t *item, struct ianus_metadata_name *name)
{
    const char *text = json_string_value(item);
    const size_t size = json_string_length(item);
    if (text == NULL || size > sizeof(name->bytes)) {
        return false;
    }
    name->length = size;
    memcpy(name->bytes, text, size);
    return ianus_metadata_name_valid(name);
}

static bool read_reorder(const json_t *object, struct ianus_metadata_command *out)
{
    const json_t *ids = json_object_get(object, "profile_ids");
    if (!has_fields(object, 2u) ||
        !read_revision(json_object_get(object, "expected_order_revision"),
                       &out->data.reorder.expected_order_revision) ||
        !json_is_array(ids) || json_array_size(ids) > IANUS_METADATA_PROFILE_LIMIT) {
        return false;
    }
    out->data.reorder.count = json_array_size(ids);
    for (size_t i = 0; i < out->data.reorder.count; ++i) {
        const struct ianus_metadata_id *previous = out->data.reorder.ids;
        struct ianus_metadata_id *id = &out->data.reorder.ids[i];
        if (!read_id(json_array_get(ids, i), id)) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (id_equal(*id, previous[j])) {
                return false;
            }
        }
    }
    return true;
}

static bool read_dns(const json_t *object, struct ianus_registry_dns *out)
{
    const json_t *entries = json_object_get(object, "wan_suffixes");
    if (!has_fields(object, 2u) || !json_is_array(entries) ||
        json_array_size(entries) > IANUS_REGISTRY_DNS_LIMIT ||
        !read_revision(json_object_get(object, "expected_dns_revision"), &out->revision)) {
        return false;
    }
    out->count = json_array_size(entries);
    for (size_t i = 0; i < out->count; ++i) {
        const json_t *entry = json_array_get(entries, i);
        const char *text = json_string_value(entry);
        const size_t size = json_string_length(entry);
        if (text == NULL || size > IANUS_REGISTRY_DNS_NAME_LIMIT) {
            return false;
        }
        out->suffixes[i].length = (uint8_t)size;
        memcpy(out->suffixes[i].bytes, text, size);
    }
    return ianus_registry_dns_validate(out);
}

static bool read_rule(const json_t *object, struct ianus_registry_rule *rule)
{
    const json_t *cidr = json_object_get(object, "cidr");
    const char *route = json_string_value(json_object_get(object, "route"));
    if (!has_fields(object, 2u) || route == NULL ||
        !ianus_registry_parse_cidr(json_string_value(cidr), json_string_length(cidr),
                                  &rule->network, &rule->prefix)) {
        return false;
    }
    if (strcmp(route, "direct") == 0) {
        rule->route = IANUS_REGISTRY_ROUTE_DIRECT;
        return true;
    }
    if (strcmp(route, "awg") == 0) {
        rule->route = IANUS_REGISTRY_ROUTE_AWG;
        return true;
    }
    return false;
}

static bool read_overrides(const json_t *object, struct ianus_registry_overrides *out)
{
    const json_t *entries = json_object_get(object, "rules");
    if (!has_fields(object, 2u) || !json_is_array(entries) ||
        json_array_size(entries) > IANUS_REGISTRY_RULE_LIMIT ||
        !read_revision(json_object_get(object, "expected_overrides_revision"), &out->revision)) {
        return false;
    }
    out->count = json_array_size(entries);
    for (size_t i = 0; i < out->count; ++i) {
        if (!read_rule(json_array_get(entries, i), &out->rules[i])) {
            return false;
        }
    }
    return ianus_registry_overrides_validate(out);
}

static bool alphanumeric(char byte)
{
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9');
}

static bool read_selector(const json_t *item, char *out)
{
    const char *text = json_string_value(item);
    const size_t size = json_string_length(item);
    if (text == NULL || size == 0 || size >= IANUS_COMMAND_SELECTOR_CAPACITY ||
        !alphanumeric(text[0])) {
        return false;
    }
    for (size_t i = 1; i < size; ++i) {
        if (!alphanumeric(text[i]) && text[i] != '.' && text[i] != '_' && text[i] != '-') {
            return false;
        }
    }
    memcpy(out, text, size);
    out[size] = '\0';
    return true;
}

static bool read_capture(const json_t *object, struct ianus_command *out)
{
    const bool replace = out->kind == IANUS_COMMAND_CAPTURE_REPLACE;
    const json_t *size = json_object_get(object, "size");
    const json_int_t value = json_integer_value(size);
    if (!has_fields(object, replace ? 5u : 4u) || !json_is_integer(size) ||
        value <= 0 || value > IANUS_METADATA_ORIGINAL_LIMIT ||
        !read_selector(json_object_get(object, "selector"), out->data.capture.selector) ||
        !read_hex(json_object_get(object, "sha256"), out->data.capture.sha256,
                  sizeof(out->data.capture.sha256))) {
        return false;
    }
    out->data.capture.size = (uint32_t)value;
    if (replace) {
        return read_target(object, &out->data.capture.profile_id, &out->data.capture.expected_revision);
    }
    return read_name(json_object_get(object, "name"), &out->data.capture.name);
}

static bool read_command(const json_t *object, struct ianus_command *out)
{
    struct ianus_metadata_command *metadata = &out->data.metadata;
    switch (out->kind) {
    case IANUS_COMMAND_RENAME:
        metadata->operation = IANUS_METADATA_RENAME;
        return has_fields(object, 2u) &&
               read_id(json_object_get(object, "profile_id"), &metadata->data.rename.id) &&
               read_name(json_object_get(object, "name"), &metadata->data.rename.name);
    case IANUS_COMMAND_REORDER:
        metadata->operation = IANUS_METADATA_REORDER;
        return read_reorder(object, metadata);
    case IANUS_COMMAND_DELETE:
        metadata->operation = IANUS_METADATA_DELETE;
        return has_fields(object, 2u) &&
               read_target(object, &metadata->data.remove.id, &metadata->data.remove.expected_revision);
    case IANUS_COMMAND_OFF:
    case IANUS_COMMAND_ENABLE:
        metadata->operation = IANUS_METADATA_SET_ENABLED;
        metadata->data.enabled = out->kind == IANUS_COMMAND_ENABLE;
        return has_fields(object, 0);
    case IANUS_COMMAND_CONNECT:
        return has_fields(object, 2u) &&
               read_target(object, &out->data.connect.profile_id, &out->data.connect.expected_revision);
    case IANUS_COMMAND_DNS:
        return read_dns(object, &out->data.dns);
    case IANUS_COMMAND_OVERRIDES:
        return read_overrides(object, &out->data.overrides);
    case IANUS_COMMAND_CAPTURE_ADD:
    case IANUS_COMMAND_CAPTURE_REPLACE:
        return read_capture(object, out);
    }
    return false;
}

enum ianus_command_codec_result ianus_command_decode(
    enum ianus_command_kind kind, const uint8_t *bytes, size_t size,
    struct ianus_command *out, struct ianus_command *scratch)
{
    const size_t limit = ianus_command_wire_limit(kind);
    if (limit == 0 || bytes == NULL || out == NULL || scratch == NULL) {
        return IANUS_COMMAND_CODEC_INVALID;
    }
    if (size == 0 || size > limit) {
        return IANUS_COMMAND_CODEC_SIZE;
    }
    if (overlap(bytes, size, out, sizeof(*out)) ||
        overlap(bytes, size, scratch, sizeof(*scratch)) ||
        overlap(out, sizeof(*out), scratch, sizeof(*scratch)) ||
        !preflight(bytes, size, shape_limit(kind))) {
        return IANUS_COMMAND_CODEC_INVALID;
    }
    json_error_t error = {0};
    json_t *object = json_loadb((const char *)bytes, size, JSON_REJECT_DUPLICATES, &error);
    if (object == NULL) {
        const enum json_error_code code = json_error_code(&error);
        return code == json_error_invalid_syntax || code == json_error_out_of_memory ||
               code == json_error_unknown ? IANUS_COMMAND_CODEC_PARSE : IANUS_COMMAND_CODEC_INVALID;
    }
    memset(scratch, 0, sizeof(*scratch));
    scratch->kind = kind;
    const bool decoded = read_command(object, scratch);
    json_decref(object);
    if (!decoded) {
        return IANUS_COMMAND_CODEC_INVALID;
    }
    *out = *scratch;
    return IANUS_COMMAND_CODEC_OK;
}
