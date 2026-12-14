#include "ianus_registry_codec_vnext.h"

#include <inttypes.h>
#include <jansson.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <string.h>

#define CANONICAL_JSON (JSON_COMPACT | JSON_SORT_KEYS)
#define REGISTRY_DEPTH 5u
#define IPV4_CIDR_MAX 18u

static const char hex_digits[] = "0123456789abcdef";

struct buffer_span {
    uintptr_t begin;
    size_t size;
};

static bool disjoint(const struct buffer_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const uintptr_t begin = spans[i].begin;
        if (begin == 0 || spans[i].size > UINTPTR_MAX - begin) {
            return false;
        }
        const uintptr_t end = begin + spans[i].size;
        for (size_t j = 0; j < i; ++j) {
            if (begin < spans[j].begin + spans[j].size && spans[j].begin < end) {
                return false;
            }
        }
    }
    return true;
}

static bool digit(char byte)
{
    return byte >= '0' && byte <= '9';
}

static bool decimal(const char *bytes, size_t length, uint64_t max, uint64_t *out)
{
    if (length == 0 || (length > 1 && bytes[0] == '0')) {
        return false;
    }
    uint64_t number = 0;
    for (size_t i = 0; i < length; ++i) {
        if (!digit(bytes[i])) {
            return false;
        }
        const uint64_t next = (uint64_t)(bytes[i] - '0');
        if (next > max || number > (max - next) / 10) {
            return false;
        }
        number = number * 10 + next;
    }
    *out = number;
    return true;
}

/* Read the address part of a literal, advancing the caller to its suffix. */
static bool ipv4(const char *bytes, size_t length, uint32_t *address, size_t *end)
{
    uint32_t result = 0;
    size_t position = 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (i != 0 && (position == length || bytes[position++] != '.')) {
            return false;
        }
        const size_t start = position;
        while (position < length && digit(bytes[position])) {
            ++position;
        }
        uint64_t octet;
        if (position - start > 3 || !decimal(bytes + start, position - start, 255, &octet)) {
            return false;
        }
        result = (result << 8) | (uint32_t)octet;
    }
    *address = result;
    *end = position;
    return true;
}

static bool canonical_network(uint32_t network, uint8_t prefix)
{
    return prefix == 32 || (prefix < 32 && (network & (UINT32_MAX >> prefix)) == 0);
}

static bool canonical_suffix(const struct ianus_registry_dns_suffix *suffix)
{
    const size_t length = suffix->length;
    if (length == 0 || length > IANUS_REGISTRY_DNS_NAME_LIMIT) {
        return false;
    }
    size_t label_size = 0;
    for (size_t i = 0; i < length; ++i) {
        const char byte = suffix->bytes[i];
        if (byte == '.') {
            if (label_size == 0 || suffix->bytes[i - 1] == '-') {
                return false;
            }
            label_size = 0;
        } else {
            if (!((byte >= 'a' && byte <= 'z') || digit(byte) ||
                  (byte == '-' && label_size != 0)) || ++label_size > 63) {
                return false;
            }
        }
    }
    if (label_size == 0 || suffix->bytes[length - 1] == '-') {
        return false;
    }
    uint32_t ignored;
    size_t end;
    return !ipv4(suffix->bytes, length, &ignored, &end) || end != length;
}

bool ianus_registry_dns_validate(const struct ianus_registry_dns *dns)
{
    if (dns == NULL || dns->count > IANUS_REGISTRY_DNS_LIMIT) {
        return false;
    }
    for (size_t i = 0; i < dns->count; ++i) {
        const struct ianus_registry_dns_suffix *suffix = &dns->suffixes[i];
        if (!canonical_suffix(suffix)) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            const struct ianus_registry_dns_suffix *previous = &dns->suffixes[j];
            if (suffix->length == previous->length &&
                memcmp(suffix->bytes, previous->bytes, suffix->length) == 0) {
                return false;
            }
        }
    }
    return true;
}

bool ianus_registry_overrides_validate(const struct ianus_registry_overrides *overrides)
{
    if (overrides == NULL || overrides->count > IANUS_REGISTRY_RULE_LIMIT) {
        return false;
    }
    for (size_t i = 0; i < overrides->count; ++i) {
        const struct ianus_registry_rule *rule = &overrides->rules[i];
        if (!canonical_network(rule->network, rule->prefix) ||
            (rule->route != IANUS_REGISTRY_ROUTE_DIRECT && rule->route != IANUS_REGISTRY_ROUTE_AWG)) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            const struct ianus_registry_rule *previous = &overrides->rules[j];
            if (rule->network == previous->network && rule->prefix == previous->prefix &&
                rule->route != previous->route) {
                return false;
            }
        }
    }
    return true;
}

bool ianus_registry_validate(const struct ianus_registry_state *state)
{
    return state != NULL && ianus_metadata_validate(&state->metadata) &&
           ianus_registry_dns_validate(&state->dns) &&
           ianus_registry_overrides_validate(&state->overrides);
}

bool ianus_registry_parse_cidr(const char *bytes, size_t length,
                               uint32_t *network, uint8_t *prefix)
{
    uint32_t address;
    uint64_t width;
    size_t end;
    if (bytes == NULL || network == NULL || prefix == NULL || length > IPV4_CIDR_MAX ||
        !ipv4(bytes, length, &address, &end) || end == length || bytes[end] != '/' ||
        !decimal(bytes + end + 1, length - end - 1, 32, &width) ||
        !canonical_network(address, (uint8_t)width)) {
        return false;
    }
    *network = address;
    *prefix = (uint8_t)width;
    return true;
}

static bool has_fields(const json_t *object, size_t count)
{
    return json_is_object(object) && json_object_size(object) == count;
}

static bool text_equal(const json_t *item, const char *literal)
{
    const char *text = json_string_value(item);
    const size_t length = strlen(literal);
    return text != NULL && json_string_length(item) == length && memcmp(text, literal, length) == 0;
}

static bool read_revision(const json_t *json, uint64_t *revision)
{
    const char *text = json_string_value(json);
    const size_t length = json_string_length(json);
    return text != NULL && length <= 20 && decimal(text, length, UINT64_MAX, revision);
}

static int hex_nibble(char byte)
{
    if (digit(byte)) {
        return byte - '0';
    }
    if (byte >= 'a' && byte <= 'f') {
        return byte - 'a' + 10;
    }
    return -1;
}

static bool read_hex(const json_t *item, uint8_t *bytes, size_t length)
{
    const char *text = json_string_value(item);
    if (text == NULL || json_string_length(item) != 2 * length) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        const int high = hex_nibble(text[2 * i]);
        const int low = hex_nibble(text[2 * i + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        bytes[i] = (uint8_t)(16 * high + low);
    }
    return true;
}

static bool read_id(const json_t *json, struct ianus_metadata_id *id)
{
    uint8_t bytes[16];
    if (!read_hex(json, bytes, sizeof(bytes))) {
        return false;
    }
    *id = (struct ianus_metadata_id){0};
    for (size_t i = 0; i < 8; ++i) {
        id->high = (id->high << 8) | bytes[i];
        id->low = (id->low << 8) | bytes[i + 8];
    }
    return true;
}

static bool read_schema(const json_t *data)
{
    const json_t *schema = json_object_get(data, "schema");
    return json_is_integer(schema) && json_integer_value(schema) == IANUS_METADATA_SCHEMA;
}

static bool read_profile(const json_t *source, struct ianus_metadata_profile *profile)
{
    if (!has_fields(source, 6) || !read_id(json_object_get(source, "id"), &profile->id) ||
        !read_revision(json_object_get(source, "revision"), &profile->revision) ||
        !read_id(json_object_get(source, "object"), &profile->content.object) ||
        !read_hex(json_object_get(source, "sha256"), profile->content.sha256,
                  sizeof(profile->content.sha256))) {
        return false;
    }
    const json_t *size = json_object_get(source, "size");
    const json_int_t size_value = json_integer_value(size);
    const json_t *name = json_object_get(source, "name");
    const char *name_bytes = json_string_value(name);
    const size_t name_size = json_string_length(name);
    if (!json_is_integer(size) || size_value < 0 || size_value > IANUS_METADATA_ORIGINAL_LIMIT ||
        name_bytes == NULL || name_size > IANUS_METADATA_NAME_LIMIT) {
        return false;
    }
    profile->content.original_size = (uint32_t)size_value;
    profile->name.length = name_size;
    memcpy(profile->name.bytes, name_bytes, name_size);
    return true;
}

static bool read_metadata(const json_t *data, struct ianus_metadata_model *model)
{
    const json_t *enabled = json_object_get(data, "vpn_enabled");
    const json_t *profiles = json_object_get(data, "profiles");
    if (!read_schema(data) || !read_revision(json_object_get(data, "generation"), &model->generation) ||
        !read_revision(json_object_get(data, "order_revision"), &model->order_revision) ||
        !read_id(json_object_get(data, "last_issued_profile_id"), &model->last_issued_profile_id) ||
        !json_is_boolean(enabled) || !json_is_array(profiles) ||
        json_array_size(profiles) > IANUS_METADATA_PROFILE_LIMIT) {
        return false;
    }
    model->schema = IANUS_METADATA_SCHEMA;
    model->vpn_enabled = json_is_true(enabled);
    model->count = json_array_size(profiles);
    for (size_t i = 0; i < model->count; ++i) {
        if (!read_profile(json_array_get(profiles, i), &model->profiles[i])) {
            return false;
        }
    }
    return true;
}

static bool read_dns(const json_t *source, struct ianus_registry_dns *dns)
{
    const json_t *suffixes = json_object_get(source, "wan_suffixes");
    if (!has_fields(source, 2) || !read_revision(json_object_get(source, "revision"), &dns->revision) ||
        !json_is_array(suffixes) || json_array_size(suffixes) > IANUS_REGISTRY_DNS_LIMIT) {
        return false;
    }
    dns->count = json_array_size(suffixes);
    for (size_t i = 0; i < dns->count; ++i) {
        const json_t *suffix = json_array_get(suffixes, i);
        const char *bytes = json_string_value(suffix);
        const size_t length = json_string_length(suffix);
        if (bytes == NULL || length > IANUS_REGISTRY_DNS_NAME_LIMIT) {
            return false;
        }
        dns->suffixes[i].length = (uint8_t)length;
        memcpy(dns->suffixes[i].bytes, bytes, length);
    }
    return true;
}

static bool read_rule(const json_t *source, struct ianus_registry_rule *rule)
{
    const json_t *cidr = json_object_get(source, "cidr");
    if (!has_fields(source, 2) ||
        !ianus_registry_parse_cidr(json_string_value(cidr), json_string_length(cidr),
                                   &rule->network, &rule->prefix)) {
        return false;
    }
    const json_t *route = json_object_get(source, "route");
    if (text_equal(route, "direct")) {
        rule->route = IANUS_REGISTRY_ROUTE_DIRECT;
    } else if (text_equal(route, "awg")) {
        rule->route = IANUS_REGISTRY_ROUTE_AWG;
    } else {
        return false;
    }
    return true;
}

static bool read_overrides(const json_t *source, struct ianus_registry_overrides *overrides)
{
    const json_t *rules = json_object_get(source, "rules");
    if (!has_fields(source, 2) ||
        !read_revision(json_object_get(source, "revision"), &overrides->revision) ||
        !json_is_array(rules) || json_array_size(rules) > IANUS_REGISTRY_RULE_LIMIT) {
        return false;
    }
    overrides->count = json_array_size(rules);
    for (size_t i = 0; i < overrides->count; ++i) {
        if (!read_rule(json_array_get(rules, i), &overrides->rules[i])) {
            return false;
        }
    }
    return true;
}

static bool read_registry(const json_t *data, struct ianus_registry_state *scratch)
{
    return has_fields(data, 9) && text_equal(json_object_get(data, "routing_mode"), "split") &&
           read_metadata(data, &scratch->metadata) && read_dns(json_object_get(data, "dns"), &scratch->dns) &&
           read_overrides(json_object_get(data, "overrides"), &scratch->overrides) &&
           ianus_registry_validate(scratch);
}

static bool put(json_t *object, const char *key, json_t *value)
{
    return value != NULL && json_object_set_new(object, key, value) == 0;
}

static bool append(json_t *array, json_t *value)
{
    return value != NULL && json_array_append_new(array, value) == 0;
}

static json_t *write_revision(uint64_t revision)
{
    char text[sizeof("18446744073709551615")];
    const int length = snprintf(text, sizeof(text), "%" PRIu64, revision);
    return length > 0 && (size_t)length < sizeof(text) ? json_stringn(text, (size_t)length) : NULL;
}

static void write_hex(char *text, const uint8_t *bytes, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        text[2 * i] = hex_digits[bytes[i] >> 4];
        text[2 * i + 1] = hex_digits[bytes[i] & 15u];
    }
}

static json_t *write_id(const struct ianus_metadata_id *id)
{
    uint8_t bytes[16];
    char text[32];
    for (unsigned i = 0; i < 8; ++i) {
        const unsigned shift = 56 - 8 * i;
        bytes[i] = (uint8_t)(id->high >> shift);
        bytes[i + 8] = (uint8_t)(id->low >> shift);
    }
    write_hex(text, bytes, sizeof(bytes));
    return json_stringn(text, sizeof(text));
}

static json_t *write_digest(const uint8_t *digest)
{
    char text[2 * IANUS_METADATA_DIGEST_BYTES];
    write_hex(text, digest, IANUS_METADATA_DIGEST_BYTES);
    return json_stringn(text, sizeof(text));
}

static json_t *write_profile(const struct ianus_metadata_profile *profile)
{
    json_t *object = json_object();
    if (object != NULL && put(object, "id", write_id(&profile->id)) &&
        put(object, "revision", write_revision(profile->revision)) &&
        put(object, "object", write_id(&profile->content.object)) &&
        put(object, "name", json_stringn((const char *)profile->name.bytes, profile->name.length)) &&
        put(object, "size", json_integer((json_int_t)profile->content.original_size)) &&
        put(object, "sha256", write_digest(profile->content.sha256))) {
        return object;
    }
    json_decref(object);
    return NULL;
}

static json_t *write_profiles(const struct ianus_metadata_model *model)
{
    json_t *array = json_array();
    if (array == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < model->count; ++i) {
        if (!append(array, write_profile(&model->profiles[i]))) {
            json_decref(array);
            return NULL;
        }
    }
    return array;
}

static json_t *write_suffixes(const struct ianus_registry_dns *dns)
{
    json_t *suffixes = json_array();
    if (suffixes == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < dns->count; ++i) {
        const struct ianus_registry_dns_suffix *suffix = &dns->suffixes[i];
        if (!append(suffixes, json_stringn(suffix->bytes, suffix->length))) {
            json_decref(suffixes);
            return NULL;
        }
    }
    return suffixes;
}

static json_t *write_dns(const struct ianus_registry_dns *dns)
{
    json_t *object = json_object();
    if (object != NULL && put(object, "revision", write_revision(dns->revision)) &&
        put(object, "wan_suffixes", write_suffixes(dns))) {
        return object;
    }
    json_decref(object);
    return NULL;
}

static json_t *write_cidr(const struct ianus_registry_rule *rule)
{
    char text[IPV4_CIDR_MAX + 1];
    const uint32_t network = rule->network;
    const int length = snprintf(text, sizeof(text), "%u.%u.%u.%u/%u",
                                (unsigned)(network >> 24), (unsigned)((network >> 16) & 255u),
                                (unsigned)((network >> 8) & 255u), (unsigned)(network & 255u),
                                (unsigned)rule->prefix);
    return length > 0 && (size_t)length < sizeof(text) ? json_stringn(text, (size_t)length) : NULL;
}

static json_t *write_rule(const struct ianus_registry_rule *rule)
{
    json_t *object = json_object();
    const char *route = rule->route == IANUS_REGISTRY_ROUTE_AWG ? "awg" : "direct";
    if (object != NULL && put(object, "cidr", write_cidr(rule)) &&
        put(object, "route", json_string(route))) {
        return object;
    }
    json_decref(object);
    return NULL;
}

static json_t *write_rules(const struct ianus_registry_overrides *overrides)
{
    json_t *rules = json_array();
    if (rules == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < overrides->count; ++i) {
        if (!append(rules, write_rule(&overrides->rules[i]))) {
            json_decref(rules);
            return NULL;
        }
    }
    return rules;
}

static json_t *write_overrides(const struct ianus_registry_overrides *overrides)
{
    json_t *object = json_object();
    if (object != NULL && put(object, "revision", write_revision(overrides->revision)) &&
        put(object, "rules", write_rules(overrides))) {
        return object;
    }
    json_decref(object);
    return NULL;
}

static json_t *write_registry(const struct ianus_registry_state *state)
{
    const struct ianus_metadata_model *model = &state->metadata;
    json_t *object = json_object();
    if (object != NULL && put(object, "schema", json_integer(IANUS_METADATA_SCHEMA)) &&
        put(object, "generation", write_revision(model->generation)) &&
        put(object, "order_revision", write_revision(model->order_revision)) &&
        put(object, "last_issued_profile_id", write_id(&model->last_issued_profile_id)) &&
        put(object, "vpn_enabled", json_boolean(model->vpn_enabled)) &&
        put(object, "profiles", write_profiles(model)) && put(object, "dns", write_dns(&state->dns)) &&
        put(object, "overrides", write_overrides(&state->overrides)) &&
        put(object, "routing_mode", json_string("split"))) {
        return object;
    }
    json_decref(object);
    return NULL;
}

struct digest_sink {
    mbedtls_sha256_context sha256;
    size_t size;
};

static int digest_chunk(const char *bytes, size_t size, void *context)
{
    struct digest_sink *sink = context;
    if (size > SIZE_MAX - sink->size ||
        mbedtls_sha256_update(&sink->sha256, (const unsigned char *)bytes, size) != 0) {
        return -1;
    }
    sink->size += size;
    return 0;
}

static bool canonical_digest(const json_t *data, uint8_t digest[IANUS_METADATA_DIGEST_BYTES],
                             size_t *data_size)
{
    struct digest_sink sink = {0};
    mbedtls_sha256_init(&sink.sha256);
    bool success = mbedtls_sha256_starts(&sink.sha256, 0) == 0 &&
                   json_dump_callback(data, digest_chunk, &sink, CANONICAL_JSON) == 0;
    if (success) {
        /* The pinned implementation clears the context on finish. */
        success = mbedtls_sha256_finish(&sink.sha256, digest) == 0;
    } else {
        mbedtls_sha256_free(&sink.sha256);
    }
    *data_size = sink.size;
    return success;
}

/* Bound parser depth before allocation. JSON syntax and UTF-8 are checked by Jansson. */
static bool preflight(const uint8_t *bytes, size_t size, size_t limit)
{
    uint8_t opening[REGISTRY_DEPTH];
    size_t depth = 0;
    bool quoted = false;
    bool escaped = false;
    for (size_t i = 0; i < size; ++i) {
        const uint8_t byte = bytes[i];
        if (byte == 0) {
            return false;
        }
        if (quoted) {
            if (escaped) {
                escaped = false;
            } else if (byte == '\\') {
                escaped = true;
            } else if (byte == '"') {
                quoted = false;
            }
        } else if (byte == '"') {
            quoted = true;
        } else if (byte == '{' || byte == '[') {
            if (depth == limit) {
                return false;
            }
            opening[depth++] = byte;
        } else if (byte == '}' || byte == ']') {
            if (depth == 0 || opening[--depth] != (byte == '}' ? '{' : '[')) {
                return false;
            }
        }
    }
    return depth == 0 && !quoted;
}

struct parsed_document {
    json_t *root;
    const json_t *data;
    uint8_t digest[IANUS_METADATA_DIGEST_BYTES];
};

static enum ianus_registry_codec_result parse_document(
    const uint8_t *bytes, size_t size, size_t depth, struct parsed_document *document)
{
    if (!preflight(bytes, size, depth)) {
        return IANUS_REGISTRY_CODEC_INVALID;
    }
    json_error_t error = {0};
    json_t *root = json_loadb((const char *)bytes, size, JSON_REJECT_DUPLICATES, &error);
    if (root == NULL) {
        const enum json_error_code code = json_error_code(&error);
        if (code == json_error_invalid_syntax) {
            /* Decoding an object key or string can exhaust memory before
             * Jansson distinguishes the cause from a malformed token. */
            return IANUS_REGISTRY_CODEC_PARSE;
        }
        /* The pinned loader's initial lexer/DOM allocations can fail before
         * publishing an explicit error. A silent failure is a provider error. */
        return code == json_error_out_of_memory || code == json_error_unknown ?
            IANUS_REGISTRY_CODEC_PROVIDER : IANUS_REGISTRY_CODEC_INVALID;
    }
    const json_t *data = json_object_get(root, "data");
    if (!has_fields(root, 2) || !json_is_object(data) ||
        !read_hex(json_object_get(root, "sha256"), document->digest, sizeof(document->digest))) {
        json_decref(root);
        return IANUS_REGISTRY_CODEC_INVALID;
    }
    document->root = root;
    document->data = data;
    return IANUS_REGISTRY_CODEC_OK;
}

static enum ianus_registry_codec_result verify_digest(const struct parsed_document *document)
{
    uint8_t actual[IANUS_METADATA_DIGEST_BYTES];
    size_t ignored;
    if (!canonical_digest(document->data, actual, &ignored)) {
        return IANUS_REGISTRY_CODEC_PROVIDER;
    }
    return memcmp(actual, document->digest, sizeof(actual)) == 0 ? IANUS_REGISTRY_CODEC_OK :
                                                                 IANUS_REGISTRY_CODEC_INTEGRITY;
}

struct output_sink {
    uint8_t *bytes;
    size_t capacity;
    size_t size;
};

static int output_chunk(const char *bytes, size_t size, void *context)
{
    struct output_sink *sink = context;
    if (size > sink->capacity - sink->size) {
        return -1;
    }
    memcpy(sink->bytes + sink->size, bytes, size);
    sink->size += size;
    return 0;
}

static enum ianus_registry_codec_result write_envelope(json_t *data, uint8_t *bytes, size_t capacity,
                                                       size_t limit, size_t *size)
{
    const size_t overhead = sizeof("{\"data\":,\"sha256\":\"\"}") - 1 + 2 * IANUS_METADATA_DIGEST_BYTES;
    uint8_t digest[IANUS_METADATA_DIGEST_BYTES];
    size_t data_size;
    enum ianus_registry_codec_result result = IANUS_REGISTRY_CODEC_PROVIDER;
    if (data != NULL && canonical_digest(data, digest, &data_size)) {
        if (data_size > limit - overhead || data_size + overhead > capacity) {
            result = IANUS_REGISTRY_CODEC_CAPACITY;
        } else {
            struct output_sink sink = {bytes, data_size + overhead, 0};
            json_t *root = json_object();
            if (root != NULL && json_object_set(root, "data", data) == 0 &&
                put(root, "sha256", write_digest(digest)) &&
                json_dump_callback(root, output_chunk, &sink, CANONICAL_JSON) == 0 &&
                sink.size == sink.capacity) {
                *size = sink.size;
                result = IANUS_REGISTRY_CODEC_OK;
            }
            json_decref(root);
        }
    }
    json_decref(data);
    return result;
}

enum ianus_registry_codec_result ianus_registry_encode(
    const struct ianus_registry_state *state, uint8_t *bytes, size_t capacity, size_t *size)
{
    const struct buffer_span spans[] = {
        {(uintptr_t)state, sizeof(*state)}, {(uintptr_t)bytes, capacity}, {(uintptr_t)size, sizeof(*size)},
    };
    if (!disjoint(spans, sizeof(spans) / sizeof(spans[0]))) {
        return IANUS_REGISTRY_CODEC_BUFFER;
    }
    if (!ianus_registry_validate(state)) {
        return IANUS_REGISTRY_CODEC_INVALID;
    }
    return write_envelope(write_registry(state), bytes, capacity, IANUS_REGISTRY_JSON_LIMIT, size);
}

enum ianus_registry_codec_result ianus_registry_decode(
    const uint8_t *bytes, size_t size, struct ianus_registry_state *out,
    struct ianus_registry_state *scratch)
{
    if (size > IANUS_REGISTRY_JSON_LIMIT) {
        return IANUS_REGISTRY_CODEC_CAPACITY;
    }
    const struct buffer_span spans[] = {
        {(uintptr_t)bytes, size}, {(uintptr_t)out, sizeof(*out)}, {(uintptr_t)scratch, sizeof(*scratch)},
    };
    if (!disjoint(spans, sizeof(spans) / sizeof(spans[0]))) {
        return IANUS_REGISTRY_CODEC_BUFFER;
    }
    struct parsed_document document;
    enum ianus_registry_codec_result result = parse_document(bytes, size, REGISTRY_DEPTH, &document);
    if (result != IANUS_REGISTRY_CODEC_OK) {
        return result;
    }
    memset(scratch, 0, sizeof(*scratch));
    result = read_registry(document.data, scratch) ? verify_digest(&document) : IANUS_REGISTRY_CODEC_INVALID;
    if (result == IANUS_REGISTRY_CODEC_OK) {
        memcpy(out, scratch, sizeof(*out));
    }
    json_decref(document.root);
    return result;
}
