#include "ianus_awg_profile_vnext.h"

#include <string.h>

struct profile_span {
    const uint8_t *bytes;
    size_t length;
};

enum profile_section { SECTION_NONE, SECTION_INTERFACE, SECTION_PEER };
enum line_action { LINE_COPY, LINE_SKIP, LINE_INVALID, LINE_UNSAFE };

static bool overlap(const void *left, size_t left_size, const void *right, size_t right_size)
{
    const uintptr_t a = (uintptr_t)left;
    const uintptr_t b = (uintptr_t)right;
    return left_size != 0u && right_size != 0u &&
           (a <= b ? b - a < left_size : a - b < right_size);
}

static bool allowed_ascii(uint8_t byte)
{
    return byte == '\t' || byte == '\n' || byte == '\r' || (byte >= 0x20u && byte < 0x7fu);
}

static bool utf8_text(const uint8_t *bytes, size_t size)
{
    if (size >= 3u && bytes[0] == 0xefu && bytes[1] == 0xbbu && bytes[2] == 0xbfu) return false;

    size_t i = 0u;
    while (i < size) {
        const uint8_t lead = bytes[i++];
        if (lead < 0x80u) {
            if (!allowed_ascii(lead) || (lead == '\r' && (i == size || bytes[i] != '\n'))) return false;
            continue;
        }

        uint32_t scalar;
        uint32_t minimum;
        size_t continuation;
        if (lead >= 0xc2u && lead <= 0xdfu) {
            scalar = lead & 0x1fu;
            minimum = 0xa0u;
            continuation = 1u;
        } else if (lead >= 0xe0u && lead <= 0xefu) {
            scalar = lead & 0x0fu;
            minimum = 0x800u;
            continuation = 2u;
        } else if (lead >= 0xf0u && lead <= 0xf4u) {
            scalar = lead & 0x07u;
            minimum = 0x10000u;
            continuation = 3u;
        } else {
            return false;
        }

        if (continuation > size - i) return false;
        for (size_t tail = 0u; tail < continuation; ++tail) {
            const uint8_t byte = bytes[i++];
            if ((byte & 0xc0u) != 0x80u) return false;
            scalar = (scalar << 6u) | (byte & 0x3fu);
        }
        if (scalar < minimum || scalar > 0x10ffffu || (scalar >= 0xd800u && scalar <= 0xdfffu))
            return false;
    }
    return true;
}

static uint8_t lower_ascii(uint8_t byte)
{
    return (byte >= 'A' && byte <= 'Z') ? (uint8_t)(byte + ('a' - 'A')) : byte;
}

static bool equal_ascii(struct profile_span span, const char *lower)
{
    if (span.length != strlen(lower)) return false;
    for (size_t i = 0; i < span.length; ++i)
        if (lower_ascii(span.bytes[i]) != (uint8_t)lower[i]) return false;
    return true;
}

static bool horizontal_space(uint8_t byte)
{
    return byte == ' ' || byte == '\t';
}

static struct profile_span trim(struct profile_span span)
{
    while (span.length != 0u && horizontal_space(span.bytes[0])) {
        ++span.bytes;
        --span.length;
    }
    while (span.length != 0u && horizontal_space(span.bytes[span.length - 1u])) --span.length;
    return span;
}

static bool letters_or_digits(struct profile_span field)
{
    if (field.length == 0u) return false;
    for (size_t i = 0; i < field.length; ++i) {
        const uint8_t byte = lower_ascii(field.bytes[i]);
        if (!(byte >= 'a' && byte <= 'z') && !(i != 0u && byte >= '0' && byte <= '9')) return false;
    }
    return true;
}

static bool zero_mark(struct profile_span value)
{
    if (equal_ascii(value, "off")) return true;
    size_t first = 0u;
    if (value.length > 2u && value.bytes[0] == '0' && value.bytes[1] == 'x') first = 2u;
    if (first == value.length) return false;
    for (size_t i = first; i < value.length; ++i)
        if (value.bytes[i] != '0') return false;
    return true;
}

static enum line_action check_field(struct profile_span field, struct profile_span value,
                                    enum profile_section section)
{
    if (equal_ascii(field, "preup") || equal_ascii(field, "postup") ||
        equal_ascii(field, "predown") || equal_ascii(field, "postdown")) return LINE_UNSAFE;

    bool permitted;
    if (equal_ascii(field, "table")) {
        permitted = equal_ascii(value, "auto") || equal_ascii(value, "off");
    } else if (equal_ascii(field, "fwmark")) {
        permitted = zero_mark(value);
    } else if (equal_ascii(field, "saveconfig")) {
        permitted = equal_ascii(value, "false");
    } else if (equal_ascii(field, "address") || equal_ascii(field, "mtu") || equal_ascii(field, "dns")) {
        permitted = true;
    } else {
        return LINE_COPY;
    }

    return permitted && section == SECTION_INTERFACE ? LINE_SKIP : LINE_UNSAFE;
}

struct profile_assignment {
    struct profile_span key;
    struct profile_span value;
};

static enum line_action check_line(struct profile_span *line, enum profile_section *section,
                                   struct profile_assignment *assignment)
{
    /* The pinned loader treats the first '#' as the start of a comment. */
    const uint8_t *comment = memchr(line->bytes, '#', line->length);
    if (comment != NULL) line->length = (size_t)(comment - line->bytes);
    *line = trim(*line);
    if (line->length == 0u) return LINE_SKIP;

    if (line->bytes[0] == '[') {
        if (*section == SECTION_NONE && equal_ascii(*line, "[interface]")) *section = SECTION_INTERFACE;
        else if (*section == SECTION_INTERFACE && equal_ascii(*line, "[peer]")) *section = SECTION_PEER;
        else return LINE_INVALID;
        return LINE_COPY;
    }

    const uint8_t *separator = memchr(line->bytes, '=', line->length);
    if (*section == SECTION_NONE || separator == NULL) return LINE_INVALID;
    const size_t field_length = (size_t)(separator - line->bytes);
    const struct profile_span field = trim((struct profile_span){ line->bytes, field_length });
    if (!letters_or_digits(field)) return LINE_INVALID;
    const struct profile_span value = trim((struct profile_span){ separator + 1, line->length - field_length - 1u });
    if (assignment) *assignment = (struct profile_assignment){ field, value };
    return check_field(field, value, *section);
}

static bool emit_network_field(const struct profile_assignment *assignment, enum profile_section section,
                               ianus_awg_network_visitor visitor, void *context)
{
    enum ianus_awg_network_field field;
    if (section == SECTION_INTERFACE && equal_ascii(assignment->key, "address")) field = IANUS_AWG_NETWORK_ADDRESS;
    else if (section == SECTION_INTERFACE && equal_ascii(assignment->key, "dns")) field = IANUS_AWG_NETWORK_DNS;
    else if (section == SECTION_INTERFACE && equal_ascii(assignment->key, "mtu")) field = IANUS_AWG_NETWORK_MTU;
    else if (section == SECTION_PEER && equal_ascii(assignment->key, "endpoint")) field = IANUS_AWG_NETWORK_ENDPOINT;
    else return true;
    return visitor(context, field, assignment->value.bytes, assignment->value.length);
}

static enum ianus_awg_profile_result scan_profile(const uint8_t *original, size_t size,
    uint8_t *native, size_t native_capacity, size_t *native_size,
    ianus_awg_network_visitor visitor, void *context)
{
    enum profile_section section = SECTION_NONE;
    size_t used = 0u;
    const uint8_t *cursor = original;
    const uint8_t *const end = original + size;
    while (cursor < end) {
        const uint8_t *newline = memchr(cursor, '\n', (size_t)(end - cursor));
        const uint8_t *line_end = newline != NULL ? newline : end;
        size_t length = (size_t)(line_end - cursor);
        if (length != 0u && cursor[length - 1u] == '\r') --length;
        struct profile_span line = { cursor, length };
        struct profile_assignment assignment = {0};
        const enum line_action action = check_line(&line, &section, visitor ? &assignment : NULL);
        if (action == LINE_INVALID) return IANUS_AWG_PROFILE_INVALID;
        if (action == LINE_UNSAFE) return IANUS_AWG_PROFILE_UNSAFE;
        if (visitor && assignment.key.length != 0u && !emit_network_field(&assignment, section, visitor, context))
            return IANUS_AWG_PROFILE_INVALID;
        if (native && action == LINE_COPY) {
            const size_t output_length = line.length + (newline != NULL ? 1u : 0u);
            if (output_length > native_capacity - used) return IANUS_AWG_PROFILE_CAPACITY;
            memcpy(native + used, line.bytes, line.length);
            used += line.length;
            if (newline != NULL) native[used++] = '\n';
        }
        cursor = newline != NULL ? newline + 1 : end;
    }
    if (section != SECTION_PEER) return IANUS_AWG_PROFILE_INVALID;
    if (native_size) *native_size = used;
    return IANUS_AWG_PROFILE_OK;
}

enum ianus_awg_profile_result ianus_awg_profile_prepare(const uint8_t *original, size_t size,
                                                        uint8_t *native, size_t native_capacity,
                                                        size_t *native_size)
{
    if (size > IANUS_AWG_PROFILE_LIMIT || native_capacity > IANUS_AWG_PROFILE_LIMIT)
        return IANUS_AWG_PROFILE_CAPACITY;
    if (original == NULL || size == 0u || native == NULL || native_size == NULL ||
        overlap(original, size, native, native_capacity) ||
        overlap(original, size, native_size, sizeof(*native_size)) ||
        overlap(native, native_capacity, native_size, sizeof(*native_size)) || !utf8_text(original, size))
        return IANUS_AWG_PROFILE_INVALID;

    return scan_profile(original, size, native, native_capacity, native_size, NULL, NULL);
}

enum ianus_awg_profile_result ianus_awg_profile_visit_network(const uint8_t *original, size_t size,
    ianus_awg_network_visitor visitor, void *context)
{
    if (size > IANUS_AWG_PROFILE_LIMIT) return IANUS_AWG_PROFILE_CAPACITY;
    if (!original || size == 0u || !visitor || !utf8_text(original, size)) return IANUS_AWG_PROFILE_INVALID;
    return scan_profile(original, size, NULL, 0u, NULL, visitor, context);
}
