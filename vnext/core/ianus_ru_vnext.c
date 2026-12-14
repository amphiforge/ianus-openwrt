#include "ianus_ru_vnext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool is_decimal(unsigned char byte)
{
    return byte >= '0' && byte <= '9';
}

static bool read_decimal(const unsigned char **cursor, const unsigned char *end,
                         size_t digit_limit, uint32_t maximum, uint32_t *out)
{
    const unsigned char *position = *cursor;
    if (position == end || !is_decimal(*position)) {
        return false;
    }

    const bool starts_with_zero = *position == '0';
    uint32_t value = 0U;
    size_t digits = 0U;
    do {
        value = value * 10U + (uint32_t)(*position - '0');
        ++position;
        ++digits;
        if (position == end || !is_decimal(*position)) {
            break;
        }
        if (digits == digit_limit || starts_with_zero) {
            return false;
        }
    } while (true);

    if (value > maximum) {
        return false;
    }
    *cursor = position;
    *out = value;
    return true;
}

bool ianus_ru_vnext_parse_address(const char *text, size_t length, uint32_t *out)
{
    if (text == NULL || out == NULL || length < 7U || length > 15U) {
        return false;
    }

    const unsigned char *cursor = (const unsigned char *)text;
    const unsigned char *const end = cursor + length;
    uint32_t address = 0U;
    for (size_t octet = 0U; octet < 4U; ++octet) {
        if (octet != 0U) {
            if (cursor == end || *cursor != '.') {
                return false;
            }
            ++cursor;
        }

        uint32_t value;
        if (!read_decimal(&cursor, end, 3U, 255U, &value)) {
            return false;
        }
        address = (address << 8U) | value;
    }

    if (cursor != end) {
        return false;
    }
    *out = address;
    return true;
}

bool ianus_ru_vnext_parse(const unsigned char *bytes, size_t length, struct ianus_ru_vnext *out)
{
    if (out == NULL) {
        return false;
    }
    out->count = 0U;
    if (bytes == NULL || length != IANUS_RU_VNEXT_BYTES) {
        return false;
    }

    const unsigned char *const end = bytes + length;
    const unsigned char *cursor = bytes;
    uint64_t addresses = 0U;
    for (size_t index = 0U; index < IANUS_RU_VNEXT_PREFIXES; ++index) {
        /* The longest legal address consumes 15 bytes, followed by '/'. */
        const size_t remaining = (size_t)(end - cursor);
        const size_t address_span = remaining < 16U ? remaining : 16U;
        const unsigned char *const slash = memchr(cursor, '/', address_span);
        uint32_t first;
        if (slash == NULL ||
            !ianus_ru_vnext_parse_address((const char *)cursor, (size_t)(slash - cursor), &first)) {
            return false;
        }

        cursor = slash + 1U;
        uint32_t prefix;
        if (!read_decimal(&cursor, end, 2U, 32U, &prefix) || cursor == end || *cursor != '\n') {
            return false;
        }
        ++cursor;

        const uint64_t width = UINT64_C(1) << (32U - prefix);
        const uint32_t host_mask = (uint32_t)(width - 1U);
        if ((first & host_mask) != 0U ||
            (index != 0U && out->ranges[index - 1U].last >= first)) {
            return false;
        }
        out->ranges[index] = (struct ianus_ru_vnext_range){ .first = first, .last = first | host_mask };
        addresses += width;
    }

    if (cursor != end || addresses != IANUS_RU_VNEXT_ADDRESSES) {
        return false;
    }
    out->count = IANUS_RU_VNEXT_PREFIXES;
    return true;
}

static bool horizontal_space(unsigned char byte)
{
    return byte == ' ' || byte == '\t';
}

static bool comment_text(const unsigned char *cursor, const unsigned char *end)
{
    while (cursor != end) {
        const unsigned char lead = *cursor++;
        if (lead < 0x80U) {
            if (lead != '\t' && (lead < 0x20U || lead == 0x7fU)) return false;
            continue;
        }

        uint32_t scalar, minimum;
        size_t tail;
        if (lead >= 0xc2U && lead <= 0xdfU) {
            scalar = lead & 0x1fU;
            minimum = 0xa0U;
            tail = 1U;
        } else if (lead >= 0xe0U && lead <= 0xefU) {
            scalar = lead & 0x0fU;
            minimum = 0x800U;
            tail = 2U;
        } else if (lead >= 0xf0U && lead <= 0xf4U) {
            scalar = lead & 0x07U;
            minimum = 0x10000U;
            tail = 3U;
        } else {
            return false;
        }
        if (tail > (size_t)(end - cursor)) return false;
        for (size_t i = 0U; i < tail; ++i) {
            const unsigned char byte = *cursor++;
            if ((byte & 0xc0U) != 0x80U) return false;
            scalar = (scalar << 6U) | (byte & 0x3fU);
        }
        if (scalar < minimum || scalar > 0x10ffffU || (scalar >= 0xd800U && scalar <= 0xdfffU))
            return false;
    }
    return true;
}

static bool read_upload_range(const unsigned char *line, const unsigned char *end,
                              struct ianus_ru_vnext_range *range)
{
    const unsigned char *const slash = memchr(line, '/', (size_t)(end - line));
    const unsigned char *const address_end = slash == NULL ? end : slash;
    uint32_t address, prefix = 32U;
    if (!ianus_ru_vnext_parse_address((const char *)line, (size_t)(address_end - line), &address))
        return false;
    if (slash != NULL) {
        const unsigned char *cursor = slash + 1U;
        if (!read_decimal(&cursor, end, 2U, 32U, &prefix) || cursor != end) return false;
    }
    const uint32_t host_mask = (uint32_t)((UINT64_C(1) << (32U - prefix)) - 1U);
    if ((address & host_mask) != 0U) return false;
    *range = (struct ianus_ru_vnext_range){ .first = address, .last = address | host_mask };
    return true;
}

static int range_order(const void *left, const void *right)
{
    const struct ianus_ru_vnext_range *const a = left;
    const struct ianus_ru_vnext_range *const b = right;
    if (a->first != b->first) return (a->first > b->first) - (a->first < b->first);
    return (a->last < b->last) - (a->last > b->last);
}

static int format_upload_range(char *line, size_t capacity, struct ianus_ru_vnext_range range)
{
    unsigned int prefix = 32U;
    for (uint64_t width = (uint64_t)range.last - range.first + 1U; width > 1U; width >>= 1U)
        --prefix;
    return snprintf(line, capacity, "%u.%u.%u.%u/%u\n", (unsigned int)(range.first >> 24U),
        (unsigned int)((range.first >> 16U) & 255U), (unsigned int)((range.first >> 8U) & 255U),
        (unsigned int)(range.first & 255U), prefix);
}

static enum ianus_ru_upload_result write_upload(struct ianus_ru_vnext_range *ranges, size_t input_count,
    unsigned char *canonical, size_t capacity, struct ianus_ru_upload_vnext *out)
{
    if (input_count == 0U) return IANUS_RU_UPLOAD_INVALID;
    qsort(ranges, input_count, sizeof(*ranges), range_order);
    size_t count = 0U, size = 0U;
    for (size_t i = 0U; i < input_count; ++i) {
        const struct ianus_ru_vnext_range range = ranges[i];
        /* Canonical IPv4 prefix ranges are disjoint or nested. Equal starts
         * were sorted widest first, so only the last retained range can contain this one. */
        if (count != 0U && range.last <= out->ranges[count - 1U].last) continue;
        if (count == IANUS_RU_UPLOAD_PREFIXES) return IANUS_RU_UPLOAD_LIMIT;
        const int length = format_upload_range(NULL, 0U, range);
        if (length <= 0 || length > 19) return IANUS_RU_UPLOAD_UNAVAILABLE;
        const size_t line_size = (size_t)length;
        if (line_size > capacity - size || line_size > IANUS_RU_UPLOAD_CANONICAL_BYTES - size)
            return IANUS_RU_UPLOAD_LIMIT;
        size += line_size;
        out->ranges[count++] = range;
    }

    size_t offset = 0U;
    for (size_t i = 0U; i < count; ++i) {
        char line[20];
        /* The same numeric format already established each exact line length. */
        const size_t written = (size_t)format_upload_range(line, sizeof(line), out->ranges[i]);
        memcpy(canonical + offset, line, written);
        offset += written;
    }
    out->count = count;
    out->input_count = input_count;
    out->size = size;
    return IANUS_RU_UPLOAD_OK;
}

enum ianus_ru_upload_result ianus_ru_vnext_normalize(const unsigned char *bytes, size_t length,
    unsigned char *canonical, size_t capacity, struct ianus_ru_upload_vnext *out)
{
    if (out == NULL) return IANUS_RU_UPLOAD_INVALID;
    out->count = out->input_count = out->bad_line = out->size = 0U;
    if (bytes == NULL || canonical == NULL || length == 0U) return IANUS_RU_UPLOAD_INVALID;
    if (length > IANUS_RU_UPLOAD_BYTES) return IANUS_RU_UPLOAD_LIMIT;

    const unsigned char *const end = bytes + length;
    struct ianus_ru_vnext_range *ranges = out->ranges;
    size_t input_count = 0U;
    enum ianus_ru_upload_result result = IANUS_RU_UPLOAD_OK;
    for (size_t number = 1U; bytes != end; ++number) {
        const unsigned char *line = bytes;
        const unsigned char *const newline = memchr(line, '\n', (size_t)(end - line));
        const unsigned char *last = newline == NULL ? end : newline;
        bytes = newline == NULL ? end : newline + 1U;
        if (newline != NULL && last != line && last[-1] == '\r') --last;
        while (line != last && horizontal_space(*line)) ++line;
        while (line != last && horizontal_space(last[-1])) --last;
        if (line == last) continue;

        struct ianus_ru_vnext_range range;
        const bool comment = *line == '#';
        if (comment ? !comment_text(line + 1U, last) : !read_upload_range(line, last, &range)) {
            out->bad_line = number;
            result = IANUS_RU_UPLOAD_INVALID;
            break;
        }
        if (comment) continue;
        if (input_count == IANUS_RU_UPLOAD_PREFIXES) {
            /* The shortest address is seven bytes. All but the last entry also
             * require a newline, so even raw duplicates need at most this space. */
            struct ianus_ru_vnext_range *const extra = malloc(((length + 1U) / 8U) * sizeof(*ranges));
            if (extra == NULL) {
                result = IANUS_RU_UPLOAD_UNAVAILABLE;
                break;
            }
            memcpy(extra, ranges, input_count * sizeof(*ranges));
            ranges = extra;
        }
        ranges[input_count++] = range;
    }
    if (result == IANUS_RU_UPLOAD_OK) result = write_upload(ranges, input_count, canonical, capacity, out);
    if (ranges != out->ranges) free(ranges);
    return result;
}

enum ianus_ru_vnext_class ianus_ru_vnext_classify(const struct ianus_ru_vnext *dataset,
                                                 uint32_t address)
{
    if (dataset == NULL || dataset->count != IANUS_RU_VNEXT_PREFIXES) {
        return IANUS_RU_VNEXT_UNAVAILABLE;
    }

    size_t lower = 0U;
    size_t upper = dataset->count;
    while (lower < upper) {
        const size_t middle = lower + (upper - lower) / 2U;
        const struct ianus_ru_vnext_range *const range = &dataset->ranges[middle];
        if (address < range->first) {
            upper = middle;
        } else if (address > range->last) {
            lower = middle + 1U;
        } else {
            return IANUS_RU_VNEXT_RU;
        }
    }
    return IANUS_RU_VNEXT_NON_RU;
}
