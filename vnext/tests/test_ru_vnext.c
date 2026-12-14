#include "ianus_ru_vnext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "RU dataset test failed at line %d\n", __LINE__); \
    exit(EXIT_FAILURE); \
} } while (0)

#define RANDOM_QUERIES 4096U
#define QUERY_CAPACITY (4U * IANUS_RU_VNEXT_PREFIXES + RANDOM_QUERIES + 2U)

static void verify_address_parser(void)
{
    static const char *const invalid[] = {
        "", "1.2.3", "1.2.3.4.", "1.2.3.4.5", "1..3.4", "1.2.3.256", "01.2.3.4",
        "1.02.3.4", "1.2.3.00", "1.2.3.+4", "1.2.3.-4", "1.2.3.4 ", " 1.2.3.4",
        "1.2.3.4\n", "192.0.2.1/32", "::ffff:1.2.3.4", "192.0000.2.1",
    };
    static const char raw_address[] = {'1', '.', '2', '.', '3', '.', '4'};
    uint32_t value = 0U;
    CHECK(ianus_ru_vnext_parse_address(raw_address, sizeof(raw_address), &value));
    CHECK(value == UINT32_C(0x01020304));
    CHECK(ianus_ru_vnext_parse_address("0.0.0.0", 7U, &value) && value == 0U);
    CHECK(ianus_ru_vnext_parse_address("192.0.2.1", 9U, &value) && value == UINT32_C(0xc0000201));
    CHECK(ianus_ru_vnext_parse_address("255.255.255.255", 15U, &value) && value == UINT32_MAX);
    for (size_t index = 0U; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        const char *const address = invalid[index];
        CHECK(!ianus_ru_vnext_parse_address(address, strlen(address), &value));
        CHECK(value == UINT32_MAX);
    }
    CHECK(!ianus_ru_vnext_parse_address("1.2.3.4\0x", 9U, &value));
    CHECK(!ianus_ru_vnext_parse_address(NULL, 7U, &value));
    CHECK(!ianus_ru_vnext_parse_address(raw_address, sizeof(raw_address), NULL));
    CHECK(value == UINT32_MAX);
}

static struct ianus_ru_vnext_range oracle_range(const unsigned char *bytes, size_t length)
{
    char line[20];
    CHECK(length < sizeof(line));
    memcpy(line, bytes, length);
    line[length] = '\0';

    unsigned int a, b, c, d, prefix;
    char newline;
    CHECK(sscanf(line, "%u.%u.%u.%u/%u%c", &a, &b, &c, &d, &prefix, &newline) == 6);
    CHECK(newline == '\n' && prefix <= 32U && a <= 255U && b <= 255U && c <= 255U && d <= 255U);
    const uint32_t first = ((a * 256U + b) * 256U + c) * 256U + d;
    uint64_t width = UINT64_C(4294967296);
    for (unsigned int bit = 0U; bit < prefix; ++bit) {
        width /= 2U;
    }
    CHECK((uint64_t)first % width == 0U && (uint64_t)first + width - 1U <= UINT32_MAX);
    return (struct ianus_ru_vnext_range){ .first = first, .last = (uint32_t)(first + width - 1U) };
}

static int address_order(const void *left, const void *right)
{
    const uint32_t a = *(const uint32_t *)left;
    const uint32_t b = *(const uint32_t *)right;
    return (a > b) - (a < b);
}

static size_t verify_membership(const unsigned char *bytes, const struct ianus_ru_vnext *dataset)
{
    struct ianus_ru_vnext_range *const expected =
        malloc(IANUS_RU_VNEXT_PREFIXES * sizeof(*expected));
    uint32_t *const queries = malloc(QUERY_CAPACITY * sizeof(*queries));
    CHECK(expected != NULL && queries != NULL);

    const unsigned char *cursor = bytes;
    const unsigned char *const end = bytes + IANUS_RU_VNEXT_BYTES;
    size_t query_count = 0U;
    uint64_t addresses = 0U;
    for (size_t index = 0U; index < IANUS_RU_VNEXT_PREFIXES; ++index) {
        const unsigned char *const newline = memchr(cursor, '\n', (size_t)(end - cursor));
        CHECK(newline != NULL);
        const struct ianus_ru_vnext_range range = oracle_range(cursor, (size_t)(newline - cursor) + 1U);
        expected[index] = range;
        cursor = newline + 1U;
        CHECK(index == 0U || expected[index - 1U].last < range.first);
        CHECK(range.first == dataset->ranges[index].first && range.last == dataset->ranges[index].last);
        addresses += (uint64_t)range.last - range.first + 1U;
        queries[query_count++] = range.first;
        queries[query_count++] = range.last;
        if (range.first != 0U) {
            queries[query_count++] = range.first - 1U;
        }
        if (range.last != UINT32_MAX) {
            queries[query_count++] = range.last + 1U;
        }
    }
    CHECK(cursor == end && addresses == IANUS_RU_VNEXT_ADDRESSES);

    queries[query_count++] = 0U;
    queries[query_count++] = UINT32_MAX;
    uint32_t random_address = UINT32_C(18753219);
    for (size_t sample = 0U; sample < RANDOM_QUERIES; ++sample) {
        random_address = random_address * UINT32_C(1664525) + UINT32_C(1013904223);
        queries[query_count++] = random_address;
    }
    CHECK(query_count <= QUERY_CAPACITY);

    /* The ordered oracle scans forward through independently decoded ranges. */
    qsort(queries, query_count, sizeof(*queries), address_order);
    size_t interval = 0U;
    size_t members = 0U;
    for (size_t query = 0U; query < query_count; ++query) {
        while (interval < IANUS_RU_VNEXT_PREFIXES && queries[query] > expected[interval].last) {
            ++interval;
        }
        const bool member = interval < IANUS_RU_VNEXT_PREFIXES && queries[query] >= expected[interval].first;
        if (member) {
            ++members;
        }
        CHECK(ianus_ru_vnext_classify(dataset, queries[query]) ==
              (member ? IANUS_RU_VNEXT_RU : IANUS_RU_VNEXT_NON_RU));
    }
    CHECK(members > 0U && members < query_count);
    free(queries);
    free(expected);
    return query_count;
}

static void expect_refusal(struct ianus_ru_vnext *dataset, const unsigned char *bytes, size_t length)
{
    CHECK(!ianus_ru_vnext_parse(bytes, length, dataset));
    CHECK(dataset->count == 0U);
    CHECK(ianus_ru_vnext_classify(dataset, UINT32_C(0x02381800)) == IANUS_RU_VNEXT_UNAVAILABLE);
}

static void verify_refusals(unsigned char *bytes, struct ianus_ru_vnext *dataset)
{
    expect_refusal(dataset, bytes, IANUS_RU_VNEXT_BYTES - 1U);
    expect_refusal(dataset, bytes, IANUS_RU_VNEXT_BYTES + 1U);
    expect_refusal(dataset, NULL, IANUS_RU_VNEXT_BYTES);
    CHECK(!ianus_ru_vnext_parse(bytes, IANUS_RU_VNEXT_BYTES, NULL));
    CHECK(ianus_ru_vnext_classify(NULL, 0U) == IANUS_RU_VNEXT_UNAVAILABLE);

    static const unsigned char first_line[] = "2.56.24.0/22\n";
    static const unsigned char second_line[] = "2.56.88.0/22\n";
    const size_t line_size = sizeof(first_line) - 1U;
    CHECK(sizeof(first_line) == sizeof(second_line));
    CHECK(memcmp(bytes, first_line, line_size) == 0);
    CHECK(memcmp(bytes + line_size, second_line, line_size) == 0);

    const struct {
        size_t offset;
        unsigned char byte;
    } mutations[] = {
        {0U, '#'}, {0U, 0U}, {0U, 0xffU}, {2U, '0'}, {8U, '1'},
        {10U, '0'}, {10U, '9'}, {11U, '3'}, {line_size - 1U, '\r'},
        {IANUS_RU_VNEXT_BYTES - 1U, ' '},
    };
    for (size_t test = 0U; test < sizeof(mutations) / sizeof(mutations[0]); ++test) {
        CHECK(ianus_ru_vnext_parse(bytes, IANUS_RU_VNEXT_BYTES, dataset));
        const size_t offset = mutations[test].offset;
        const unsigned char saved = bytes[offset];
        bytes[offset] = mutations[test].byte;
        expect_refusal(dataset, bytes, IANUS_RU_VNEXT_BYTES);
        bytes[offset] = saved;
    }

    memcpy(bytes + line_size, first_line, line_size);
    expect_refusal(dataset, bytes, IANUS_RU_VNEXT_BYTES);
    bytes[line_size + 11U] = '3';
    expect_refusal(dataset, bytes, IANUS_RU_VNEXT_BYTES);
    memcpy(bytes, second_line, line_size);
    memcpy(bytes + line_size, first_line, line_size);
    expect_refusal(dataset, bytes, IANUS_RU_VNEXT_BYTES);
    memcpy(bytes, first_line, line_size);
    memcpy(bytes + line_size, second_line, line_size);
    CHECK(ianus_ru_vnext_parse(bytes, IANUS_RU_VNEXT_BYTES, dataset));
}

static void verify_upload_normalization(struct ianus_ru_upload_vnext *upload, unsigned char *canonical)
{
    static const unsigned char mixed[] = "\t# comment \xd0\xa0\r\n\t \r\n"
        "198.51.100.192/26\r\n192.0.2.1\t\r\n192.0.2.0/31\n192.0.2.2\n"
        "255.255.255.255\n198.51.100.200\n192.0.2.0/31\n198.51.100.0/25";
    static const unsigned char expected[] = "192.0.2.0/31\n192.0.2.2/32\n198.51.100.0/25\n"
        "198.51.100.192/26\n255.255.255.255/32\n";
    const size_t size = sizeof(expected) - 1U;
    canonical[size] = 0xffU;
    CHECK(ianus_ru_vnext_normalize(mixed, sizeof(mixed) - 1U, canonical, size, upload) == IANUS_RU_UPLOAD_OK);
    CHECK(upload->count == 5U && upload->input_count == 8U && upload->size == size && upload->bad_line == 0U);
    CHECK(memcmp(canonical, expected, size) == 0 && canonical[size] == 0xffU);
    CHECK(upload->ranges[0].first == UINT32_C(0xc0000200) && upload->ranges[0].last == UINT32_C(0xc0000201));
    CHECK(upload->ranges[1].first == UINT32_C(0xc0000202) && upload->ranges[1].last == UINT32_C(0xc0000202));
    CHECK(upload->ranges[4].first == UINT32_MAX && upload->ranges[4].last == UINT32_MAX);
    CHECK(ianus_ru_vnext_normalize(canonical, size, canonical, size, upload) == IANUS_RU_UPLOAD_OK);
    CHECK(upload->count == 5U && upload->input_count == 5U && upload->size == size &&
          memcmp(canonical, expected, size) == 0 && canonical[size] == 0xffU);
}

static void verify_upload_invalid(struct ianus_ru_upload_vnext *upload, unsigned char *canonical)
{
    static const struct {
        const char *input;
        size_t length, line;
    } cases[] = {
        {"", 0U, 0U}, {"\n# comment\r\n", sizeof("\n# comment\r\n") - 1U, 0U},
        {"\n# comment\r\n192.0.2.1/24", sizeof("\n# comment\r\n192.0.2.1/24") - 1U, 3U},
        {"192.0.2.1\n2001:db8::/32", sizeof("192.0.2.1\n2001:db8::/32") - 1U, 2U},
        {"192.0.02.1", sizeof("192.0.02.1") - 1U, 1U},
        {"192.0.2.1/032", sizeof("192.0.2.1/032") - 1U, 1U},
        {"192.0.2.1/33", sizeof("192.0.2.1/33") - 1U, 1U},
        {"192.0.2.1 # inline", sizeof("192.0.2.1 # inline") - 1U, 1U},
        {"192.0.2.1\r", sizeof("192.0.2.1\r") - 1U, 1U},
        {"192.0.2.1\r\r\n", sizeof("192.0.2.1\r\r\n") - 1U, 1U},
        {"192.0.2.1\0\n", sizeof("192.0.2.1\0\n") - 1U, 1U},
        {"#\t\x7f\n", sizeof("#\t\x7f\n") - 1U, 1U},
        {"#\xc2\x85\n", sizeof("#\xc2\x85\n") - 1U, 1U},
        {"#\xf0\x80\n", sizeof("#\xf0\x80\n") - 1U, 1U},
    };
    canonical[0] = 0xffU;
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        CHECK(ianus_ru_vnext_normalize((const unsigned char *)cases[i].input, cases[i].length,
              canonical, IANUS_RU_UPLOAD_CANONICAL_BYTES, upload) == IANUS_RU_UPLOAD_INVALID);
        CHECK(upload->count == 0U && upload->input_count == 0U && upload->size == 0U &&
              upload->bad_line == cases[i].line && canonical[0] == 0xffU);
    }
}

static void verify_upload_limits(struct ianus_ru_upload_vnext *upload, unsigned char *canonical)
{
    unsigned char *const raw = malloc(IANUS_RU_UPLOAD_BYTES + 1U);
    CHECK(raw != NULL);
    size_t size = 0U;
    for (unsigned int i = 0U; i <= IANUS_RU_UPLOAD_PREFIXES; ++i) {
        const int length = snprintf((char *)raw + size, IANUS_RU_UPLOAD_BYTES - size,
            "100.100.%u.%u\n", 100U + i / 156U, 100U + i % 156U);
        CHECK(length == 16);
        size += (size_t)length;
    }
    const size_t max_input = size - 16U;
    CHECK(ianus_ru_vnext_normalize(raw, max_input, canonical, IANUS_RU_UPLOAD_CANONICAL_BYTES, upload) ==
          IANUS_RU_UPLOAD_OK);
    CHECK(upload->size == IANUS_RU_UPLOAD_CANONICAL_BYTES && upload->count == IANUS_RU_UPLOAD_PREFIXES &&
          upload->input_count == IANUS_RU_UPLOAD_PREFIXES && canonical[upload->size - 1U] == '\n');

    canonical[0] = 0xffU;
    CHECK(ianus_ru_vnext_normalize(raw, max_input, canonical, IANUS_RU_UPLOAD_CANONICAL_BYTES - 1U, upload) ==
          IANUS_RU_UPLOAD_LIMIT);
    CHECK(upload->count == 0U && upload->size == 0U && upload->bad_line == 0U && canonical[0] == 0xffU);
    CHECK(ianus_ru_vnext_normalize(raw, size, canonical, IANUS_RU_UPLOAD_CANONICAL_BYTES, upload) ==
          IANUS_RU_UPLOAD_LIMIT);
    CHECK(upload->count == 0U && upload->size == 0U && canonical[0] == 0xffU);

    static const unsigned char duplicate[] = "0.0.0.0\n";
    for (size_t i = 0U; i < IANUS_RU_UPLOAD_PREFIXES; ++i)
        memcpy(raw + i * (sizeof(duplicate) - 1U), duplicate, sizeof(duplicate) - 1U);
    static const unsigned char whole[] = "0.0.0.0/0\n";
    size = IANUS_RU_UPLOAD_PREFIXES * (sizeof(duplicate) - 1U);
    memcpy(raw + size, whole, sizeof(whole) - 1U);
    CHECK(ianus_ru_vnext_normalize(raw, size + sizeof(whole) - 1U, canonical, sizeof(whole) - 1U, upload) ==
          IANUS_RU_UPLOAD_OK);
    CHECK(upload->count == 1U && upload->input_count == IANUS_RU_UPLOAD_PREFIXES + 1U &&
          upload->ranges[0].first == 0U && upload->ranges[0].last == UINT32_MAX &&
          memcmp(canonical, whole, sizeof(whole) - 1U) == 0);

    memset(raw, 'a', IANUS_RU_UPLOAD_BYTES + 1U);
    raw[0] = '#';
    const size_t last_line = IANUS_RU_UPLOAD_BYTES - sizeof(whole);
    raw[last_line] = '\n';
    memcpy(raw + last_line + 1U, whole, sizeof(whole) - 1U);
    CHECK(ianus_ru_vnext_normalize(raw, IANUS_RU_UPLOAD_BYTES, canonical, sizeof(whole) - 1U, upload) ==
          IANUS_RU_UPLOAD_OK);
    CHECK(upload->count == 1U && upload->input_count == 1U && upload->bad_line == 0U);
    CHECK(ianus_ru_vnext_normalize(raw, IANUS_RU_UPLOAD_BYTES + 1U, canonical, sizeof(whole) - 1U, upload) ==
          IANUS_RU_UPLOAD_LIMIT);
    CHECK(upload->count == 0U && upload->size == 0U && upload->bad_line == 0U);
    free(raw);
}

static void verify_upload(const unsigned char *bundled)
{
    struct ianus_ru_upload_vnext *const upload = malloc(sizeof(*upload));
    unsigned char *const canonical = malloc(IANUS_RU_UPLOAD_CANONICAL_BYTES);
    CHECK(upload != NULL && canonical != NULL);
    verify_upload_normalization(upload, canonical);
    verify_upload_invalid(upload, canonical);
    verify_upload_limits(upload, canonical);
    CHECK(ianus_ru_vnext_normalize(bundled, IANUS_RU_VNEXT_BYTES,
          canonical, IANUS_RU_UPLOAD_CANONICAL_BYTES, upload) == IANUS_RU_UPLOAD_OK);
    CHECK(upload->size == IANUS_RU_VNEXT_BYTES && upload->count == IANUS_RU_VNEXT_PREFIXES &&
          upload->input_count == IANUS_RU_VNEXT_PREFIXES && memcmp(canonical, bundled, upload->size) == 0);
    free(canonical);
    free(upload);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    FILE *const file = fopen(argv[1], "rb");
    unsigned char *const bytes = malloc(IANUS_RU_VNEXT_BYTES);
    struct ianus_ru_vnext *const dataset = calloc(1U, sizeof(*dataset));
    CHECK(file != NULL && bytes != NULL && dataset != NULL);
    CHECK(fread(bytes, 1U, IANUS_RU_VNEXT_BYTES, file) == IANUS_RU_VNEXT_BYTES);
    CHECK(fgetc(file) == EOF && !ferror(file));
    CHECK(fclose(file) == 0);

    verify_address_parser();
    CHECK(ianus_ru_vnext_classify(dataset, 0U) == IANUS_RU_VNEXT_UNAVAILABLE);
    CHECK(ianus_ru_vnext_parse(bytes, IANUS_RU_VNEXT_BYTES, dataset));
    CHECK(dataset->count == IANUS_RU_VNEXT_PREFIXES);
    const size_t queries = verify_membership(bytes, dataset);
    verify_refusals(bytes, dataset);
    verify_upload(bytes);
    free(dataset);
    free(bytes);
    printf("RU IPv4 dataset cidrs=%u bytes=%u addresses=%llu independent_queries=%zu refusals=confirmed\n",
           IANUS_RU_VNEXT_PREFIXES, IANUS_RU_VNEXT_BYTES,
           (unsigned long long)IANUS_RU_VNEXT_ADDRESSES, queries);
    return EXIT_SUCCESS;
}
