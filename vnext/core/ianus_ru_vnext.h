#ifndef IANUS_RU_VNEXT_H
#define IANUS_RU_VNEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_RU_VNEXT_VERSION "20261201-0230"
#define IANUS_RU_VNEXT_BYTES 135822U
#define IANUS_RU_VNEXT_PREFIXES 8691U
#define IANUS_RU_VNEXT_ADDRESSES UINT64_C(45278784)
#define IANUS_RU_UPLOAD_BYTES (1024u * 1024u)
#define IANUS_RU_UPLOAD_PREFIXES 20000u
#define IANUS_RU_UPLOAD_CANONICAL_BYTES (19u * IANUS_RU_UPLOAD_PREFIXES)

struct ianus_ru_vnext_range {
    uint32_t first;
    uint32_t last;
};

struct ianus_ru_vnext {
    size_t count;
    struct ianus_ru_vnext_range ranges[IANUS_RU_VNEXT_PREFIXES];
};

struct ianus_ru_upload_vnext {
    size_t count, input_count, bad_line, size;
    struct ianus_ru_vnext_range ranges[IANUS_RU_UPLOAD_PREFIXES];
};

enum ianus_ru_upload_result {
    IANUS_RU_UPLOAD_OK,
    IANUS_RU_UPLOAD_INVALID,
    IANUS_RU_UPLOAD_LIMIT,
    IANUS_RU_UPLOAD_UNAVAILABLE,
};

enum ianus_ru_vnext_class {
    IANUS_RU_VNEXT_UNAVAILABLE,
    IANUS_RU_VNEXT_NON_RU,
    IANUS_RU_VNEXT_RU,
};

/* Validate canonical CIDRs in the already identity-checked artifact bytes.
 * Input and output storage are disjoint. count becomes zero on any refusal.
 */
bool ianus_ru_vnext_parse(const unsigned char *bytes, size_t length, struct ianus_ru_vnext *out);

/* Validate a manual input and emit canonical CIDRs with LF, without a NUL terminator.
 * out must be separate from both byte spans. On failure canonical is untouched,
 * counts and size are zero, and bad_line is a 1-based malformed line or zero.
 * The raw bytes and the normalized prefix count have separate limits.
 */
enum ianus_ru_upload_result ianus_ru_vnext_normalize(const unsigned char *bytes, size_t length,
    unsigned char *canonical, size_t capacity, struct ianus_ru_upload_vnext *out);

/* Addresses and range endpoints use numeric IPv4 order (192.0.2.1 = 0xC0000201).
 * Lookup takes a parsed, immutable dataset or NULL for an unavailable dataset.
 */
enum ianus_ru_vnext_class ianus_ru_vnext_classify(const struct ianus_ru_vnext *dataset,
                                                 uint32_t address);

/* Accept one canonical dotted IPv4 address in exactly length bytes.
 * The output is written only upon success.
 */
bool ianus_ru_vnext_parse_address(const char *text, size_t length, uint32_t *out);

#endif
