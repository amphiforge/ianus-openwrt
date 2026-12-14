#include "ianus_core.h"

#include <stdbool.h>

_Static_assert(sizeof(uint64_t) == 8U, "ID-A requires 64-bit uint64_t");

static bool token_present(uint64_t value)
{
    return value != UINT64_C(0);
}

ianus_issue_result ianus_id_issuer_init(ianus_id_issuer *issuer,
                                        uint64_t first_value)
{
    if ((issuer == NULL) || !token_present(first_value)) {
        return IANUS_ISSUE_INVALID;
    }
    issuer->next = first_value;
    return IANUS_ISSUE_OK;
}

ianus_issue_result ianus_id_issue(ianus_id_issuer *issuer, uint64_t *value)
{
    if ((issuer == NULL) || (value == NULL)) {
        return IANUS_ISSUE_INVALID;
    }
    if (!token_present(issuer->next)) {
        return IANUS_ISSUE_EXHAUSTED;
    }
    *value = issuer->next;
    if (issuer->next == UINT64_MAX) {
        issuer->next = UINT64_C(0);
    } else {
        ++issuer->next;
    }
    return IANUS_ISSUE_OK;
}
