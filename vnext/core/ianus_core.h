#ifndef IANUS_CORE_H
#define IANUS_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    void *context;
    void *(*allocate)(void *context, size_t size);
    void (*deallocate)(void *context, void *pointer);
} ianus_allocator;

typedef struct {
    uint64_t value;
} ianus_generation_id;

typedef struct {
    uint64_t value;
} ianus_operation_id;

typedef struct {
    uint64_t value;
} ianus_monotonic_stamp;

typedef struct {
    uint64_t next;
} ianus_id_issuer;

typedef enum {
    IANUS_ISSUE_OK = 0,
    IANUS_ISSUE_INVALID,
    IANUS_ISSUE_EXHAUSTED
} ianus_issue_result;

ianus_issue_result ianus_id_issuer_init(ianus_id_issuer *issuer,
                                        uint64_t first_value);
ianus_issue_result ianus_id_issue(ianus_id_issuer *issuer, uint64_t *value);

#endif
