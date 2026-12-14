#include "ianus_registry_metadata_vnext.h"

#include <stdio.h>
#include <string.h>

struct test {
    size_t trace;
    size_t checks;
};

struct fixture {
    struct ianus_metadata_model current;
    struct ianus_metadata_model next;
    struct ianus_metadata_scratch scratch;
};

static bool check(struct test *test, bool passed, int line)
{
    ++test->checks;
    if (!passed) {
        (void)fprintf(stderr, "TRACE %zu FAIL line=%d\n", test->trace, line);
    }
    return passed;
}

#define CHECK(test, condition)                        \
    do {                                             \
        if (!check((test), (condition), __LINE__)) { \
            return false;                            \
        }                                            \
    } while (0)

static struct ianus_metadata_id id(uint64_t low)
{
    return (struct ianus_metadata_id){ .low = low };
}

static bool same_id(struct ianus_metadata_id left, struct ianus_metadata_id right)
{
    return left.high == right.high && left.low == right.low;
}

static struct ianus_metadata_name name(uint8_t label)
{
    return (struct ianus_metadata_name){ .length = 1u, .bytes = { label } };
}

static struct ianus_metadata_content content(uint64_t object, uint32_t size,
                                             uint8_t marker)
{
    struct ianus_metadata_content result = { .object = id(object), .original_size = size };
    for (size_t i = 0; i < IANUS_METADATA_DIGEST_BYTES; ++i) {
        result.sha256[i] = (uint8_t)(marker + i);
    }
    return result;
}

static bool same_name(const struct ianus_metadata_name *left,
                      const struct ianus_metadata_name *right)
{
    return left->length == right->length && left->length <= IANUS_METADATA_NAME_LIMIT &&
           memcmp(left->bytes, right->bytes, right->length) == 0;
}

static bool same_content(const struct ianus_metadata_content *left,
                         const struct ianus_metadata_content *right)
{
    return same_id(left->object, right->object) && left->original_size == right->original_size &&
           memcmp(left->sha256, right->sha256, sizeof(right->sha256)) == 0;
}

static bool same_profile(const struct ianus_metadata_profile *left,
                         const struct ianus_metadata_profile *right)
{
    return same_id(left->id, right->id) && left->revision == right->revision &&
           same_name(&left->name, &right->name) && same_content(&left->content, &right->content);
}

static void reset(struct fixture *fixture)
{
    (void)memset(fixture, 0, sizeof(*fixture));
    fixture->current.schema = IANUS_METADATA_SCHEMA;
}

static bool expect(struct test *test, struct fixture *fixture,
                   const struct ianus_metadata_command *command,
                   enum ianus_metadata_result expected)
{
    unsigned char previous[sizeof(fixture->current)];
    unsigned char command_bytes[sizeof(*command)];
    unsigned char next_sentinel[sizeof(fixture->next)];
    unsigned char scratch_sentinel[sizeof(fixture->scratch)];

    (void)memcpy(previous, &fixture->current, sizeof(previous));
    (void)memcpy(command_bytes, command, sizeof(command_bytes));
    (void)memset(next_sentinel, 0xa5, sizeof(next_sentinel));
    (void)memset(scratch_sentinel, 0x5a, sizeof(scratch_sentinel));
    (void)memcpy(&fixture->next, next_sentinel, sizeof(next_sentinel));
    (void)memcpy(&fixture->scratch, scratch_sentinel, sizeof(scratch_sentinel));

    const enum ianus_metadata_result result = ianus_metadata_apply(
        &fixture->current, command, &fixture->next, sizeof(fixture->next),
        &fixture->scratch, sizeof(fixture->scratch));
    CHECK(test, result == expected);
    CHECK(test, memcmp(previous, &fixture->current, sizeof(previous)) == 0);
    CHECK(test, memcmp(command_bytes, command, sizeof(command_bytes)) == 0);
    if (expected != IANUS_METADATA_OK || command->operation != IANUS_METADATA_REORDER) {
        CHECK(test, memcmp(scratch_sentinel, &fixture->scratch, sizeof(scratch_sentinel)) == 0);
    }
    if (expected == IANUS_METADATA_OK) {
        (void)memcpy(&fixture->current, &fixture->next, sizeof(fixture->current));
    } else {
        CHECK(test, memcmp(next_sentinel, &fixture->next, sizeof(next_sentinel)) == 0);
    }
    return true;
}

static struct ianus_metadata_command add(uint64_t object)
{
    return (struct ianus_metadata_command){
        .operation = IANUS_METADATA_ADD,
        .data.add = { .name = name('A'), .content = content(object, 0u, 7u) },
    };
}

static struct ianus_metadata_command replace(uint64_t profile, uint64_t revision,
                                             uint64_t object)
{
    return (struct ianus_metadata_command){
        .operation = IANUS_METADATA_REPLACE,
        .data.replace = { .id = id(profile), .expected_revision = revision,
                          .content = content(object, IANUS_METADATA_ORIGINAL_LIMIT, 97u) },
    };
}

static struct ianus_metadata_command rename_profile(uint64_t profile, uint8_t label)
{
    return (struct ianus_metadata_command){
        .operation = IANUS_METADATA_RENAME,
        .data.rename = { .id = id(profile), .name = name(label) },
    };
}

static struct ianus_metadata_command remove_profile(uint64_t profile, uint64_t revision)
{
    return (struct ianus_metadata_command){
        .operation = IANUS_METADATA_DELETE,
        .data.remove = { .id = id(profile), .expected_revision = revision },
    };
}

static struct ianus_metadata_command enabled(bool value)
{
    return (struct ianus_metadata_command){ .operation = IANUS_METADATA_SET_ENABLED,
                                             .data.enabled = value };
}

static struct ianus_metadata_command reversed(const struct ianus_metadata_model *model)
{
    struct ianus_metadata_command command = {
        .operation = IANUS_METADATA_REORDER,
        .data.reorder = { .expected_order_revision = model->order_revision,
                          .count = model->count },
    };
    for (size_t i = 0; i < model->count; ++i) {
        command.data.reorder.ids[i] = model->profiles[model->count - 1u - i].id;
    }
    return command;
}

static bool fill(struct test *test, struct fixture *fixture, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const struct ianus_metadata_command command = add((uint64_t)i);
        CHECK(test, expect(test, fixture, &command, IANUS_METADATA_OK));
        CHECK(test, fixture->current.count == i + 1u);
        CHECK(test, same_id(fixture->current.profiles[i].id, id((uint64_t)i + UINT64_C(1))));
        CHECK(test, fixture->current.profiles[i].revision == UINT64_C(1));
    }
    return true;
}

static bool capacity_and_names(struct test *test)
{
    static const struct invalid_name {
        size_t length;
        uint8_t bytes[4];
    } bad[] = {
        { 3u, { 'A', 0x00u, 'B' } },               /* Embedded NUL */
        { 1u, { 0x1fu } }, { 1u, { 0x7fu } },      /* C0 and DEL */
        { 2u, { 0xc2u, 0x80u } }, { 2u, { 0xc2u, 0x9fu } }, /* C1 */
        { 1u, { 0x80u } }, { 1u, { 0xc2u } },     /* Stray or missing continuation */
        { 2u, { 0xc2u, 'B' } },                    /* Invalid continuation */
        { 2u, { 0xc0u, 0xafu } }, { 3u, { 0xe0u, 0x80u, 0xafu } }, /* Overlong */
        { 4u, { 0xf0u, 0x80u, 0x80u, 0xafu } },  /* Overlong four-byte form */
        { 3u, { 0xedu, 0xa0u, 0x80u } },          /* Surrogate */
        { 4u, { 0xf4u, 0x90u, 0x80u, 0x80u } },  /* Above U+10FFFF */
        { 4u, { 0xf5u, 0x80u, 0x80u, 0x80u } },  /* Invalid lead byte */
    };
    struct fixture fixture;
    reset(&fixture);
    CHECK(test, fill(test, &fixture, 32u));
    struct ianus_metadata_command command = add(32u);
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_CAPACITY));

    command = replace(32u, 1u, 33u);
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_OK));
    CHECK(test, fixture.current.count == 32u && fixture.current.order_revision == 32u);
    CHECK(test, same_id(fixture.current.profiles[31].id, id(32u)));
    CHECK(test, same_content(&fixture.current.profiles[31].content, &command.data.replace.content));
    CHECK(test, fixture.current.profiles[31].revision == 2u);

    command = rename_profile(32u, 'B');
    command.data.rename.name.length = 128u;
    for (size_t i = 0; i < 128u; i += 2u) {
        command.data.rename.name.bytes[i] = 0xc3u;
        command.data.rename.name.bytes[i + 1u] = 0xa9u;
    }
    const struct ianus_metadata_name boundary = command.data.rename.name;
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_OK));
    command.data.rename.name.bytes[0] = 'C';
    CHECK(test, same_name(&fixture.current.profiles[31].name, &boundary));
    command.data.rename.name.length = 129u;
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_MALFORMED));

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        command.data.rename.name.length = bad[i].length;
        (void)memcpy(command.data.rename.name.bytes, bad[i].bytes, bad[i].length);
        CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_MALFORMED));
    }
    const struct ianus_metadata_name mixed = {
        .length = 10u,
        .bytes = { 'A', 0xc2u, 0xa0u, 0xe0u, 0xa0u, 0x80u, 0xf0u, 0x90u, 0x80u, 0x80u },
    };
    command.data.rename.name = mixed;
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_OK));
    CHECK(test, same_name(&fixture.current.profiles[31].name, &mixed));
    command.data.rename.name.length = 0u;
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_OK));
    CHECK(test, fixture.current.profiles[31].name.length == 0u);

    reset(&fixture);
    command = add(1u);
    command.data.add.name.length = 129u;
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_MALFORMED));
    command.data.add.name = name(0u);
    CHECK(test, expect(test, &fixture, &command, IANUS_METADATA_MALFORMED));
    return true;
}

static bool independent_updates(struct test *test)
{
    for (size_t replace_first = 0; replace_first < 2u; ++replace_first) {
        struct fixture fixture;
        reset(&fixture);
        CHECK(test, fill(test, &fixture, 2u));
        const struct ianus_metadata_profile peer = fixture.current.profiles[0];
        const struct ianus_metadata_command edit_name = rename_profile(2u, 'B');
        const struct ianus_metadata_command edit_content = replace(2u, 1u, 3u);
        const struct ianus_metadata_command *first = replace_first == 0u ? &edit_name : &edit_content;
        const struct ianus_metadata_command *second = replace_first == 0u ? &edit_content : &edit_name;
        CHECK(test, expect(test, &fixture, first, IANUS_METADATA_OK));
        CHECK(test, expect(test, &fixture, second, IANUS_METADATA_OK));
        CHECK(test, same_profile(&fixture.current.profiles[0], &peer));
        const struct ianus_metadata_profile *edited = &fixture.current.profiles[1];
        CHECK(test, same_id(edited->id, id(2u)) && edited->revision == 2u);
        CHECK(test, same_name(&edited->name, &edit_name.data.rename.name));
        CHECK(test, same_content(&edited->content, &edit_content.data.replace.content));
        CHECK(test, fixture.current.order_revision == 2u && fixture.current.generation == 4u);
        const struct ianus_metadata_command stale_replace = replace(2u, 1u, 4u);
        const struct ianus_metadata_command stale_delete = remove_profile(2u, 1u);
        CHECK(test, expect(test, &fixture, &stale_replace, IANUS_METADATA_STALE_CONTENT));
        CHECK(test, expect(test, &fixture, &stale_delete, IANUS_METADATA_STALE_CONTENT));
    }
    return true;
}

static bool narrow_order_cas(struct test *test)
{
    struct fixture fixture;
    reset(&fixture);
    CHECK(test, fill(test, &fixture, 2u));
    const struct ianus_metadata_command prior_order = reversed(&fixture.current);
    const struct ianus_metadata_command edit_name = rename_profile(2u, 'B');
    const struct ianus_metadata_command edit_content = replace(2u, 1u, 3u);
    CHECK(test, expect(test, &fixture, &edit_name, IANUS_METADATA_OK));
    CHECK(test, expect(test, &fixture, &edit_content, IANUS_METADATA_OK));
    const struct ianus_metadata_profile first = fixture.current.profiles[0];
    const struct ianus_metadata_profile second = fixture.current.profiles[1];
    CHECK(test, expect(test, &fixture, &prior_order, IANUS_METADATA_OK));
    CHECK(test, same_profile(&fixture.current.profiles[0], &second));
    CHECK(test, same_profile(&fixture.current.profiles[1], &first));
    CHECK(test, fixture.current.order_revision == 3u && fixture.current.generation == 5u);
    CHECK(test, expect(test, &fixture, &prior_order, IANUS_METADATA_STALE_ORDER));

    const struct ianus_metadata_command before_add = reversed(&fixture.current);
    const struct ianus_metadata_command new_profile = add(4u);
    CHECK(test, expect(test, &fixture, &new_profile, IANUS_METADATA_OK));
    CHECK(test, expect(test, &fixture, &before_add, IANUS_METADATA_STALE_ORDER));
    const struct ianus_metadata_command before_delete = reversed(&fixture.current);
    const struct ianus_metadata_command remove_first = remove_profile(2u, 2u);
    CHECK(test, expect(test, &fixture, &remove_first, IANUS_METADATA_OK));
    CHECK(test, expect(test, &fixture, &before_delete, IANUS_METADATA_STALE_ORDER));

    struct ianus_metadata_command wrong_set = reversed(&fixture.current);
    wrong_set.data.reorder.ids[1] = id(2u);
    CHECK(test, expect(test, &fixture, &wrong_set, IANUS_METADATA_MALFORMED));
    wrong_set.data.reorder.ids[1] = wrong_set.data.reorder.ids[0];
    CHECK(test, expect(test, &fixture, &wrong_set, IANUS_METADATA_MALFORMED));
    wrong_set.data.reorder.count = 1u;
    CHECK(test, expect(test, &fixture, &wrong_set, IANUS_METADATA_MALFORMED));
    wrong_set.data.reorder.count = 33u;
    CHECK(test, expect(test, &fixture, &wrong_set, IANUS_METADATA_MALFORMED));
    CHECK(test, same_id(fixture.current.profiles[0].id, id(1u)));
    CHECK(test, same_id(fixture.current.profiles[1].id, id(3u)));

    struct ianus_metadata_command identical = reversed(&fixture.current);
    identical.data.reorder.ids[0] = id(1u);
    identical.data.reorder.ids[1] = id(3u);
    const uint64_t before_identical = fixture.current.generation;
    CHECK(test, expect(test, &fixture, &identical, IANUS_METADATA_OK));
    CHECK(test, fixture.current.generation == before_identical + 1u);
    CHECK(test, fixture.current.order_revision == identical.data.reorder.expected_order_revision + 1u);
    CHECK(test, expect(test, &fixture, &identical, IANUS_METADATA_STALE_ORDER));
    return true;
}

static bool lineage_and_off(struct test *test)
{
    struct fixture fixture;
    reset(&fixture);
    const struct ianus_metadata_command on = enabled(true);
    const struct ianus_metadata_command off = enabled(false);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_OK));
    CHECK(test, fixture.current.vpn_enabled && fixture.current.count == 0u);
    CHECK(test, fill(test, &fixture, 1u));
    CHECK(test, fixture.current.vpn_enabled);
    CHECK(test, expect(test, &fixture, &off, IANUS_METADATA_OK));
    CHECK(test, !fixture.current.vpn_enabled);

    const struct ianus_metadata_command edit_name = rename_profile(1u, 'B');
    CHECK(test, expect(test, &fixture, &edit_name, IANUS_METADATA_OK));
    CHECK(test, !fixture.current.vpn_enabled);
    const struct ianus_metadata_command edit_content = replace(1u, 1u, 2u);
    CHECK(test, expect(test, &fixture, &edit_content, IANUS_METADATA_OK));
    CHECK(test, !fixture.current.vpn_enabled);
    const struct ianus_metadata_command order = reversed(&fixture.current);
    CHECK(test, expect(test, &fixture, &order, IANUS_METADATA_OK));
    CHECK(test, !fixture.current.vpn_enabled);

    const struct ianus_metadata_profile removed = fixture.current.profiles[0];
    const struct ianus_metadata_command delete_old = remove_profile(1u, 2u);
    CHECK(test, expect(test, &fixture, &delete_old, IANUS_METADATA_OK));
    CHECK(test, fixture.current.count == 0u && !fixture.current.vpn_enabled);
    CHECK(test, same_id(fixture.current.last_issued_profile_id, removed.id));
    struct ianus_metadata_command reimport = add(3u);
    reimport.data.add.name = removed.name;
    reimport.data.add.content = removed.content;
    reimport.data.add.content.object = id(3u);
    CHECK(test, expect(test, &fixture, &reimport, IANUS_METADATA_OK));
    CHECK(test, fixture.current.count == 1u && !fixture.current.vpn_enabled);
    CHECK(test, same_id(fixture.current.profiles[0].id, id(2u)));
    CHECK(test, same_name(&fixture.current.profiles[0].name, &removed.name));
    CHECK(test, same_content(&fixture.current.profiles[0].content, &reimport.data.add.content));
    const struct ianus_metadata_command late_replace = replace(1u, 2u, 4u);
    CHECK(test, expect(test, &fixture, &late_replace, IANUS_METADATA_UNKNOWN_ID));
    CHECK(test, expect(test, &fixture, &delete_old, IANUS_METADATA_UNKNOWN_ID));
    CHECK(test, expect(test, &fixture, &edit_name, IANUS_METADATA_UNKNOWN_ID));

    const struct ianus_metadata_command delete_new = remove_profile(2u, 1u);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_OK));
    CHECK(test, expect(test, &fixture, &delete_new, IANUS_METADATA_OK));
    CHECK(test, fixture.current.count == 0u && fixture.current.vpn_enabled);
    return true;
}

static bool counter_limits(struct test *test)
{
    struct fixture fixture;
    reset(&fixture);
    fixture.current.last_issued_profile_id = (struct ianus_metadata_id){ 7u, UINT64_MAX };
    const struct ianus_metadata_id after_carry = { 8u, 0u };
    const struct ianus_metadata_id highest = { UINT64_MAX, UINT64_MAX };
    const struct ianus_metadata_command add_first = add(0u);
    const struct ianus_metadata_command add_last = add(1u);
    const struct ianus_metadata_command add_extra = add(2u);
    CHECK(test, expect(test, &fixture, &add_first, IANUS_METADATA_OK));
    CHECK(test, same_id(fixture.current.profiles[0].id, after_carry));
    CHECK(test, same_id(fixture.current.last_issued_profile_id, after_carry));
    fixture.current.last_issued_profile_id = (struct ianus_metadata_id){ UINT64_MAX, UINT64_MAX - 1u };
    CHECK(test, expect(test, &fixture, &add_last, IANUS_METADATA_OK));
    CHECK(test, same_id(fixture.current.profiles[1].id, highest));
    CHECK(test, same_id(fixture.current.last_issued_profile_id, highest));
    CHECK(test, expect(test, &fixture, &add_extra, IANUS_METADATA_COUNTER_EXHAUSTED));
    const struct ianus_metadata_command on = enabled(true);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_OK));

    reset(&fixture);
    CHECK(test, fill(test, &fixture, 1u));
    const struct ianus_metadata_command edit_name = rename_profile(1u, 'X');
    const struct ianus_metadata_command edit_content = replace(1u, 1u, 3u);
    const struct ianus_metadata_command deletion = remove_profile(1u, 1u);
    struct ianus_metadata_command order = reversed(&fixture.current);
    fixture.current.generation = UINT64_MAX - 1u;
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_OK));
    CHECK(test, fixture.current.generation == UINT64_MAX);
    const struct ianus_metadata_command *const commands[] = {
        &add_extra, &edit_name, &edit_content, &deletion, &order, &on,
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        CHECK(test, expect(test, &fixture, commands[i], IANUS_METADATA_COUNTER_EXHAUSTED));
    }

    fixture.current.generation = 10u;
    fixture.current.order_revision = UINT64_MAX - 1u;
    order = reversed(&fixture.current);
    CHECK(test, expect(test, &fixture, &order, IANUS_METADATA_OK));
    CHECK(test, fixture.current.order_revision == UINT64_MAX);
    order = reversed(&fixture.current);
    CHECK(test, expect(test, &fixture, &order, IANUS_METADATA_COUNTER_EXHAUSTED));
    CHECK(test, expect(test, &fixture, &add_extra, IANUS_METADATA_COUNTER_EXHAUSTED));
    CHECK(test, expect(test, &fixture, &deletion, IANUS_METADATA_COUNTER_EXHAUSTED));
    CHECK(test, expect(test, &fixture, &edit_name, IANUS_METADATA_OK));
    CHECK(test, expect(test, &fixture, &edit_content, IANUS_METADATA_OK));
    CHECK(test, fixture.current.order_revision == UINT64_MAX);

    fixture.current.order_revision = 11u;
    fixture.current.profiles[0].revision = UINT64_MAX - 1u;
    struct ianus_metadata_command near_end = replace(1u, UINT64_MAX - 1u, 4u);
    CHECK(test, expect(test, &fixture, &near_end, IANUS_METADATA_OK));
    CHECK(test, fixture.current.profiles[0].revision == UINT64_MAX);
    near_end = replace(1u, UINT64_MAX, 5u);
    CHECK(test, expect(test, &fixture, &near_end, IANUS_METADATA_COUNTER_EXHAUSTED));
    CHECK(test, expect(test, &fixture, &edit_name, IANUS_METADATA_OK));
    const struct ianus_metadata_command delete_final = remove_profile(1u, UINT64_MAX);
    CHECK(test, expect(test, &fixture, &delete_final, IANUS_METADATA_OK));
    CHECK(test, fixture.current.count == 0u);
    return true;
}

static bool malformed_metadata(struct test *test)
{
    struct fixture fixture;
    reset(&fixture);
    CHECK(test, fill(test, &fixture, 2u));
    const struct ianus_metadata_command duplicate = add(1u);
    const struct ianus_metadata_command retained_object = replace(1u, 1u, 0u);
    const struct ianus_metadata_command other_object = replace(1u, 1u, 1u);
    CHECK(test, expect(test, &fixture, &duplicate, IANUS_METADATA_MALFORMED));
    CHECK(test, expect(test, &fixture, &retained_object, IANUS_METADATA_MALFORMED));
    CHECK(test, expect(test, &fixture, &other_object, IANUS_METADATA_MALFORMED));
    struct ianus_metadata_command oversize = add(2u);
    oversize.data.add.content.original_size = IANUS_METADATA_ORIGINAL_LIMIT + 1u;
    CHECK(test, expect(test, &fixture, &oversize, IANUS_METADATA_MALFORMED));
    oversize = replace(1u, 1u, 2u);
    oversize.data.replace.content.original_size = IANUS_METADATA_ORIGINAL_LIMIT + 1u;
    CHECK(test, expect(test, &fixture, &oversize, IANUS_METADATA_MALFORMED));

    const struct ianus_metadata_model valid = fixture.current;
    const struct ianus_metadata_command on = enabled(true);
    fixture.current.schema = 0u;
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current = valid;
    fixture.current.count = 33u;
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current = valid;
    fixture.current.profiles[1].id = id(0u);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current.profiles[1].id = id(1u);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current.profiles[1].id = id(3u);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current = valid;
    fixture.current.profiles[1].content.object = valid.profiles[0].content.object;
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current = valid;
    fixture.current.profiles[1].content.original_size = IANUS_METADATA_ORIGINAL_LIMIT + 1u;
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    fixture.current = valid;
    fixture.current.profiles[1].name = name(0u);
    CHECK(test, expect(test, &fixture, &on, IANUS_METADATA_MALFORMED));
    return true;
}

enum buffer_slot {
    CURRENT_BUFFER,
    COMMAND_BUFFER,
    NEXT_BUFFER,
    SCRATCH_BUFFER,
    BUFFER_COUNT,
};

static bool expect_buffer_error(struct test *test, void *const views[BUFFER_COUNT],
                                size_t next_bytes, size_t scratch_bytes)
{
    const enum ianus_metadata_result result = ianus_metadata_apply(
        views[CURRENT_BUFFER], views[COMMAND_BUFFER], views[NEXT_BUFFER], next_bytes,
        views[SCRATCH_BUFFER], scratch_bytes);
    return check(test, result == IANUS_METADATA_BUFFER_ERROR, __LINE__);
}

static bool bad_buffers(struct test *test)
{
    union aligned_buffer {
        max_align_t alignment;
        unsigned char bytes[sizeof(struct ianus_metadata_model) + sizeof(max_align_t) +
                            sizeof(struct ianus_metadata_scratch)];
    } buffers[BUFFER_COUNT];
    struct ianus_metadata_model model = { .schema = IANUS_METADATA_SCHEMA };
    struct ianus_metadata_command command = enabled(true);
    const size_t next_bytes = sizeof(model);
    const size_t scratch_bytes = sizeof(struct ianus_metadata_scratch);
    const size_t partial_offset = _Alignof(max_align_t);

    (void)memset(buffers, 0x5a, sizeof(buffers));
    (void)memcpy(buffers[CURRENT_BUFFER].bytes, &model, sizeof(model));
    (void)memcpy(buffers[COMMAND_BUFFER].bytes, &command, sizeof(command));
    unsigned char sentinel[sizeof(buffers)];
    (void)memcpy(sentinel, buffers, sizeof(sentinel));

    void *views[BUFFER_COUNT];
    for (size_t i = 0; i < BUFFER_COUNT; ++i) {
        views[i] = buffers[i].bytes;
    }
    CHECK(test, expect_buffer_error(test, views, next_bytes - 1u, scratch_bytes));
    CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
    CHECK(test, expect_buffer_error(test, views, next_bytes, scratch_bytes - 1u));
    CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
    CHECK(test, expect_buffer_error(test, views, 0u, scratch_bytes));
    CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
    CHECK(test, expect_buffer_error(test, views, next_bytes, 0u));
    CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
    for (size_t i = 0; i < BUFFER_COUNT; ++i) {
        views[i] = NULL;
        CHECK(test, expect_buffer_error(test, views, next_bytes, scratch_bytes));
        CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
        views[i] = buffers[i].bytes;
    }

    /* Every pair at an equal address and at distinct, overlapping addresses. */
    CHECK(test, partial_offset < scratch_bytes);
    for (size_t first = 0; first < BUFFER_COUNT; ++first) {
        for (size_t second = first + 1u; second < BUFFER_COUNT; ++second) {
            views[second] = buffers[first].bytes;
            CHECK(test, expect_buffer_error(test, views, next_bytes, scratch_bytes));
            CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
            views[second] = buffers[first].bytes + partial_offset;
            CHECK(test, expect_buffer_error(test, views, next_bytes, scratch_bytes));
            CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
            views[second] = buffers[second].bytes;
        }
    }

    /* The scratch begins after the model but still within the caller's next extent. */
    views[SCRATCH_BUFFER] = buffers[NEXT_BUFFER].bytes + next_bytes;
    CHECK(test, expect_buffer_error(test, views, next_bytes + 1u, scratch_bytes));
    CHECK(test, memcmp(sentinel, buffers, sizeof(sentinel)) == 0);
    return true;
}

static bool validated_failures(struct test *test)
{
    CHECK(test, counter_limits(test));
    CHECK(test, malformed_metadata(test));
    CHECK(test, bad_buffers(test));
    return true;
}

#define ORACLE_ID_SLOTS 65u

/* Direct lookup by small synthetic ID and a separate priority vector. */
struct oracle_profile {
    bool present;
    uint64_t revision;
    struct ianus_metadata_name name;
    struct ianus_metadata_content content;
};

struct oracle {
    struct oracle_profile by_id[ORACLE_ID_SLOTS];
    size_t order[32];
    size_t count;
    size_t last_id;
    uint64_t generation;
    uint64_t order_revision;
    bool enabled;
};

/* This oracle predicts success only. Negative controls are selected independently above. */
static void predict(struct oracle *oracle, const struct ianus_metadata_command *command)
{
    ++oracle->generation;
    switch (command->operation) {
    case IANUS_METADATA_ADD:
        ++oracle->last_id;
        oracle->by_id[oracle->last_id] = (struct oracle_profile){
            .present = true,
            .revision = 1u,
            .name = command->data.add.name,
            .content = command->data.add.content,
        };
        oracle->order[oracle->count++] = oracle->last_id;
        ++oracle->order_revision;
        break;
    case IANUS_METADATA_REPLACE: {
        struct oracle_profile *profile = &oracle->by_id[(size_t)command->data.replace.id.low];
        ++profile->revision;
        profile->content = command->data.replace.content;
        break;
    }
    case IANUS_METADATA_RENAME:
        oracle->by_id[(size_t)command->data.rename.id.low].name = command->data.rename.name;
        break;
    case IANUS_METADATA_REORDER:
        for (size_t i = 0; i < oracle->count; ++i) {
            oracle->order[i] = (size_t)command->data.reorder.ids[i].low;
        }
        ++oracle->order_revision;
        break;
    case IANUS_METADATA_DELETE: {
        const size_t removed = (size_t)command->data.remove.id.low;
        size_t remaining = 0;
        oracle->by_id[removed].present = false;
        for (size_t i = 0; i < oracle->count; ++i) {
            const size_t candidate = oracle->order[i];
            if (candidate != removed) {
                oracle->order[remaining++] = candidate;
            }
        }
        oracle->count = remaining;
        ++oracle->order_revision;
        break;
    }
    case IANUS_METADATA_SET_ENABLED:
        oracle->enabled = command->data.enabled;
        break;
    }
}

static bool compare_to_oracle(struct test *test, const struct ianus_metadata_model *actual,
                              const struct oracle *expected)
{
    CHECK(test, actual->schema == IANUS_METADATA_SCHEMA);
    CHECK(test, actual->generation == expected->generation);
    CHECK(test, actual->order_revision == expected->order_revision);
    CHECK(test, same_id(actual->last_issued_profile_id, id((uint64_t)expected->last_id)));
    CHECK(test, actual->vpn_enabled == expected->enabled);
    CHECK(test, actual->count == expected->count);
    for (size_t i = 0; i < expected->count; ++i) {
        const size_t key = expected->order[i];
        const struct oracle_profile *profile = &expected->by_id[key];
        CHECK(test, profile->present);
        CHECK(test, same_id(actual->profiles[i].id, id((uint64_t)key)));
        CHECK(test, actual->profiles[i].revision == profile->revision);
        CHECK(test, same_name(&actual->profiles[i].name, &profile->name));
        CHECK(test, same_content(&actual->profiles[i].content, &profile->content));
    }
    return true;
}

static bool apply_and_compare(struct test *test, struct fixture *fixture,
                              struct oracle *oracle, const struct ianus_metadata_command *command)
{
    predict(oracle, command);
    CHECK(test, expect(test, fixture, command, IANUS_METADATA_OK));
    CHECK(test, compare_to_oracle(test, &fixture->current, oracle));
    return true;
}

static bool model_trace(struct test *test)
{
    struct fixture fixture;
    struct oracle oracle = { 0 };
    reset(&fixture);
    CHECK(test, compare_to_oracle(test, &fixture.current, &oracle));

    for (size_t i = 0; i < 32u; ++i) {
        struct ianus_metadata_command command = add((uint64_t)i);
        command.data.add.name = name((uint8_t)('A' + (i % 26u)));
        command.data.add.content = content((uint64_t)i, (uint32_t)i, (uint8_t)i);
        CHECK(test, apply_and_compare(test, &fixture, &oracle, &command));
    }
    for (size_t step = 0; step < 32u; ++step) {
        const size_t key = oracle.order[(step * 7u) % 32u];
        const struct ianus_metadata_command edit_name = rename_profile((uint64_t)key, 'R');
        struct ianus_metadata_command edit_content = replace((uint64_t)key,
            oracle.by_id[key].revision, UINT64_C(100) + (uint64_t)step);
        edit_content.data.replace.content.original_size -= (uint32_t)step;
        edit_content.data.replace.content.sha256[31] = (uint8_t)step;
        struct ianus_metadata_command order = {
            .operation = IANUS_METADATA_REORDER,
            .data.reorder = { .expected_order_revision = oracle.order_revision, .count = 32u },
        };
        const size_t stride = 2u * (step % 16u) + 1u;
        for (size_t i = 0; i < 32u; ++i) {
            /* An odd stride visits every element of the 32-slot order. */
            order.data.reorder.ids[i] = id((uint64_t)oracle.order[(i * stride + step + 1u) % 32u]);
        }
        CHECK(test, apply_and_compare(test, &fixture, &oracle, &edit_name));
        CHECK(test, apply_and_compare(test, &fixture, &oracle, &edit_content));
        CHECK(test, apply_and_compare(test, &fixture, &oracle, &order));
        const struct ianus_metadata_command set_intent = enabled((step % 4u) < 2u);
        CHECK(test, apply_and_compare(test, &fixture, &oracle, &set_intent));
        if (step % 4u == 0u) {
            const struct ianus_metadata_command remove = remove_profile((uint64_t)key,
                oracle.by_id[key].revision);
            const struct ianus_metadata_command readd = add(UINT64_C(200) + (uint64_t)step);
            CHECK(test, apply_and_compare(test, &fixture, &oracle, &remove));
            CHECK(test, apply_and_compare(test, &fixture, &oracle, &readd));
        }
    }
    CHECK(test, oracle.count == 32u && oracle.last_id == 40u);
    return true;
}

int main(void)
{
    bool (*const traces[])(struct test *) = {
        capacity_and_names, independent_updates, narrow_order_cas,
        lineage_and_off, validated_failures, model_trace,
    };
    for (size_t i = 0; i < sizeof(traces) / sizeof(traces[0]); ++i) {
        struct test test = { .trace = i + 1u };
        if (!traces[i](&test)) {
            return 1;
        }
        if (printf("TRACE %zu PASS checks=%zu\n", test.trace, test.checks) < 0) {
            return 1;
        }
    }
    if (printf("FOOTPRINT model=%zu model_align=%zu profile=%zu profile_align=%zu command=%zu scratch=%zu\n",
               sizeof(struct ianus_metadata_model), _Alignof(struct ianus_metadata_model),
               sizeof(struct ianus_metadata_profile), _Alignof(struct ianus_metadata_profile),
               sizeof(struct ianus_metadata_command), sizeof(struct ianus_metadata_scratch)) < 0) {
        return 1;
    }
    return fflush(stdout) == 0 ? 0 : 1;
}
