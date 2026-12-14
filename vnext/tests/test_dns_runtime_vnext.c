#include "ianus_dns_runtime_vnext.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static struct ianus_registry_dns masks;
static char fragment[IANUS_DNS_RUNTIME_CONFIG_LIMIT];

static void suffix(struct ianus_registry_dns_suffix *item, const char *name)
{
    const size_t length = strlen(name);
    assert(length <= sizeof(item->bytes));
    item->length = (uint8_t)length;
    memcpy(item->bytes, name, length);
}

static struct ianus_dns_runtime_policy guarded(void)
{
    masks.count = 1u;
    suffix(&masks.suffixes[0], "xn--p1ai");
    struct ianus_dns_runtime_policy result = {
        .mode = IANUS_DNS_RUNTIME_GUARDED,
        .wan_suffixes = &masks, .endpoint_count = 2u,
        .profile = {.count = 3u, .addresses = {
            UINT32_C(0xc6336402), UINT32_C(0x01010101), UINT32_C(0xc6336402),
        }},
        .wan = {.count = 1u, .addresses = {UINT32_C(0xc6336402)}},
        .awg_device = "ia0000000000002", .wan_device = "eth0.2",
        .awg_source = UINT32_C(0xc6120a01), .wan_source = UINT32_C(0xc6121401),
        .local_listener = UINT32_C(0xc6120001),
    };
    suffix(&result.endpoints[0], "endpoint.example");
    suffix(&result.endpoints[1], "xn--p1ai");
    return result;
}

static void paths(void)
{
    struct ianus_dns_runtime_policy policy = guarded();
    struct ianus_dns_runtime_roles roles;
    size_t size;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    const char expected[] =
        "no-resolv\nno-poll\n"
        "server=198.51.100.2@198.18.10.1\n"
        "server=1.1.1.1@198.18.10.1\n"
        "server=1.0.0.1@198.18.10.1\n"
        "server=/xn--p1ai/198.51.100.2@198.18.20.1\n"
        "server=/endpoint.example/198.51.100.2@198.18.20.1\n";
    assert(size == sizeof(expected) - 1u && strcmp(fragment, expected) == 0);
    assert(roles.awg.count == 3u && roles.wan.count == 1u);
    assert(roles.awg.addresses[0] == roles.wan.addresses[0] &&
           roles.awg_source == policy.awg_source && roles.wan_source == policy.wan_source);

    policy.mode = IANUS_DNS_RUNTIME_DIRECT;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(strcmp(fragment, "no-resolv\nno-poll\nserver=198.51.100.2@198.18.20.1\n") == 0);
    assert(roles.awg.count == 0u && roles.wan.count == 1u);

    policy.mode = IANUS_DNS_RUNTIME_NO_UPSTREAM;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(strcmp(fragment, "no-resolv\nno-poll\n") == 0 &&
           roles.awg.count == 0u && roles.wan.count == 0u);
}

static void invalid_inputs(void)
{
    struct ianus_dns_runtime_policy policy = guarded();
    struct ianus_dns_runtime_roles roles = {.awg = {.count = 2u}};
    size_t size = 27u;
    assert(!ianus_dns_runtime_render(&policy, fragment, 17u, &size, &roles));
    assert(size == 27u && roles.awg.count == 2u);

    policy.wan.count = 0u;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.wan.count = 1u;
    policy.wan_source = policy.awg_source;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.wan_source = UINT32_C(0xc6121401);
    policy.wan_device = "eth0\nserver=1";
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.wan_device = "eth0";
    policy.profile.addresses[0] = UINT32_C(0x7f000001);
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.profile.addresses[0] = policy.local_listener;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.profile.count = 0u;
    suffix(&policy.endpoints[0], "endpoint.example/1.1.1.1");
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    suffix(&policy.endpoints[0], "endpoint.example");
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles) && roles.awg.count == 2u);
}

static void direct_public_fallback(void)
{
    struct ianus_dns_runtime_policy policy = guarded();
    struct ianus_dns_runtime_roles roles;
    size_t size;
    policy.direct_public_fallback = true;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(strstr(fragment, "ordered-failover") == NULL);
    assert(strstr(fragment, "server=1.1.1.1@198.18.10.1\n") != NULL);
    assert(strstr(fragment, "server=1.1.1.1@198.18.20.1\n") == NULL);
    assert(roles.wan.count == 1u && roles.awg.count == 3u);

    policy.mode = IANUS_DNS_RUNTIME_DIRECT;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(strcmp(fragment, "no-resolv\nno-poll\nstrict-order\nfast-dns-retry=500,8000\nordered-failover\n"
        "server=198.51.100.2@198.18.20.1\nserver=1.1.1.1@198.18.20.1\nserver=1.0.0.1@198.18.20.1\n") == 0);
    assert(roles.wan.count == 3u && roles.awg.count == 0u);

    policy.wan.count = 0u;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles) && roles.wan.count == 2u);
    policy.wan.count = 1u;
    policy.wan.addresses[0] = UINT32_C(0x01010101);
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles) && roles.wan.count == 2u);
    policy.direct_public_fallback = false;
    policy.wan.count = 0u;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
}

static void recovery(void)
{
    struct ianus_dns_runtime_policy policy = guarded();
    policy.direct_public_fallback = true;
    policy.mode = IANUS_DNS_RUNTIME_RECOVERY;
    policy.profile.count = 0u;
    policy.awg_device = NULL;
    policy.awg_source = 0u;
    struct ianus_dns_runtime_roles roles;
    size_t size;
    const char expected[] =
        "no-resolv\nno-poll\n"
        "server=/xn--p1ai/198.51.100.2@198.18.20.1\n"
        "server=/endpoint.example/198.51.100.2@198.18.20.1\n";
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(size == sizeof(expected) - 1u && strcmp(fragment, expected) == 0);
    assert(roles.awg.count == 0u && roles.awg_source == 0u &&
           roles.wan.count == 1u && roles.wan_source == policy.wan_source);

    policy.endpoints[1] = policy.endpoints[0];
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(size == sizeof(expected) - 1u && strcmp(fragment, expected) == 0);

    policy.profile.count = 1u;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.profile.count = 0u;
    policy.endpoint_count = IANUS_DNS_RUNTIME_ENDPOINT_LIMIT + 1u;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.endpoint_count = 1u;
    suffix(&policy.endpoints[0], "#");
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    suffix(&policy.endpoints[0], "192.0.2.1");
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    policy.endpoint_count = 0u;
    policy.wan.count = 0u;
    assert(!ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));

    masks.count = 0u;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(strcmp(fragment, "no-resolv\nno-poll\n") == 0 &&
           roles.awg.count == 0u && roles.wan.count == 0u);
}

static void maximum(void)
{
    struct ianus_dns_runtime_policy policy = guarded();
    char name[254];
    memset(name, 'a', sizeof(name) - 1u);
    name[63] = '.';
    name[127] = '.';
    name[191] = '.';
    name[253] = '\0';
    masks.count = IANUS_REGISTRY_DNS_LIMIT;
    for (size_t i = 0u; i < masks.count; ++i) {
        name[0] = (char)('a' + (int)(i / 26u));
        name[1] = (char)('a' + (int)(i % 26u));
        suffix(&masks.suffixes[i], name);
    }
    policy.profile.count = IANUS_DNS_RUNTIME_PROFILE_LIMIT;
    policy.wan.count = IANUS_DNS_RUNTIME_WAN_LIMIT;
    for (size_t i = 0u; i < IANUS_DNS_RUNTIME_PROFILE_LIMIT; ++i) {
        policy.profile.addresses[i] = UINT32_C(0xc6336401) + (uint32_t)i;
        policy.wan.addresses[i] = UINT32_C(0xcb007101) + (uint32_t)i;
    }
    struct ianus_dns_runtime_roles roles;
    size_t size;
    assert(ianus_dns_runtime_render(&policy, fragment, sizeof(fragment), &size, &roles));
    assert(size > 550000u && roles.awg.count == 10u && roles.wan.count == 8u);
    assert(fragment[size] == '\0' && fragment[size - 1u] == '\n');
}

int main(void)
{
    paths();
    invalid_inputs();
    direct_public_fallback();
    recovery();
    maximum();
    puts("PASS DNS policy guarded/direct/recovery/no-upstream 256 suffixes scoped overlapping resolver");
    return 0;
}
