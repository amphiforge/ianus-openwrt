#include "ianus_awg_profile_vnext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "AWG profile test failed at line %d\n", __LINE__); \
    exit(EXIT_FAILURE); \
} } while (0)

static void verify_projection(void)
{
    static const uint8_t original[] =
        "# UTF-8 comment \xd0\x96\r\n"
        " \t[interface] # start\r\n"
        " Address = 192.0.2.2/32, fd00::2/128\r\n"
        " DNS = 192.0.2.53, example.test\r\n"
        " DNS = 2001:db8::53\r\n"
        " MTU = 1280\r\n"
        " TAble = Off\r\n"
        " FwMark = 0x0000\r\n"
        " SaveConfig = FALSE\r\n"
        " Jc = 3\r\n"
        " \tI1 = <synthetic  interior  bytes> # trim comment\r\n"
        " H1 = 2-4\r\n"
        " [Peer] # next\r\n"
        " AllowedIPs = 0.0.0.0/0\r\n"
        " AllowedIPs = ::/0\r\n"
        " AdvancedSecurity = off\r\n"
        " Endpoint = opaque-to-ianus";
    static const uint8_t expected[] =
        "[interface]\n"
        "Jc = 3\n"
        "I1 = <synthetic  interior  bytes>\n"
        "H1 = 2-4\n"
        "[Peer]\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "AllowedIPs = ::/0\n"
        "AdvancedSecurity = off\n"
        "Endpoint = opaque-to-ianus";
    uint8_t input[sizeof(original)];
    uint8_t work[sizeof(expected)];
    size_t used = 0u;

    memcpy(input, original, sizeof(input));
    CHECK(ianus_awg_profile_prepare(input, sizeof(input) - 1u, work, sizeof(work) - 1u,
                                    &used) == IANUS_AWG_PROFILE_OK);
    CHECK(used == sizeof(expected) - 1u && memcmp(work, expected, used) == 0);
    CHECK(memcmp(input, original, sizeof(input)) == 0);

    used = 37u;
    CHECK(ianus_awg_profile_prepare(input, sizeof(input) - 1u, work, sizeof(work) - 2u,
                                    &used) == IANUS_AWG_PROFILE_CAPACITY);
    CHECK(used == 37u && memcmp(input, original, sizeof(input)) == 0);
    CHECK(ianus_awg_profile_prepare(input, sizeof(input) - 1u, input + 1, 8u,
                                    &used) == IANUS_AWG_PROFILE_INVALID);
    CHECK(used == 37u && memcmp(input, original, sizeof(input)) == 0);
}

static void expect_text(const char *text, enum ianus_awg_profile_result expected)
{
    uint8_t work[256];
    size_t used = 97u;
    CHECK(ianus_awg_profile_prepare((const uint8_t *)text, strlen(text), work, sizeof(work),
                                    &used) == expected);
    if (expected != IANUS_AWG_PROFILE_OK) CHECK(used == 97u);
}

static void verify_refusals(void)
{
    static const char *const unsafe[] = {
        "[Interface]\nPrEUp = invalid-example\n[Peer]",
        "[Interface]\npostup = inert\n[Peer]",
        "[Interface]\n[Peer]\nPreDown = inert",
        "[Interface]\n[Peer]\nPostDown = inert",
        "[Interface]\nTable=51820\n[Peer]",
        "[Interface]\nTable=off\nTable=main\n[Peer]",
        "[Interface]\nFwMark=0x1\n[Peer]",
        "[Interface]\nFwMark=0junk\n[Peer]",
        "[Interface]\nSaveConfig = true\n[Peer]",
        "[Interface]\n[Peer]\nFwMark=off",
        "[Interface]\n[Peer]\nDNS=192.0.2.53",
    };
    static const char *const invalid[] = {
        "", "[Interface]", "[Peer]\n[Interface]", "[Interface]\n[Peer]\n[Peer]",
        "[Interface]\n[Interface]\n[Peer]", "[Interface]\n[Other]",
        "[Interface]\n[Peer]\nnot an assignment", "[Interface]\nPre Up=inert\n[Peer]",
        "# comment\r[Interface]\n[Peer]", "\xef\xbb\xbf[Interface]\n[Peer]",
        "# invalid UTF-8 \xc0\xaf\n[Interface]\n[Peer]",
        "# invalid scalar \xed\xa0\x80\n[Interface]\n[Peer]",
    };
    for (size_t i = 0u; i < sizeof(unsafe) / sizeof(unsafe[0]); ++i)
        expect_text(unsafe[i], IANUS_AWG_PROFILE_UNSAFE);
    for (size_t i = 0u; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        expect_text(invalid[i], IANUS_AWG_PROFILE_INVALID);

    static const uint8_t binary[] = "# embedded\0text\n[Interface]\n[Peer]";
    uint8_t work[128];
    size_t used = 91u;
    CHECK(ianus_awg_profile_prepare(binary, sizeof(binary) - 1u, work, sizeof(work),
                                    &used) == IANUS_AWG_PROFILE_INVALID);
    CHECK(used == 91u);

    /* Protocol parsing, including bad native fields and duplicate list
     * entries, has a later outcome independent of these checks. */
    expect_text("[Interface]\nTable=auto\nFwMark=00\n[Peer]\nAllowedIPs=bad\n"
                "AllowedIPs=192.0.2.1/32\nEndpoint=missing-port\n", IANUS_AWG_PROFILE_OK);
}

static void verify_maximum(void)
{
    static const uint8_t header[] = "[Interface]\n[Peer]\n";
    static const uint8_t prefix[] = "[Interface]\n[Peer]\nEndpoint = ";
    const size_t max = IANUS_AWG_PROFILE_LIMIT;
    uint8_t *const original = malloc(max + 1u);
    uint8_t *const output = malloc(max);
    CHECK(original != NULL && output != NULL);

    memcpy(original, header, sizeof(header) - 1u);
    original[sizeof(header) - 1u] = '#';
    memset(original + sizeof(header), 'c', max + 1u - sizeof(header));
    size_t used = 0u;
    CHECK(ianus_awg_profile_prepare(original, max, output, max, &used) == IANUS_AWG_PROFILE_OK);
    CHECK(used == sizeof(header) - 1u && memcmp(output, header, used) == 0);
    CHECK(ianus_awg_profile_prepare(original, max + 1u, output, max,
                                    &used) == IANUS_AWG_PROFILE_CAPACITY);
    CHECK(used == sizeof(header) - 1u);

    /* A final line without LF can fill the entire native buffer too. */
    memcpy(original, prefix, sizeof(prefix) - 1u);
    memset(original + sizeof(prefix) - 1u, 'x', max - sizeof(prefix) + 1u);
    CHECK(ianus_awg_profile_prepare(original, max, output, max, &used) == IANUS_AWG_PROFILE_OK);
    CHECK(used == max && memcmp(output, original, max) == 0);

    free(output);
    free(original);
}

int main(void)
{
    verify_projection();
    verify_refusals();
    verify_maximum();
    puts("PASS AWG profile: framing, field ownership, native projection, exact byte limit");
    return EXIT_SUCCESS;
}
