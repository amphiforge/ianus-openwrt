#include "ianus_awg_network_vnext.h"

#include "ianus_awg_profile_vnext.h"
#include "ianus_ru_vnext.h"

#include <arpa/inet.h>
#include <string.h>

typedef bool (*network_word)(struct ianus_awg_network_vnext *, const char *, size_t);

static bool decimal(const char *text, size_t length, unsigned int limit, unsigned int *out)
{
    if (length == 0u || length > 5u) return false;
    unsigned int value = 0u;
    for (size_t i = 0u; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return false;
        value = value * 10u + (unsigned int)(text[i] - '0');
    }
    if (value > limit) return false;
    *out = value;
    return true;
}

static bool ipv6(const char *text, size_t length)
{
    char presentation[INET6_ADDRSTRLEN];
    if (length == 0u || length >= sizeof(presentation)) return false;
    memcpy(presentation, text, length);
    presentation[length] = '\0';
    struct in6_addr address;
    return inet_pton(AF_INET6, presentation, &address) == 1;
}

static bool eligible_ipv4(uint32_t address)
{
    return address != 0u && (address >> 24u) != 127u && (address >> 28u) < 14u;
}

static bool each_word(struct ianus_awg_network_vnext *out, const char *text, size_t length, network_word word)
{
    size_t next = 0u;
    while (next < length) {
        while (next < length && (text[next] == ' ' || text[next] == '\t')) ++next;
        if (next == length) break;
        const size_t start = next;
        while (next < length && text[next] != ',' && text[next] != ' ' && text[next] != '\t') ++next;
        if (next == start || !word(out, text + start, next - start)) return false;
        while (next < length && (text[next] == ' ' || text[next] == '\t')) ++next;
        if (next < length && text[next] == ',') {
            ++next;
            if (next == length) return false;
        }
    }
    return true;
}

static bool add_address(struct ianus_awg_network_vnext *out, const char *text, size_t length)
{
    const char *slash = memchr(text, '/', length);
    const size_t address_length = slash == NULL ? length : (size_t)(slash - text);
    unsigned int prefix = 0u;
    const bool is_ipv6 = ipv6(text, address_length);
    if (slash == NULL) prefix = is_ipv6 ? 128u : 32u;
    else if (!decimal(slash + 1, length - address_length - 1u, is_ipv6 ? 128u : 32u, &prefix)) return false;
    if (is_ipv6) return true;
    uint32_t address;
    if (!ianus_ru_vnext_parse_address(text, address_length, &address) || !eligible_ipv4(address)) return false;
    for (size_t i = 0u; i < out->address_count; ++i)
        if (out->addresses[i].address == address) return out->addresses[i].prefix == prefix;
    if (out->address_count == IANUS_AWG_IPV4_LIMIT) return false;
    out->addresses[out->address_count++] = (struct ianus_awg_address_vnext){ address, (uint8_t)prefix };
    return true;
}

static bool dns_name(const char *text, size_t length, char *out)
{
    if (length > 0u && text[length - 1u] == '.') --length;
    if (length == 0u || length >= IANUS_AWG_ENDPOINT_NAME_BYTES) return false;
    size_t label = 0u;
    bool alphabetic = false;
    for (size_t i = 0u; i < length; ++i) {
        char c = text[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
        if (c == '.') {
            if (label == 0u || text[i - 1u] == '-') return false;
            label = 0u;
        } else {
            const bool letter = c >= 'a' && c <= 'z';
            if (!letter && !(c >= '0' && c <= '9') && c != '-') return false;
            if ((label == 0u && c == '-') || ++label > 63u) return false;
            alphabetic |= letter;
        }
        if (out) out[i] = c;
    }
    if (label == 0u || text[length - 1u] == '-' || !alphabetic) return false;
    if (out) out[length] = '\0';
    return true;
}

static bool add_dns(struct ianus_awg_network_vnext *out, const char *text, size_t length)
{
    uint32_t address;
    if (ianus_ru_vnext_parse_address(text, length, &address)) {
        if (!eligible_ipv4(address)) return false;
        for (size_t i = 0u; i < out->dns_count; ++i)
            if (out->dns[i] == address) return true;
        if (out->dns_count == IANUS_AWG_DNS_IPV4_LIMIT) return false;
        out->dns[out->dns_count++] = address;
        return true;
    }
    if (ipv6(text, length)) {
        out->ignored_ipv6_dns = true;
        return true;
    }
    if (!dns_name(text, length, NULL)) return false;
    out->ignored_search_domains = true;
    return true;
}

static bool endpoint(struct ianus_awg_network_vnext *out, const char *text, size_t length)
{
    if (length == 0u) return false;
    const char *separator;
    if (text[0] == '[') {
        const char *bracket = memchr(text + 1, ']', length - 1u);
        if (!bracket || (size_t)(bracket - text) + 2u >= length || bracket[1] != ':' ||
            !ipv6(text + 1, (size_t)(bracket - text) - 1u)) return false;
        separator = bracket + 1;
    } else {
        separator = memchr(text, ':', length);
        if (!separator) return false;
    }
    const size_t host = (size_t)(separator - text);
    unsigned int port;
    if (!decimal(separator + 1, length - host - 1u, UINT16_MAX, &port) || port == 0u) return false;

    out->endpoint_ipv4 = 0u;
    out->endpoint_name[0] = '\0';
    out->endpoint_ipv6 = text[0] == '[';
    out->endpoint_port = (uint16_t)port;
    if (out->endpoint_ipv6) return true;
    if (ianus_ru_vnext_parse_address(text, host, &out->endpoint_ipv4))
        return eligible_ipv4(out->endpoint_ipv4);
    return dns_name(text, host, out->endpoint_name);
}

static bool network_field(void *context, enum ianus_awg_network_field field,
    const uint8_t *bytes, size_t length)
{
    struct ianus_awg_network_vnext *out = context;
    const char *text = (const char *)bytes;
    unsigned int mtu;
    switch (field) {
    case IANUS_AWG_NETWORK_ADDRESS: return each_word(out, text, length, add_address);
    case IANUS_AWG_NETWORK_DNS: return each_word(out, text, length, add_dns);
    case IANUS_AWG_NETWORK_ENDPOINT: return endpoint(out, text, length);
    case IANUS_AWG_NETWORK_MTU:
        if (!decimal(text, length, UINT16_MAX, &mtu) || mtu < 68u) return false;
        out->mtu = (uint16_t)mtu;
        return true;
    }
    return false;
}

bool ianus_awg_network_vnext_parse(const uint8_t *original, size_t size,
    struct ianus_awg_network_vnext *out)
{
    if (!out) return false;
    struct ianus_awg_network_vnext parsed = {0};
    if (ianus_awg_profile_visit_network(original, size, network_field, &parsed) != IANUS_AWG_PROFILE_OK)
        return false;
    *out = parsed;
    return true;
}
