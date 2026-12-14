#ifndef IANUS_AWG_NETWORK_VNEXT_H
#define IANUS_AWG_NETWORK_VNEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IANUS_AWG_IPV4_LIMIT 16u
#define IANUS_AWG_DNS_IPV4_LIMIT 8u
#define IANUS_AWG_ENDPOINT_NAME_BYTES 254u

struct ianus_awg_address_vnext {
    uint32_t address;
    uint8_t prefix;
};

struct ianus_awg_network_vnext {
    size_t address_count;
    struct ianus_awg_address_vnext addresses[IANUS_AWG_IPV4_LIMIT];
    size_t dns_count;
    uint32_t dns[IANUS_AWG_DNS_IPV4_LIMIT];
    uint16_t mtu;
    uint16_t endpoint_port;
    uint32_t endpoint_ipv4;
    char endpoint_name[IANUS_AWG_ENDPOINT_NAME_BYTES];
    bool endpoint_ipv6;
    bool ignored_search_domains;
    bool ignored_ipv6_dns;
};

/* Derive platform fields from a held original. Supports ordinary IPv4
 * address/prefix, DNS IPs and search-domain notices. IPv6 address and resolver
 * values stay in the original. Endpoint syntax still belongs to native AWG. */
bool ianus_awg_network_vnext_parse(const uint8_t *original, size_t size,
    struct ianus_awg_network_vnext *out);

#endif
