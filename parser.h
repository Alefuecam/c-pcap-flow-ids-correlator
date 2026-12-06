/* parser.h — Extracts protocol fields from raw packet bytes. */
#ifndef PARSER_H
#define PARSER_H

#include <stdint.h>
#include <pcap.h>
#include <net/ethernet.h>   /* struct ether_header, ETH_ALEN */

#include <netinet/in.h>     /* struct in_addr — add below the other includes */

/* Fields extracted from one packet (TCP/UDP added in Step 4). */
struct packet_info {
    struct timeval ts;              /* capture timestamp */
    uint32_t len;                   /* original packet length */
    uint8_t  src_mac[ETH_ALEN];
    uint8_t  dst_mac[ETH_ALEN];
    uint16_t ether_type;            /* host byte order, 0x0800 = IPv4 */

    int      is_ipv4;               /* 1 if an IPv4 header was parsed */
    struct in_addr src_ip, dst_ip;  /* kept in network byte order */
    uint8_t  protocol;              /* 6 = TCP, 17 = UDP, 1 = ICMP */
     uint16_t src_port, dst_port;    /* host byte order; 0 if no ports */
    uint8_t  tcp_flags;             /* SYN, ACK, FIN... (TCP only) */
};

/* Fills *pkt from raw bytes. Returns 0 on success, -1 if truncated. */
int parse_packet(const struct pcap_pkthdr *hdr, const u_char *data,
                 struct packet_info *pkt);
/* Returns "TCP", "UDP", "ICMP" or "OTHER" for an IP protocol number. */
const char *proto_name(uint8_t protocol);
#endif
