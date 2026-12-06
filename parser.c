/* parser.c — Protocol header parsing (Ethernet -> IPv4 -> TCP/UDP). */
#include <string.h>
#include <arpa/inet.h>      /* ntohs */
#include <netinet/ip.h>     /* struct ip */
#include <netinet/tcp.h>    /* struct tcphdr */
#include <netinet/udp.h>    /* struct udphdr */
#include "parser.h"

/* Parses the TCP or UDP header at data+off: ports, plus flags for TCP. */
static int parse_transport(const u_char *data, uint32_t caplen, uint32_t off,
                           struct packet_info *pkt)
{
    if (pkt->protocol == IPPROTO_TCP) {
        if (caplen < off + sizeof(struct tcphdr))
            return -1;
        const struct tcphdr *th = (const struct tcphdr *)(data + off);
        pkt->src_port  = ntohs(th->th_sport);
        pkt->dst_port  = ntohs(th->th_dport);
        pkt->tcp_flags = th->th_flags;
    } else if (pkt->protocol == IPPROTO_UDP) {
        if (caplen < off + sizeof(struct udphdr))
            return -1;
        const struct udphdr *uh = (const struct udphdr *)(data + off);
        pkt->src_port = ntohs(uh->uh_sport);
        pkt->dst_port = ntohs(uh->uh_dport);
    }
    return 0;   /* ICMP and others have no ports */
}

/* Parses the IPv4 header at data+off, then the transport header after it. */
static int parse_ipv4(const u_char *data, uint32_t caplen, uint32_t off,
                      struct packet_info *pkt)
{
    if (caplen < off + sizeof(struct ip))
        return -1;

    const struct ip *iph = (const struct ip *)(data + off);
    uint32_t hlen = iph->ip_hl * 4;             /* header length in bytes */

    if (iph->ip_v != 4 || hlen < sizeof(struct ip) || caplen < off + hlen)
        return -1;

    pkt->src_ip   = iph->ip_src;
    pkt->dst_ip   = iph->ip_dst;
    pkt->protocol = iph->ip_p;
    pkt->is_ipv4  = 1;

    /* Only the first fragment carries the TCP/UDP header */
    if (ntohs(iph->ip_off) & IP_OFFMASK)
        return 0;

    return parse_transport(data, caplen, off + hlen, pkt);
}

int parse_packet(const struct pcap_pkthdr *hdr, const u_char *data,
                 struct packet_info *pkt)
{
    if (hdr->caplen < sizeof(struct ether_header))
        return -1;

    const struct ether_header *eth = (const struct ether_header *)data;

    memset(pkt, 0, sizeof *pkt);                /* clear all fields/flags */
    pkt->ts  = hdr->ts;
    pkt->len = hdr->len;
    memcpy(pkt->src_mac, eth->ether_shost, ETH_ALEN);
    memcpy(pkt->dst_mac, eth->ether_dhost, ETH_ALEN);
    pkt->ether_type = ntohs(eth->ether_type);

    if (pkt->ether_type == ETHERTYPE_IP)
        return parse_ipv4(data, hdr->caplen, sizeof(struct ether_header), pkt);

    return 0;   /* ARP, IPv6, etc.: keep Ethernet info only */
}
const char *proto_name(uint8_t protocol)
{
    switch (protocol) {
    case IPPROTO_TCP:  return "TCP";
    case IPPROTO_UDP:  return "UDP";
    case IPPROTO_ICMP: return "ICMP";
    default:           return "OTHER";
    }
}

