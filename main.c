/* main.c — Entry point: builds flows from a PCAP and loads Suricata alerts. */
#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include "parser.h"
#include "flow.h"
#include "alert.h"
#include "correlate.h"

/* Called by pcap_loop once per packet; 'user' points to the flow table. */
static void handle_packet(u_char *user, const struct pcap_pkthdr *hdr,
                          const u_char *data)
{
    struct flow_table *flows = (struct flow_table *)user;
    struct packet_info pkt;

    if (parse_packet(hdr, data, &pkt) != 0 || !pkt.is_ipv4)
        return;                             /* skip malformed and non-IPv4 */

    if (flow_table_add(flows, &pkt) != 0)
        fprintf(stderr, "Out of memory, packet not counted\n");
}

int main(int argc, char *argv[])
{
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s <file.pcap> [eve.json]\n", argv[0]);
        return EXIT_FAILURE;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(argv[1], errbuf);
    if (!handle) {
        fprintf(stderr, "Could not open %s: %s\n", argv[1], errbuf);
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Only Ethernet captures are supported\n");
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    struct flow_table flows;
    flow_table_init(&flows);

    if (pcap_loop(handle, 0, handle_packet, (u_char *)&flows) == PCAP_ERROR)
        fprintf(stderr, "Read error: %s\n", pcap_geterr(handle));
    pcap_close(handle);

    flow_table_print(&flows);

    if (argc == 3) {
        struct alert_list alerts;
        if (alert_list_load(&alerts, argv[2]) != 0) {
            fprintf(stderr, "Could not load alerts from %s\n", argv[2]);
        } else {
            size_t matched = correlate(&flows, &alerts);
            correlate_print(&flows, matched, alerts.count);
        }
        alert_list_free(&alerts);
    }

    flow_table_free(&flows);
    return EXIT_SUCCESS;
}
