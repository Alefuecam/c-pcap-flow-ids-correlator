/* flow.h — Groups packets into bidirectional flows using a hash table. */
#ifndef FLOW_H
#define FLOW_H

#include <stddef.h>
#include "parser.h"

#define FLOW_BUCKETS 4096

struct ids_alert;                   /* defined in alert.h */

/* 5-tuple identifying a flow (direction of the first packet seen). */
struct flow_key {
    struct in_addr src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t  protocol;
};

/* One flow, its statistics, and the IDS alerts linked to it. */
struct flow {
    struct flow_key key;
    uint64_t packets, bytes;
    struct timeval first_seen, last_seen;
    struct ids_alert *alerts;       /* linked list, filled by correlate() */
    size_t alert_count;
    struct flow *next;              /* next flow in the same bucket */
};

/* Hash table: each bucket is a linked list of flows. */
struct flow_table {
    struct flow *buckets[FLOW_BUCKETS];
    size_t count;                   /* number of flows */
};

void         flow_table_init(struct flow_table *t);
int          flow_table_add(struct flow_table *t, const struct packet_info *pkt);  /* 0 or -1 */
struct flow *flow_table_find(const struct flow_table *t, const struct flow_key *key);
void         flow_print(const struct flow *f);
void         flow_table_print(const struct flow_table *t);
void         flow_table_free(struct flow_table *t);

#endif
