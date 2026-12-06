/* flow.c — Flow hash table: insert/update, lookup, print, free. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>      /* inet_ntop */
#include "flow.h"

/* Same hash for both directions (A->B and B->A), thanks to XOR. */
static unsigned flow_hash(const struct flow_key *k)
{
    uint32_t a = k->src_ip.s_addr ^ k->src_port;
    uint32_t b = k->dst_ip.s_addr ^ k->dst_port;
    return ((a ^ b ^ k->protocol) * 2654435761u) % FLOW_BUCKETS;
}

/* True if two keys describe the same flow, in either direction. */
static int flow_key_equal(const struct flow_key *x, const struct flow_key *y)
{
    if (x->protocol != y->protocol)
        return 0;
    if (x->src_ip.s_addr == y->src_ip.s_addr && x->dst_ip.s_addr == y->dst_ip.s_addr &&
        x->src_port == y->src_port && x->dst_port == y->dst_port)
        return 1;                                       /* same direction */
    return x->src_ip.s_addr == y->dst_ip.s_addr && x->dst_ip.s_addr == y->src_ip.s_addr &&
           x->src_port == y->dst_port && x->dst_port == y->src_port;  /* reversed */
}

void flow_table_init(struct flow_table *t)
{
    memset(t, 0, sizeof *t);
}

/* Returns the flow matching key (either direction), or NULL. */
struct flow *flow_table_find(const struct flow_table *t, const struct flow_key *key)
{
    for (struct flow *f = t->buckets[flow_hash(key)]; f != NULL; f = f->next)
        if (flow_key_equal(&f->key, key))
            return f;
    return NULL;
}

/* Finds the packet's flow (or creates it) and updates its statistics. */
int flow_table_add(struct flow_table *t, const struct packet_info *pkt)
{
    struct flow_key key = {
        .src_ip = pkt->src_ip, .dst_ip = pkt->dst_ip,
        .src_port = pkt->src_port, .dst_port = pkt->dst_port,
        .protocol = pkt->protocol,
    };
    struct flow *f = flow_table_find(t, &key);

    if (f == NULL) {                        /* new flow: insert at bucket head */
        unsigned idx = flow_hash(&key);
        f = calloc(1, sizeof *f);
        if (f == NULL)
            return -1;
        f->key = key;
        f->first_seen = pkt->ts;
        f->next = t->buckets[idx];
        t->buckets[idx] = f;
        t->count++;
    }

    f->packets++;
    f->bytes += pkt->len;
    f->last_seen = pkt->ts;
    return 0;
}

/* Prints one flow: endpoints, protocol, packets, bytes, duration. */
void flow_print(const struct flow *f)
{
    char ip[INET_ADDRSTRLEN], src[32], dst[32];

    inet_ntop(AF_INET, &f->key.src_ip, ip, sizeof ip);
    snprintf(src, sizeof src, "%s:%u", ip, f->key.src_port);
    inet_ntop(AF_INET, &f->key.dst_ip, ip, sizeof ip);
    snprintf(dst, sizeof dst, "%s:%u", ip, f->key.dst_port);

    double dur = (f->last_seen.tv_sec - f->first_seen.tv_sec) +
                 (f->last_seen.tv_usec - f->first_seen.tv_usec) / 1e6;

    printf("%-21s <-> %-21s  %-5s %7lu %9lu %8.3fs\n", src, dst,
           proto_name(f->key.protocol),
           (unsigned long)f->packets, (unsigned long)f->bytes, dur);
}

/* Prints a header and every flow in the table. */
void flow_table_print(const struct flow_table *t)
{
    printf("%-21s     %-21s  %-5s %7s %9s %9s\n",
           "SOURCE", "DESTINATION", "PROTO", "PACKETS", "BYTES", "DURATION");

    for (size_t i = 0; i < FLOW_BUCKETS; i++)
        for (const struct flow *f = t->buckets[i]; f != NULL; f = f->next)
            flow_print(f);

    printf("\nTotal flows: %zu\n", t->count);
}

/* Frees every flow in every bucket. */
void flow_table_free(struct flow_table *t)
{
    for (size_t i = 0; i < FLOW_BUCKETS; i++) {
        struct flow *f = t->buckets[i];
        while (f != NULL) {
            struct flow *next = f->next;
            free(f);
            f = next;
        }
        t->buckets[i] = NULL;
    }
    t->count = 0;
}
