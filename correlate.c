/* correlate.c — Matches alerts to flows by 5-tuple and timestamp. */
#include <stdio.h>
#include "correlate.h"

#define TIME_SLACK_US 1000000           /* 1 s tolerance around a flow's lifetime */

/* Converts a timeval to microseconds for easy comparison. */
static int64_t to_usec(const struct timeval *tv)
{
    return (int64_t)tv->tv_sec * 1000000 + tv->tv_usec;
}

size_t correlate(struct flow_table *flows, struct alert_list *alerts)
{
    size_t matched = 0;

    for (size_t i = 0; i < alerts->count; i++) {
        struct ids_alert *a = &alerts->items[i];
        struct flow *f = flow_table_find(flows, &a->key);      /* 1. same 5-tuple */
        int64_t t = to_usec(&a->ts);

        if (f != NULL &&                                        /* 2. same time window */
            t >= to_usec(&f->first_seen) - TIME_SLACK_US &&
            t <= to_usec(&f->last_seen)  + TIME_SLACK_US) {
            a->next = f->alerts;                                /* 3. link to flow */
            f->alerts = a;
            f->alert_count++;
            matched++;
        }
    }
    return matched;
}

void correlate_print(const struct flow_table *flows, size_t matched, size_t total)
{
    size_t flagged = 0;

    printf("\n=== Flows with IDS alerts ===\n");
    for (size_t i = 0; i < FLOW_BUCKETS; i++) {
        for (const struct flow *f = flows->buckets[i]; f != NULL; f = f->next) {
            if (f->alert_count == 0)
                continue;
            flagged++;
            printf("\n");
            flow_print(f);
            for (const struct ids_alert *a = f->alerts; a != NULL; a = a->next)
                alert_print(a);
        }
    }
    printf("\nMatched %zu of %zu alerts to %zu flows\n", matched, total, flagged);
}
