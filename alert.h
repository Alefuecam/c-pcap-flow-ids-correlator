/* alert.h — Loads Suricata IDS alerts from an eve.json file. */
#ifndef ALERT_H
#define ALERT_H

#include "flow.h"           /* struct flow_key */

/* One Suricata alert. */
struct ids_alert {
    struct flow_key key;            /* 5-tuple; ports are 0 for ICMP */
    struct timeval ts;              /* alert time (UTC, like pcap timestamps) */
    uint32_t sid;                   /* rule ID */
    char signature[128];            /* rule message */
    struct ids_alert *next;         /* next alert on the same flow */
};

/* Growable array of alerts. */
struct alert_list {
    struct ids_alert *items;
    size_t count, cap;
};

int  alert_list_load(struct alert_list *list, const char *path);   /* 0 or -1 */
void alert_print(const struct ids_alert *a);
void alert_list_free(struct alert_list *list);

#endif
