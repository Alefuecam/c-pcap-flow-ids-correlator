/* correlate.h — Links IDS alerts to the network flows they belong to. */
#ifndef CORRELATE_H
#define CORRELATE_H

#include "flow.h"
#include "alert.h"

/* Links each alert to its flow. Returns the number of matched alerts. */
size_t correlate(struct flow_table *flows, struct alert_list *alerts);

/* Prints every flow that has alerts, with its alerts underneath. */
void correlate_print(const struct flow_table *flows, size_t matched, size_t total);

#endif
