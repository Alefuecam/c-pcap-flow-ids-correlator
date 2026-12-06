/* alert.c — Parses eve.json (one JSON object per line) into ids_alert structs. */
#define _GNU_SOURCE         /* strptime, timegm */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>      /* inet_pton, inet_ntop */
#include <json-c/json.h>
#include "alert.h"

/* Returns the string value of key, or NULL if missing/null. */
static const char *get_str(struct json_object *obj, const char *key)
{
    struct json_object *v;
    return json_object_object_get_ex(obj, key, &v) ? json_object_get_string(v) : NULL;
}

/* Returns the integer value of key, or 0 if missing/null (e.g. ICMP ports). */
static int get_int(struct json_object *obj, const char *key)
{
    struct json_object *v;
    return json_object_object_get_ex(obj, key, &v) ? json_object_get_int(v) : 0;
}

/* Maps "TCP"/"UDP"/"ICMP" to IP protocol numbers. */
static uint8_t proto_from_name(const char *s)
{
    if (s == NULL)               return 0;
    if (strcmp(s, "TCP") == 0)   return IPPROTO_TCP;
    if (strcmp(s, "UDP") == 0)   return IPPROTO_UDP;
    if (strcmp(s, "ICMP") == 0)  return IPPROTO_ICMP;
    return 0;
}

/* Converts "2026-12-05T18:04:58.113511-0600" to UTC seconds + microseconds. */
static int parse_timestamp(const char *s, struct timeval *tv)
{
    struct tm tm = {0};
    long usec;
    int off;                                    /* e.g. -0600 -> -600 */

    const char *p = strptime(s, "%Y-%m-%dT%H:%M:%S", &tm);
    if (p == NULL || sscanf(p, ".%6ld%5d", &usec, &off) != 2)
        return -1;

    tv->tv_sec  = timegm(&tm) - ((off / 100) * 3600 + (off % 100) * 60);
    tv->tv_usec = usec;
    return 0;
}

/* Fills *a from one eve.json line. Returns 0 only for a usable IPv4 alert. */
static int parse_alert(const char *line, struct ids_alert *a)
{
    memset(a, 0, sizeof *a);                    /* clear all fields, next = NULL */
    struct json_object *root = json_tokener_parse(line);
    if (root == NULL)
        return -1;

    struct json_object *alert;
    const char *type = get_str(root, "event_type");
    const char *src  = get_str(root, "src_ip");
    const char *dst  = get_str(root, "dest_ip");
    const char *ts   = get_str(root, "timestamp");
    int rc = -1;

    if (type && strcmp(type, "alert") == 0 && src && dst && ts &&
        inet_pton(AF_INET, src, &a->key.src_ip) == 1 &&     /* skips IPv6 */
        inet_pton(AF_INET, dst, &a->key.dst_ip) == 1 &&
        parse_timestamp(ts, &a->ts) == 0 &&
        json_object_object_get_ex(root, "alert", &alert)) {

        a->key.src_port = get_int(root, "src_port");
        a->key.dst_port = get_int(root, "dest_port");
        a->key.protocol = proto_from_name(get_str(root, "proto"));
        a->sid = get_int(alert, "signature_id");

        const char *sig = get_str(alert, "signature");
        snprintf(a->signature, sizeof a->signature, "%s", sig ? sig : "?");
        rc = 0;
    }

    json_object_put(root);      /* frees the parsed JSON (strings included) */
    return rc;
}

int alert_list_load(struct alert_list *list, const char *path)
{
    memset(list, 0, sizeof *list);              /* safe to free even on error */

    FILE *fp = fopen(path, "r");
    if (fp == NULL)
        return -1;

    char *line = NULL;
    size_t len = 0;
    struct ids_alert a;
    int rc = 0;

    while (getline(&line, &len, fp) != -1) {
        if (parse_alert(line, &a) != 0)
            continue;                           /* not an alert: skip */

        if (list->count == list->cap) {         /* full: double the capacity */
            size_t cap = list->cap ? list->cap * 2 : 16;
            struct ids_alert *p = realloc(list->items, cap * sizeof *p);
            if (p == NULL) { rc = -1; break; }
            list->items = p;
            list->cap = cap;
        }
        list->items[list->count++] = a;
    }

    free(line);
    fclose(fp);
    return rc;
}

/* Prints one alert (indented): local time, rule ID, message. */
void alert_print(const struct ids_alert *a)
{
    char when[16];
    time_t t = a->ts.tv_sec;
    struct tm tm;

    strftime(when, sizeof when, "%H:%M:%S", localtime_r(&t, &tm));
    printf("    %s.%06ld  sid=%-8u %s\n", when, (long)a->ts.tv_usec, a->sid, a->signature);
}

void alert_list_free(struct alert_list *list)
{
    free(list->items);
    memset(list, 0, sizeof *list);
}
