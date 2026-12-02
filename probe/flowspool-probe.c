/*
 * flowspool-probe: track the flows on one interface (or in a capture file),
 * label them with nDPI, and print one JSON snapshot line per interval.
 *
 * The output format is described in SNAPSHOT-FORMAT.md. It opens the
 * interface for capture and reads its packets.
 *
 * Copyright (c) 2026 Farhan Sayed. MIT licence (see LICENSE).
 */

#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#include "ndpi_api.h"

#define PROBE_DEFAULT_VERSION "0.1.0"
#define TABLE_BITS 16
#define TABLE_SIZE (1u << TABLE_BITS)
#define MAX_TCP_DPI_PACKETS 80 /* as ndpiReader does */
#define MAX_UDP_DPI_PACKETS 24 /* as ndpiReader does */
#define MAX_OTHER_DPI_PACKETS 10
#define HARD_DPI_PACKET_LIMIT 255
#define LABEL_LEN 64
#define DOMAIN_LEN 256

/* ------------------------------------------------------------------ */
/* Settings                                                            */

struct settings {
    const char *interface;
    const char *read_file;
    const char *engine_version;
    double interval;
    double tcp_idle;
    double udp_idle;
    double other_idle;
    unsigned long max_flows;
    int lgpl_only;
};

static struct settings cfg = {
    .interface = NULL,
    .read_file = NULL,
    .engine_version = PROBE_DEFAULT_VERSION,
    .interval = 10.0,
    .tcp_idle = 300.0,
    .udp_idle = 120.0,
    .other_idle = 30.0,
    .max_flows = 100000,
    .lgpl_only = 0,
};

/* ------------------------------------------------------------------ */
/* Flows                                                               */

struct flow_key {
    uint8_t proto;     /* IP protocol number */
    uint8_t version;   /* 4 or 6 */
    uint8_t lo[16];    /* lower address (with its port) of the two sides */
    uint8_t hi[16];
    uint16_t lo_port;  /* host byte order */
    uint16_t hi_port;
};

struct flow {
    struct flow *next; /* hash chain */
    struct flow_key key;
    uint64_t id;
    /* Side A sent the first packet seen. */
    uint8_t a_addr[16];
    uint16_t a_port;
    uint8_t b_addr[16];
    uint16_t b_port;
    int client_is_a;
    int client_guessed;
    int saw_beginning;
    uint64_t a_packets, a_bytes, b_packets, b_bytes;
    double start, last;
    int fin_a, fin_b;
    int ended;
    /* Classification */
    struct ndpi_flow_struct *ndpi;
    int dpi_done;
    unsigned dpi_packets;
    char label[LABEL_LEN];
    char domain[DOMAIN_LEN];
};

static struct flow *table[TABLE_SIZE];
static unsigned long flow_count = 0;
static uint64_t next_flow_id = 1;

static struct ndpi_detection_module_struct *ndpi_mod = NULL;
static char labeler[64];

/* Counters for the current interval */
static uint64_t interval_packets = 0;
static uint64_t interval_untracked = 0;
static unsigned int last_drop_total = 0;

static pcap_t *capture = NULL;
static void drop_privileges(void);
static FILE *snapshot_out = NULL; /* private copy of stdout; see main() */
static volatile sig_atomic_t stop_requested = 0;

__attribute__((format(printf, 1, 2), noreturn))
static void fail(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    fputs("flowspool-probe: ", stderr);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
    exit(1);
}

static uint32_t hash_key(const struct flow_key *key)
{
    /* FNV-1a */
    const uint8_t *bytes = (const uint8_t *)key;
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < sizeof(*key); i++) {
        hash ^= bytes[i];
        hash *= 16777619u;
    }
    return hash & (TABLE_SIZE - 1);
}

static int addr_len(uint8_t version)
{
    return version == 4 ? 4 : 16;
}

static void make_key(struct flow_key *key, uint8_t proto, uint8_t version,
                     const uint8_t *src, uint16_t sport, const uint8_t *dst, uint16_t dport)
{
    int len = addr_len(version);
    int order = memcmp(src, dst, (size_t)len);
    memset(key, 0, sizeof(*key));
    key->proto = proto;
    key->version = version;
    if (order < 0 || (order == 0 && sport <= dport)) {
        memcpy(key->lo, src, (size_t)len);
        memcpy(key->hi, dst, (size_t)len);
        key->lo_port = sport;
        key->hi_port = dport;
    } else {
        memcpy(key->lo, dst, (size_t)len);
        memcpy(key->hi, src, (size_t)len);
        key->lo_port = dport;
        key->hi_port = sport;
    }
}

static int well_known(uint16_t port)
{
    return port >= 1 && port <= 1023;
}

static double idle_limit(uint8_t proto)
{
    if (proto == IPPROTO_TCP)
        return cfg.tcp_idle;
    if (proto == IPPROTO_UDP)
        return cfg.udp_idle;
    return cfg.other_idle;
}

static void free_flow(struct flow *flow)
{
    if (flow->ndpi != NULL)
        ndpi_free_flow(flow->ndpi);
    free(flow);
}

/* ------------------------------------------------------------------ */
/* Classification                                                      */

static void copy_label(struct flow *flow, ndpi_protocol proto)
{
    if (proto.proto.master_protocol == NDPI_PROTOCOL_UNKNOWN &&
        proto.proto.app_protocol == NDPI_PROTOCOL_UNKNOWN) {
        return; /* keep whatever we had */
    }
    char buf[LABEL_LEN] = "";
    ndpi_protocol2name(ndpi_mod, proto.proto, buf, sizeof(buf));
    buf[sizeof(buf) - 1] = '\0';
    snprintf(flow->label, sizeof(flow->label), "%s", buf);
}

static void copy_domain(struct flow *flow)
{
    if (flow->ndpi == NULL)
        return;
    const char *name = ndpi_get_flow_name(flow->ndpi);
    /* Copy at most what fits, without relying on nDPI to end the string. */
    if (name != NULL && name[0] != '\0')
        snprintf(flow->domain, sizeof(flow->domain), "%.*s", (int)sizeof(flow->domain) - 1, name);
}

static void finish_classification(struct flow *flow, ndpi_protocol proto, int have_proto)
{
    if (flow->dpi_done || flow->ndpi == NULL)
        return;
    if (!have_proto || proto.state != NDPI_STATE_CLASSIFIED)
        proto = ndpi_detection_giveup(ndpi_mod, flow->ndpi);
    copy_label(flow, proto);
    copy_domain(flow);
    ndpi_free_flow(flow->ndpi);
    flow->ndpi = NULL;
    flow->dpi_done = 1;
}

static void classify_packet(struct flow *flow, const uint8_t *ip, unsigned ip_len,
                            double when, int from_a)
{
    if (flow->dpi_done)
        return;

    struct ndpi_flow_input_info input;
    memset(&input, 0, sizeof(input));
    if (flow->client_guessed) {
        input.in_pkt_dir = NDPI_IN_PKT_DIR_UNKNOWN;
    } else {
        int from_client = (from_a == flow->client_is_a);
        input.in_pkt_dir = from_client ? NDPI_IN_PKT_DIR_C_TO_S : NDPI_IN_PKT_DIR_S_TO_C;
    }
    input.seen_flow_beginning =
        flow->saw_beginning ? NDPI_FLOW_BEGINNING_SEEN : NDPI_FLOW_BEGINNING_UNKNOWN;

    uint64_t when_ms = (uint64_t)(when * 1000.0);
    ndpi_protocol proto = ndpi_detection_process_packet(
        ndpi_mod, flow->ndpi, ip, (unsigned short)(ip_len > 65535 ? 65535 : ip_len), when_ms, &input);
    flow->dpi_packets++;

    copy_label(flow, proto);
    copy_domain(flow);

    unsigned limit = MAX_OTHER_DPI_PACKETS;
    if (flow->key.proto == IPPROTO_TCP)
        limit = MAX_TCP_DPI_PACKETS;
    else if (flow->key.proto == IPPROTO_UDP)
        limit = MAX_UDP_DPI_PACKETS;

    int enough = flow->dpi_packets >= limit && flow->ndpi->state != NDPI_STATE_MONITORING;
    if (flow->dpi_packets >= HARD_DPI_PACKET_LIMIT)
        enough = 1;

    if ((proto.state == NDPI_STATE_CLASSIFIED && flow->ndpi->extra_packets_func == NULL) || enough)
        finish_classification(flow, proto, 1);
}

/* ------------------------------------------------------------------ */
/* Packet handling                                                     */

struct parsed {
    uint8_t version;
    uint8_t proto;
    const uint8_t *ip;     /* start of the IP header */
    unsigned ip_len;       /* captured bytes from the IP header on */
    uint8_t src[16], dst[16];
    uint16_t sport, dport;
    uint8_t tcp_flags;
    int has_ports;
};

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_ACK 0x10

static int parse_transport(struct parsed *p, const uint8_t *l4, unsigned l4_len)
{
    if (p->proto == IPPROTO_TCP) {
        if (l4_len < 14)
            return -1;
        p->sport = (uint16_t)(l4[0] << 8 | l4[1]);
        p->dport = (uint16_t)(l4[2] << 8 | l4[3]);
        p->tcp_flags = l4[13];
        p->has_ports = 1;
    } else if (p->proto == IPPROTO_UDP) {
        if (l4_len < 4)
            return -1;
        p->sport = (uint16_t)(l4[0] << 8 | l4[1]);
        p->dport = (uint16_t)(l4[2] << 8 | l4[3]);
        p->has_ports = 1;
    }
    return 0;
}

static int parse_ipv4(struct parsed *p, const uint8_t *ip, unsigned len)
{
    if (len < 20 || (ip[0] >> 4) != 4)
        return -1;
    unsigned header = (unsigned)(ip[0] & 0x0f) * 4;
    if (header < 20 || header > len)
        return -1;
    p->version = 4;
    p->proto = ip[9];
    memcpy(p->src, ip + 12, 4);
    memcpy(p->dst, ip + 16, 4);
    p->ip = ip;
    p->ip_len = len;
    unsigned fragment_offset = (unsigned)((ip[6] & 0x1f) << 8 | ip[7]);
    if (fragment_offset != 0)
        return -1; /* later fragments carry no ports; they are not tied to a flow */
    return parse_transport(p, ip + header, len - header);
}

static int parse_ipv6(struct parsed *p, const uint8_t *ip, unsigned len)
{
    if (len < 40 || (ip[0] >> 4) != 6)
        return -1;
    p->version = 6;
    memcpy(p->src, ip + 8, 16);
    memcpy(p->dst, ip + 24, 16);
    p->ip = ip;
    p->ip_len = len;
    uint8_t next = ip[6];
    unsigned offset = 40;
    /* Skip extension headers. */
    for (int i = 0; i < 8; i++) {
        if (next == 0 || next == 43 || next == 60) {
            if (offset + 8 > len)
                return -1;
            uint8_t following = ip[offset];
            offset += 8u + (unsigned)ip[offset + 1] * 8u;
            next = following;
        } else if (next == 44) { /* fragment */
            if (offset + 8 > len)
                return -1;
            unsigned fragment_offset = (unsigned)(ip[offset + 2] << 8 | ip[offset + 3]) >> 3;
            uint8_t following = ip[offset];
            offset += 8;
            next = following;
            if (fragment_offset != 0)
                return -1;
        } else if (next == 51) { /* authentication header */
            if (offset + 8 > len)
                return -1;
            uint8_t following = ip[offset];
            offset += ((unsigned)ip[offset + 1] + 2u) * 4u;
            next = following;
        } else {
            break;
        }
        if (offset > len)
            return -1;
    }
    if (next == 0 || next == 43 || next == 60 || next == 44 || next == 51)
        return -1; /* more extension headers than we follow: not tied to a flow */
    p->proto = next;
    return parse_transport(p, ip + offset, len - offset);
}

static int find_ip(int datalink, const uint8_t *frame, unsigned caplen, struct parsed *p)
{
    unsigned offset = 0;
    unsigned ethertype = 0;

    switch (datalink) {
    case DLT_EN10MB:
        if (caplen < 14)
            return -1;
        ethertype = (unsigned)(frame[12] << 8 | frame[13]);
        offset = 14;
        while ((ethertype == 0x8100 || ethertype == 0x88a8) && caplen >= offset + 4) {
            ethertype = (unsigned)(frame[offset + 2] << 8 | frame[offset + 3]);
            offset += 4;
        }
        break;
    case DLT_LINUX_SLL:
        if (caplen < 16)
            return -1;
        ethertype = (unsigned)(frame[14] << 8 | frame[15]);
        offset = 16;
        break;
#ifdef DLT_LINUX_SLL2
    case DLT_LINUX_SLL2:
        if (caplen < 20)
            return -1;
        ethertype = (unsigned)(frame[0] << 8 | frame[1]);
        offset = 20;
        break;
#endif
    case DLT_RAW:
#ifdef DLT_IPV4
    case DLT_IPV4:
    case DLT_IPV6:
#endif
        if (caplen < 1)
            return -1;
        ethertype = (frame[0] >> 4) == 6 ? 0x86dd : 0x0800;
        break;
    case DLT_NULL:
    case DLT_LOOP:
        if (caplen < 5)
            return -1;
        offset = 4;
        ethertype = (frame[4] >> 4) == 6 ? 0x86dd : 0x0800;
        break;
    default:
        return -1;
    }

    if (offset >= caplen)
        return -1;
    if (ethertype == 0x0800)
        return parse_ipv4(p, frame + offset, caplen - offset);
    if (ethertype == 0x86dd)
        return parse_ipv6(p, frame + offset, caplen - offset);
    return -1;
}

static struct flow *find_flow(const struct flow_key *key, uint32_t *bucket_out)
{
    uint32_t bucket = hash_key(key);
    *bucket_out = bucket;
    for (struct flow *flow = table[bucket]; flow != NULL; flow = flow->next) {
        if (memcmp(&flow->key, key, sizeof(*key)) == 0)
            return flow;
    }
    return NULL;
}

static struct flow *new_flow(const struct flow_key *key, uint32_t bucket, const struct parsed *p,
                             double when)
{
    struct flow *flow = calloc(1, sizeof(*flow));
    if (flow == NULL)
        return NULL;
    flow->ndpi = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow->ndpi == NULL) {
        free(flow);
        return NULL;
    }
    memset(flow->ndpi, 0, SIZEOF_FLOW_STRUCT);

    flow->key = *key;
    flow->id = next_flow_id++;
    int len = addr_len(p->version);
    memcpy(flow->a_addr, p->src, (size_t)len);
    memcpy(flow->b_addr, p->dst, (size_t)len);
    flow->a_port = p->sport;
    flow->b_port = p->dport;
    flow->start = when;
    flow->last = when;

    /* Who is the client? See "Client and server" in SNAPSHOT-FORMAT.md. */
    if (p->proto == IPPROTO_TCP && (p->tcp_flags & TCP_SYN)) {
        flow->saw_beginning = 1;
        flow->client_is_a = !(p->tcp_flags & TCP_ACK); /* SYN from A, or SYN-ACK from B */
        flow->client_guessed = 0;
    } else {
        flow->client_is_a = 1;
        if (well_known(p->sport) && !well_known(p->dport))
            flow->client_is_a = 0;
        flow->client_guessed = (p->proto == IPPROTO_TCP) || !flow->client_is_a;
    }

    flow->next = table[bucket];
    table[bucket] = flow;
    flow_count++;
    return flow;
}

static void handle_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *frame)
{
    int datalink = *(int *)user;
    double when = (double)header->ts.tv_sec + (double)header->ts.tv_usec / 1e6;
    struct parsed p;
    memset(&p, 0, sizeof(p));

    interval_packets++;
    if (find_ip(datalink, frame, header->caplen, &p) != 0)
        return;

    struct flow_key key;
    make_key(&key, p.proto, p.version, p.src, p.sport, p.dst, p.dport);
    uint32_t bucket;
    struct flow *flow = find_flow(&key, &bucket);
    if (flow == NULL) {
        if (flow_count >= cfg.max_flows) {
            interval_untracked++;
            return;
        }
        flow = new_flow(&key, bucket, &p, when);
        if (flow == NULL) {
            interval_untracked++;
            return;
        }
    }

    int len = addr_len(p.version);
    int from_a = memcmp(p.src, flow->a_addr, (size_t)len) == 0 && p.sport == flow->a_port;
    if (from_a) {
        flow->a_packets++;
        flow->a_bytes += header->len;
    } else {
        flow->b_packets++;
        flow->b_bytes += header->len;
    }
    if (when > flow->last)
        flow->last = when;

    if (p.proto == IPPROTO_TCP) {
        if (p.tcp_flags & TCP_RST)
            flow->ended = 1;
        if (p.tcp_flags & TCP_FIN) {
            if (from_a)
                flow->fin_a = 1;
            else
                flow->fin_b = 1;
            if (flow->fin_a && flow->fin_b)
                flow->ended = 1;
        }
    }

    classify_packet(flow, p.ip, p.ip_len, when, from_a);
}

/* ------------------------------------------------------------------ */
/* Output                                                              */

struct buffer {
    char *data;
    size_t len, cap;
};

static void buf_grow(struct buffer *b, size_t extra)
{
    if (b->len + extra + 1 <= b->cap)
        return;
    size_t cap = b->cap ? b->cap : 65536;
    while (cap < b->len + extra + 1)
        cap *= 2;
    char *data = realloc(b->data, cap);
    if (data == NULL)
        fail("out of memory");
    b->data = data;
    b->cap = cap;
}

static void buf_add(struct buffer *b, const char *text, size_t len)
{
    buf_grow(b, len);
    memcpy(b->data + b->len, text, len);
    b->len += len;
    b->data[b->len] = '\0';
}

#define BUF_LIT(b, text) buf_add((b), (text), sizeof(text) - 1)

__attribute__((format(printf, 2, 3)))
static void buf_printf(struct buffer *b, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    va_list copy;
    va_copy(copy, args);
    int needed = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (needed < 0)
        fail("formatting failed");
    buf_grow(b, (size_t)needed);
    vsnprintf(b->data + b->len, (size_t)needed + 1, format, args);
    b->len += (size_t)needed;
    va_end(args);
}

/* Length of a valid UTF-8 sequence starting at s, or 0 if invalid. */
static size_t utf8_sequence(const unsigned char *s, size_t left)
{
    unsigned char c = s[0];
    size_t n;
    uint32_t cp;
    if (c < 0x80)
        return 1;
    if (c >= 0xc2 && c <= 0xdf) {
        n = 2;
        cp = c & 0x1f;
    } else if (c >= 0xe0 && c <= 0xef) {
        n = 3;
        cp = c & 0x0f;
    } else if (c >= 0xf0 && c <= 0xf4) {
        n = 4;
        cp = c & 0x07;
    } else {
        return 0;
    }
    if (left < n)
        return 0;
    for (size_t i = 1; i < n; i++) {
        if ((s[i] & 0xc0) != 0x80)
            return 0;
        cp = (cp << 6) | (s[i] & 0x3f);
    }
    if ((n == 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) ||
        (n == 4 && (cp < 0x10000 || cp > 0x10ffff)))
        return 0;
    return n;
}

/* Append a JSON string. Invalid UTF-8 bytes become U+FFFD. */
static void buf_json_string(struct buffer *b, const char *text)
{
    const unsigned char *s = (const unsigned char *)text;
    size_t left = strlen(text);
    BUF_LIT(b, "\"");
    while (left > 0) {
        unsigned char c = *s;
        if (c == '"' || c == '\\') {
            char esc[2] = {'\\', (char)c};
            buf_add(b, esc, 2);
            s++, left--;
        } else if (c < 0x20 || c == 0x7f) {
            buf_printf(b, "\\u%04x", c);
            s++, left--;
        } else {
            size_t n = utf8_sequence(s, left);
            if (n == 0) {
                BUF_LIT(b, "\\ufffd");
                s++, left--;
            } else {
                buf_add(b, (const char *)s, n);
                s += n, left -= n;
            }
        }
    }
    BUF_LIT(b, "\"");
}

static void format_address(const uint8_t *addr, uint8_t version, char *out, size_t out_len)
{
    if (inet_ntop(version == 4 ? AF_INET : AF_INET6, addr, out, (socklen_t)out_len) == NULL)
        snprintf(out, out_len, "?");
}

static void transport_name(uint8_t proto, char *out, size_t out_len)
{
    switch (proto) {
    case IPPROTO_TCP:
        snprintf(out, out_len, "tcp");
        break;
    case IPPROTO_UDP:
        snprintf(out, out_len, "udp");
        break;
    case IPPROTO_ICMP:
        snprintf(out, out_len, "icmp");
        break;
    case IPPROTO_ICMPV6:
        snprintf(out, out_len, "icmpv6");
        break;
    default:
        snprintf(out, out_len, "ip:%u", proto);
    }
}

static void add_endpoint(struct buffer *b, const char *name, const uint8_t *addr, uint8_t version,
                         uint16_t port)
{
    char text[INET6_ADDRSTRLEN];
    format_address(addr, version, text, sizeof(text));
    buf_printf(b, "\"%s\":{\"ip\":\"%s\",\"port\":%u}", name, text, (unsigned)port);
}

static void add_flow(struct buffer *b, const struct flow *flow, double now)
{
    const uint8_t *c_addr = flow->client_is_a ? flow->a_addr : flow->b_addr;
    const uint8_t *s_addr = flow->client_is_a ? flow->b_addr : flow->a_addr;
    uint16_t c_port = flow->client_is_a ? flow->a_port : flow->b_port;
    uint16_t s_port = flow->client_is_a ? flow->b_port : flow->a_port;
    uint64_t up_bytes = flow->client_is_a ? flow->a_bytes : flow->b_bytes;
    uint64_t down_bytes = flow->client_is_a ? flow->b_bytes : flow->a_bytes;
    uint64_t up_packets = flow->client_is_a ? flow->a_packets : flow->b_packets;
    uint64_t down_packets = flow->client_is_a ? flow->b_packets : flow->a_packets;
    char transport[16];
    transport_name(flow->key.proto, transport, sizeof(transport));
    double age = now - flow->start;
    if (age < 0)
        age = 0;

    buf_printf(b, "{\"id\":\"%llu\",\"start\":%.3f,\"age\":%.3f,\"transport\":\"%s\",",
               (unsigned long long)flow->id, flow->start, age, transport);
    add_endpoint(b, "client", c_addr, flow->key.version, c_port);
    BUF_LIT(b, ",");
    add_endpoint(b, "server", s_addr, flow->key.version, s_port);
    BUF_LIT(b, ",\"app\":");
    buf_json_string(b, flow->label);
    BUF_LIT(b, ",\"domain\":");
    buf_json_string(b, flow->domain);
    buf_printf(b,
               ",\"bytes_up\":%llu,\"bytes_down\":%llu,\"ended\":%s,"
               "\"packets_up\":%llu,\"packets_down\":%llu,\"last\":%.3f,\"client_guessed\":%s}",
               (unsigned long long)up_bytes, (unsigned long long)down_bytes,
               flow->ended ? "true" : "false", (unsigned long long)up_packets,
               (unsigned long long)down_packets, flow->last,
               flow->client_guessed ? "true" : "false");
}

static void emit_snapshot(double now)
{
    static struct buffer b;
    b.len = 0;

    /* Mark idle flows as ended. */
    for (uint32_t i = 0; i < TABLE_SIZE; i++) {
        for (struct flow *flow = table[i]; flow != NULL; flow = flow->next) {
            if (!flow->ended && now - flow->last > idle_limit(flow->key.proto))
                flow->ended = 1;
            if (flow->ended) {
                ndpi_protocol none;
                memset(&none, 0, sizeof(none));
                finish_classification(flow, none, 0);
            }
        }
    }

    unsigned int dropped = 0;
    if (cfg.interface != NULL && capture != NULL) {
        struct pcap_stat stats;
        if (pcap_stats(capture, &stats) == 0) {
            dropped = stats.ps_drop - last_drop_total;
            last_drop_total = stats.ps_drop;
        }
    }

    BUF_LIT(&b, "{\"format\":\"flowsnap\",\"version\":1,");
    buf_printf(&b, "\"time\":%.3f,\"interval\":%.3f,", now, cfg.interval);
    BUF_LIT(&b, "\"source\":{\"engine\":\"flowspool\",\"engine_version\":");
    buf_json_string(&b, cfg.engine_version);
    BUF_LIT(&b, ",\"labeler\":");
    buf_json_string(&b, labeler);
    BUF_LIT(&b, ",\"bytes\":\"frame\"");
    if (cfg.interface != NULL) {
        BUF_LIT(&b, ",\"interface\":");
        buf_json_string(&b, cfg.interface);
    }
    buf_printf(&b, "},\"stats\":{\"flows\":%lu,\"packets\":%llu,\"dropped\":%u,\"untracked\":%llu},",
               flow_count, (unsigned long long)interval_packets, dropped,
               (unsigned long long)interval_untracked);
    BUF_LIT(&b, "\"flows\":[");

    int first = 1;
    for (uint32_t i = 0; i < TABLE_SIZE; i++) {
        for (struct flow *flow = table[i]; flow != NULL; flow = flow->next) {
            if (!first)
                BUF_LIT(&b, ",");
            add_flow(&b, flow, now);
            first = 0;
        }
    }
    BUF_LIT(&b, "]}\n");

    if (fwrite(b.data, 1, b.len, snapshot_out) != b.len || fflush(snapshot_out) != 0) {
        /* The reader went away. */
        exit(errno == EPIPE ? 0 : 1);
    }

    /* Drop flows that were reported as ended. */
    for (uint32_t i = 0; i < TABLE_SIZE; i++) {
        struct flow **link = &table[i];
        while (*link != NULL) {
            struct flow *flow = *link;
            if (flow->ended) {
                *link = flow->next;
                free_flow(flow);
                flow_count--;
            } else {
                link = &flow->next;
            }
        }
    }
    interval_packets = 0;
    interval_untracked = 0;
}

/* ------------------------------------------------------------------ */
/* Main loops                                                          */

static double next_boundary(double t)
{
    return (floor(t / cfg.interval) + 1.0) * cfg.interval;
}

static double now_seconds(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

/* Offline: the snapshot clock follows packet times, so output is repeatable. */
struct offline_state {
    int datalink;
    int started;
    double deadline;
};

static void offline_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *frame)
{
    struct offline_state *state = (struct offline_state *)user;
    double when = (double)header->ts.tv_sec + (double)header->ts.tv_usec / 1e6;
    if (!state->started) {
        state->deadline = next_boundary(when);
        state->started = 1;
    }
    while (when >= state->deadline) {
        emit_snapshot(state->deadline);
        state->deadline += cfg.interval;
        /* Nothing left to report: skip the idle gap instead of printing
         * empty snapshots for it. */
        if (flow_count == 0 && when >= state->deadline)
            state->deadline = next_boundary(when);
    }
    handle_packet((u_char *)&state->datalink, header, frame);
}

static void run_offline(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    capture = pcap_open_offline(cfg.read_file, errbuf);
    if (capture == NULL)
        fail("cannot read %s: %s", cfg.read_file, errbuf);
    struct offline_state state = {.datalink = pcap_datalink(capture)};
    int result = pcap_loop(capture, -1, offline_packet, (u_char *)&state);
    char error[PCAP_ERRBUF_SIZE] = "";
    if (result == -1) /* for example a file that ends partway through a packet */
        snprintf(error, sizeof(error), "%s", pcap_geterr(capture));
    if (state.started) {
        /* End of file: give every unfinished classification nDPI's best guess,
         * as ndpiReader does, so the last snapshot matches its labels. */
        ndpi_protocol none;
        memset(&none, 0, sizeof(none));
        for (uint32_t i = 0; i < TABLE_SIZE; i++)
            for (struct flow *flow = table[i]; flow != NULL; flow = flow->next)
                finish_classification(flow, none, 0);
        emit_snapshot(state.deadline);
    }
    pcap_close(capture);
    /* What was read is reported above; the error still makes the exit status 1. */
    if (error[0] != '\0')
        fail("error reading %s: %s", cfg.read_file, error);
}

static void on_signal(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static void run_live(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    capture = pcap_create(cfg.interface, errbuf);
    if (capture == NULL)
        fail("cannot open %s: %s", cfg.interface, errbuf);
    pcap_set_snaplen(capture, 65535);
    pcap_set_promisc(capture, 1);
    pcap_set_timeout(capture, 100);
    pcap_set_buffer_size(capture, 4 * 1024 * 1024);
    int status = pcap_activate(capture);
    if (status < 0)
        fail("cannot capture on %s: %s", cfg.interface, pcap_geterr(capture));
    if (status > 0)
        fprintf(stderr, "flowspool-probe: warning: %s\n", pcap_geterr(capture));
    drop_privileges();
    if (pcap_setnonblock(capture, 1, errbuf) != 0)
        fail("cannot set non-blocking mode: %s", errbuf);
    int fd = pcap_get_selectable_fd(capture);
    if (fd < 0)
        fail("this system cannot wait on the capture");

    int datalink = pcap_datalink(capture);
    double deadline = next_boundary(now_seconds());

    while (!stop_requested) {
        double now = now_seconds();
        if (now >= deadline) {
            emit_snapshot(deadline);
            deadline += cfg.interval;
            if (deadline <= now) /* fell behind, e.g. after a suspend */
                deadline = next_boundary(now);
            continue;
        }
        double wait = deadline - now;
        if (wait > 0.2)
            wait = 0.2;
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(fd, &readable);
        struct timeval timeout = {.tv_sec = 0, .tv_usec = (suseconds_t)(wait * 1e6)};
        int ready = select(fd + 1, &readable, NULL, NULL, &timeout);
        if (ready < 0 && errno != EINTR)
            fail("waiting for packets failed: %s", strerror(errno));
        for (int round = 0; round < 64; round++) {
            int got = pcap_dispatch(capture, -1, handle_packet, (u_char *)&datalink);
            if (got < 0)
                fail("capture failed: %s", pcap_geterr(capture));
            if (got == 0)
                break;
        }
    }
    pcap_close(capture);
}

/* Once the capture is open its socket keeps working without privileges, so
 * give up every capability before parsing a single packet (Linux). */
static void drop_privileges(void)
{
#ifdef __linux__
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3, .pid = 0};
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));
    if (syscall(SYS_capset, &header, data) != 0)
        fail("cannot drop capabilities: %s", strerror(errno));
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        fail("cannot set no-new-privileges: %s", strerror(errno));
#endif
}

/* ------------------------------------------------------------------ */
/* Start-up                                                            */

static void setup_ndpi(void)
{
    enum ndpi_license_type license =
        cfg.lgpl_only ? NDPI_LICENSE_FOR_PROFIT_LGPL : NDPI_LICENSE_NOT_FOR_PROFIT_LGPL;
    ndpi_mod = ndpi_init_detection_module(NULL, license);
    if (ndpi_mod == NULL)
        fail("nDPI failed to start");

    /* Optional heuristics, off by default in nDPI 6.0 and documented as giving
     * some false positives: keep them off even if a later release changes the
     * default (see DECISIONS.md). */
    static const char *const off[][3] = {
        {NULL, "fully_encrypted_heuristic", "0"},
        {"tls", "dpi.heuristics", "0"},
        {"openvpn", "dpi.heuristics", "0"},
    };
    for (size_t i = 0; i < sizeof(off) / sizeof(off[0]); i++) {
        if (ndpi_set_config(ndpi_mod, off[i][0], off[i][1], off[i][2]) != NDPI_CFG_OK)
            fail("nDPI rejected setting %s%s%s", off[i][0] ? off[i][0] : "",
                 off[i][0] ? "." : "", off[i][1]);
    }
    if (ndpi_finalize_initialization(ndpi_mod) != 0)
        fail("nDPI failed to finish starting");
    snprintf(labeler, sizeof(labeler), "nDPI %s", ndpi_revision());
}

static void usage(FILE *out)
{
    fputs("usage: flowspool-probe (-i INTERFACE | -r FILE) [options]\n"
          "\n"
          "Print one JSON snapshot of the flows seen per interval (see SNAPSHOT-FORMAT.md).\n"
          "\n"
          "  -i INTERFACE   capture live on INTERFACE\n"
          "  -r FILE        read a capture file; the snapshot clock follows packet times\n"
          "  -n SECONDS     snapshot interval (default 10)\n"
          "  -t SECONDS     TCP idle timeout (default 300)\n"
          "  -u SECONDS     UDP idle timeout (default 120)\n"
          "  -o SECONDS     idle timeout for other protocols (default 30)\n"
          "  -m COUNT       most flows to track (default 100000)\n"
          "  -L LICENCE     nDPI components: not-for-profit (default) or lgpl\n"
          "  -E VERSION     engine version to report (default " PROBE_DEFAULT_VERSION ")\n"
          "  -V             print versions and exit\n"
          "  -h             this help\n",
          out);
}

static double parse_seconds(const char *text, const char *what)
{
    char *end = NULL;
    double value = strtod(text, &end);
    if (end == text || *end != '\0' || !(value > 0) || value > 86400.0 * 365)
        fail("%s must be a number of seconds above 0, not '%s'", what, text);
    return value;
}

int main(int argc, char **argv)
{
    int show_version = 0;
    int opt;
    while ((opt = getopt(argc, argv, "i:r:n:t:u:o:m:L:E:Vh")) != -1) {
        switch (opt) {
        case 'i':
            cfg.interface = optarg;
            break;
        case 'r':
            cfg.read_file = optarg;
            break;
        case 'n':
            cfg.interval = parse_seconds(optarg, "the interval");
            break;
        case 't':
            cfg.tcp_idle = parse_seconds(optarg, "the TCP idle timeout");
            break;
        case 'u':
            cfg.udp_idle = parse_seconds(optarg, "the UDP idle timeout");
            break;
        case 'o':
            cfg.other_idle = parse_seconds(optarg, "the idle timeout");
            break;
        case 'm': {
            char *end = NULL;
            unsigned long value = strtoul(optarg, &end, 10);
            if (end == optarg || *end != '\0' || value == 0)
                fail("the flow limit must be a whole number above 0, not '%s'", optarg);
            cfg.max_flows = value;
            break;
        }
        case 'L':
            if (strcmp(optarg, "lgpl") == 0)
                cfg.lgpl_only = 1;
            else if (strcmp(optarg, "not-for-profit") == 0)
                cfg.lgpl_only = 0;
            else
                fail("-L must be 'lgpl' or 'not-for-profit', not '%s'", optarg);
            break;
        case 'E':
            cfg.engine_version = optarg;
            break;
        case 'V':
            show_version = 1;
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return 2;
        }
    }
    if (optind != argc) {
        usage(stderr);
        return 2;
    }

    if (show_version) {
        printf("flowspool-probe %s\nnDPI %s\n%s\n", cfg.engine_version, ndpi_revision(),
               pcap_lib_version());
        return 0;
    }
    if ((cfg.interface == NULL) == (cfg.read_file == NULL)) {
        fputs("flowspool-probe: give exactly one of -i INTERFACE or -r FILE\n", stderr);
        usage(stderr);
        return 2;
    }

    /* Snapshots go to a private copy of stdout; anything else written to
     * stdout (nDPI prints some start-up messages there) goes to stderr, so the
     * snapshot stream only ever contains snapshot lines. */
    int out_fd = dup(STDOUT_FILENO);
    if (out_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
        fail("cannot set up output: %s", strerror(errno));
    snapshot_out = fdopen(out_fd, "w");
    if (snapshot_out == NULL)
        fail("cannot set up output: %s", strerror(errno));

    signal(SIGPIPE, SIG_IGN);
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);

    setup_ndpi();
    if (cfg.read_file != NULL)
        run_offline();
    else
        run_live();

    ndpi_exit_detection_module(ndpi_mod);
    return 0;
}
