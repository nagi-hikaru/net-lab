#ifndef IP_H
#define IP_H

#include "net.h"

#pragma pack(1)
typedef struct ip_hdr {
    uint8_t hdr_len : 4;         // 首部长, 4字节为单位
    uint8_t version : 4;         // 版本号
    uint8_t tos;                 // 服务类型
    uint16_t total_len16;        // 总长度
    uint16_t id16;               // 标识符
    uint16_t flags_fragment16;   // 标志与分段
    uint8_t ttl;                 // 存活时间
    uint8_t protocol;            // 上层协议
    uint16_t hdr_checksum16;     // 首部校验和
    uint8_t src_ip[NET_IP_LEN];  // 源IP
    uint8_t dst_ip[NET_IP_LEN];  // 目标IP
} ip_hdr_t;
#pragma pack()

/* 四元组区分数据报，避免不同主机或协议的同 ID 分片混合。 */
typedef struct {
    uint8_t src[NET_IP_LEN];
    uint8_t dst[NET_IP_LEN];
    uint16_t id;  // 主机字节序
    uint8_t protocol;
} reasm_key_t;

typedef struct reasm_frag {
    struct reasm_frag *next;
    uint32_t start;  // 载荷中的字节区间 [start, end)
    uint32_t end;
    int mf;
    uint8_t data[];  // 与结点一同分配，独立保存载荷副本
} reasm_frag_t;

typedef struct reasm_queue {
    reasm_key_t key;
    struct reasm_queue *hash_next;  // 同桶冲突链
    reasm_frag_t *fragments;        // 按偏移排序，区间互不重叠
    uint32_t meat;                  // 已接收的不重复载荷字节数
    uint32_t max_end;               // 已接收分片的最大结束位置
    uint32_t total_len;             // 尾片确定的完整载荷长度
    size_t frag_count;
    int first_in;
    int last_in;
    ip_hdr_t first_header;          // 偏移为 0 的分片首部
    uint64_t last_seen_ms;          // 最近有效分片到达时间
} reasm_queue_t;

#define IP_HDR_LEN_PER_BYTE 4       // ip包头长度单位
#define IP_HDR_OFFSET_PER_BYTE 8    // ip分片偏移长度单位
#define IP_VERSION_4 4              // ipv4
#define IP_MORE_FRAGMENT (1 << 13)  // ip分片mf位

#define IP_MAX_DATA_LEN ETHERNET_MAX_TRANSPORT_UNIT - sizeof(ip_hdr_t)  // ip 载荷最大长度

#define IP_REASM_BUCKETS 64                     // 数据报哈希桶数
#define IP_REASM_TIMEOUT_MS 30000u              // 从最近一次有效分片到达开始计时
#define IP_REASM_POLL_MS 100u                   // 超时扫描间隔
#define IP_REASM_MAX_QUEUES 64                  // 同时重组的数据报上限
#define IP_REASM_MAX_FRAGMENTS 128              // 单个数据报的分片上限
#define IP_REASM_MAX_MEMORY (4u * 1024u * 1024u)  // 重组分配内存总上限

void ip_in(buf_t *buf, uint8_t *src_mac);
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol);
void ip_init();
#endif
