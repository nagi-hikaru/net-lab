#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"
#include "utils.h"

#include <stdlib.h>

static reasm_queue_t *reasm_buckets[IP_REASM_BUCKETS];
static size_t reasm_queue_count;
static size_t reasm_memory;
static uint64_t reasm_last_poll_ms;

static void *ip_reasm_alloc(size_t size) {
    /* 管理队列、分片和临时完整报文共用内存额度 */
    if (size > IP_REASM_MAX_MEMORY - reasm_memory)
        return NULL;
    void *ptr = malloc(size);
    if (ptr)
        reasm_memory += size;
    return ptr;
}

static void ip_reasm_free_fragments(reasm_frag_t *frag) {
    while (frag) {
        /* 先保存后继，避免释放后继续访问结点。 */
        reasm_frag_t *next = frag->next;
        reasm_memory -= sizeof(*frag) + frag->end - frag->start;
        free(frag);
        frag = next;
    }
}

/* link 指向桶头或前驱的 hash_next，统一处理摘链。 */
static void ip_reasm_destroy(reasm_queue_t **link) {
    reasm_queue_t *q = *link;
    *link = q->hash_next;
    ip_reasm_free_fragments(q->fragments);
    reasm_memory -= sizeof(*q);
    reasm_queue_count--;
    free(q);
}

static void ip_reasm_expire(void) {
    uint64_t now_ms = now() / 1000;
    for (size_t i = 0; i < IP_REASM_BUCKETS; i++) {
        reasm_queue_t **link = &reasm_buckets[i];
        while (*link) {
            /* 删除后 link 已指向后继，不再额外前移。 */
            if (now_ms - (*link)->last_seen_ms >= IP_REASM_TIMEOUT_MS)
                ip_reasm_destroy(link);
            else
                link = &(*link)->hash_next;
        }
    }
    reasm_last_poll_ms = now_ms;
}

static size_t ip_reasm_hash(const reasm_key_t *key) {
    /* FNV-1a 哈希函数 */
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < NET_IP_LEN; i++)
        hash = (hash ^ key->src[i]) * 16777619u;
    for (size_t i = 0; i < NET_IP_LEN; i++)
        hash = (hash ^ key->dst[i]) * 16777619u;
    hash = (hash ^ (key->id >> 8)) * 16777619u;
    hash = (hash ^ (key->id & 0xff)) * 16777619u;
    hash = (hash ^ key->protocol) * 16777619u;
    return hash % IP_REASM_BUCKETS;
}

static int ip_reasm_key_equal(const reasm_key_t *a, const reasm_key_t *b) {
    return a->id == b->id && a->protocol == b->protocol &&
           !memcmp(a->src, b->src, NET_IP_LEN) && !memcmp(a->dst, b->dst, NET_IP_LEN);
}

/* 普通包与重组包共用交付路径，入口均保留完整 IP 首部。 */
static void ip_deliver(buf_t *buf, uint8_t *src_ip) {
    const ip_hdr_t *header = (const ip_hdr_t *)buf->data;
    buf_remove_header(buf, sizeof(ip_hdr_t));
    if (net_in(buf, header->protocol, src_ip) != 0) {
        if (buf_add_header(buf, sizeof(ip_hdr_t)) == 0)
            icmp_unreachable(buf, src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
}

// 组装分片
static void ip_reasm_deliver(reasm_queue_t **link) {
    reasm_queue_t *q = *link;
    buf_t *out = ip_reasm_alloc(sizeof(*out));
    if (!out) {
        ip_reasm_destroy(link);
        return;
    }
    if (buf_init(out, sizeof(ip_hdr_t) + q->total_len) != 0) {
        reasm_memory -= sizeof(*out);
        free(out);
        ip_reasm_destroy(link);
        return;
    }

    memcpy(out->data, &q->first_header, sizeof(ip_hdr_t));
    // 沿有序链表按原偏移还原载荷，再更新首部
    for (reasm_frag_t *frag = q->fragments; frag; frag = frag->next) {
        memcpy(out->data + sizeof(ip_hdr_t) + frag->start, frag->data, frag->end - frag->start);
    }
    ip_hdr_t *header = (ip_hdr_t *)out->data;
    header->total_len16 = swap16(out->len);
    header->flags_fragment16 = 0;
    header->hdr_checksum16 = 0;
    header->hdr_checksum16 = checksum16((uint16_t *)header, sizeof(ip_hdr_t));

    ip_reasm_destroy(link);
    ip_deliver(out, header->src_ip);
    reasm_memory -= sizeof(*out);
    free(out);
}

static void ip_reasm_in(buf_t *buf, uint32_t start, int mf) {
    const ip_hdr_t *header = (const ip_hdr_t *)buf->data;
    uint32_t len = buf->len - sizeof(ip_hdr_t);
    uint32_t end = start + len;
    // 非尾片按 8 字节对齐，重组后的 IP 总长不能超过 65535
    if (!len || (mf && len % IP_HDR_OFFSET_PER_BYTE) || end > UINT16_MAX - sizeof(ip_hdr_t))
        return;

    // 有效分片到达时触发清理
    uint64_t now_ms = now() / 1000;
    if (now_ms - reasm_last_poll_ms >= IP_REASM_POLL_MS)
        ip_reasm_expire();

    reasm_key_t key;
    memcpy(key.src, header->src_ip, NET_IP_LEN);
    memcpy(key.dst, header->dst_ip, NET_IP_LEN);
    key.id = swap16(header->id16);
    key.protocol = header->protocol;

    // 定位哈希桶以及分片组
    reasm_queue_t **link = &reasm_buckets[ip_reasm_hash(&key)];
    while (*link && !ip_reasm_key_equal(&(*link)->key, &key))
        link = &(*link)->hash_next;

    // 没找到新建分片组
    if (!*link) {
        if (reasm_queue_count >= IP_REASM_MAX_QUEUES)
            return;
        reasm_queue_t *fresh = ip_reasm_alloc(sizeof(*fresh));
        if (!fresh)
            return;
        memset(fresh, 0, sizeof(*fresh));
        fresh->key = key;
        fresh->last_seen_ms = now_ms;
        fresh->hash_next = *link;
        *link = fresh;
        reasm_queue_count++;
    }

    reasm_queue_t *q = *link;
    // 尾片确定总长，拒绝矛盾尾片及超出末尾的分片
    if ((q->last_in && (end > q->total_len || (!mf && end != q->total_len))) ||
        (!mf && end < q->max_end)) {
        ip_reasm_destroy(link);
        return;
    }

    reasm_frag_t **slot = &q->fragments;
    // 跳过新片之前的区间，slot 同时指向待插入的链表位置
    while (*slot && (*slot)->end <= start)
        slot = &(*slot)->next;
    if (*slot && end > (*slot)->start) {
        reasm_frag_t *curr = *slot;
        // 完全一致的重复片仅刷新时间，其余重叠销毁整包
        if (start == curr->start && end == curr->end && mf == curr->mf &&
            !memcmp(buf->data + sizeof(ip_hdr_t), curr->data, len))
            q->last_seen_ms = now_ms;
        else
            ip_reasm_destroy(link);
        return;
    }
    if (q->frag_count >= IP_REASM_MAX_FRAGMENTS) {
        ip_reasm_destroy(link);
        return;
    }

    // 新建分片块
    reasm_frag_t *frag = ip_reasm_alloc(sizeof(*frag) + len);
    if (!frag) {
        ip_reasm_destroy(link);
        return;
    }
    frag->start = start;
    frag->end = end;
    frag->mf = mf;
    memcpy(frag->data, buf->data + sizeof(ip_hdr_t), len);

    // 插入链表
    frag->next = *slot;
    *slot = frag;
    q->frag_count++;
    q->meat += len;
    if (end > q->max_end)
        q->max_end = end;
    if (!start) {
        q->first_in = 1;
        q->first_header = *header;
    }
    if (!mf) {
        q->last_in = 1;
        q->total_len = end;
    }
    q->last_seen_ms = now_ms;

    // 首尾齐全且字节数相等即覆盖完整
    if (q->first_in && q->last_in && q->meat == q->total_len)
        ip_reasm_deliver(link);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    // 检查长度是否合法
    if (buf->len < sizeof(ip_hdr_t)) return;

    // 合法性检查
    ip_hdr_t *header = (ip_hdr_t *)buf->data;
    uint16_t total_len = swap16(header->total_len16);
    if (header->version != IP_VERSION_4 ||
        total_len > buf->len ||
        total_len < sizeof(ip_hdr_t) ||
        header->hdr_len * IP_HDR_LEN_PER_BYTE != sizeof(ip_hdr_t)
    ) {
        return;
    }

    // 检验校验和
    uint16_t old_checksum = header->hdr_checksum16;
    header->hdr_checksum16 = 0;
    if (old_checksum != checksum16((uint16_t *)buf->data, sizeof(ip_hdr_t))) {
        return;
    }
    header->hdr_checksum16 = old_checksum;

    // 检验目的地是否是本机
    if (memcmp(header->dst_ip, net_if_ip, NET_IP_LEN) != 0) return;

    // 取出填充字段
    buf_remove_padding(buf, buf->len - total_len);

    // 解析分片与偏移
    uint16_t ff = swap16(header->flags_fragment16);
    uint32_t start = (uint32_t)(ff & 0x1fff) * IP_HDR_OFFSET_PER_BYTE;
    int mf = (ff & IP_MORE_FRAGMENT) != 0;
    if (start || mf)
        ip_reasm_in(buf, start, mf);
    else
        ip_deliver(buf, header->src_ip);
}
/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol, int id, uint16_t offset, int mf) {
    // 申请 ip 头空间
    if (buf_add_header(buf, sizeof(ip_hdr_t)) != 0) {
        return;
    }

    // 填充 ip 头部
    ip_hdr_t *header = (ip_hdr_t *)buf->data;
    header->hdr_len = sizeof(ip_hdr_t) / IP_HDR_LEN_PER_BYTE;
    header->version = IP_VERSION_4;
    header->tos = 0;
    header->total_len16 = swap16(buf->len);
    header->id16 = swap16(id);
    header->flags_fragment16 = swap16((mf ? IP_MORE_FRAGMENT : 0) | (offset / IP_HDR_OFFSET_PER_BYTE));
    header->ttl = IP_DEFALUT_TTL;
    header->protocol = protocol;
    header->hdr_checksum16 = 0;
    memcpy(header->src_ip, net_if_ip, NET_IP_LEN);
    memcpy(header->dst_ip, ip, NET_IP_LEN);
    header->hdr_checksum16 = checksum16((uint16_t *)header, sizeof(ip_hdr_t));

    // 传递到 arp 发送
    arp_out(buf, ip);
}

/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol) {
    // 递增数据包 ip
    static uint16_t next_id = 0;

    buf_t frag_buf;
    uint16_t offset = 0;

    while (buf->len > IP_MAX_DATA_LEN) {
        if (buf_init(&frag_buf, IP_MAX_DATA_LEN) != 0) {
            return;
        }

        memcpy(frag_buf.data, buf->data, IP_MAX_DATA_LEN);
        ip_fragment_out(&frag_buf, ip, protocol, next_id, offset, 1);

        buf->len -= IP_MAX_DATA_LEN;
        buf->data += IP_MAX_DATA_LEN;
        offset += IP_MAX_DATA_LEN;
    }

    ip_fragment_out(buf, ip, protocol, next_id, offset, 0);
    next_id++;
}

/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    // 重新初始化时释放尚未完成的重组队列。
    for (size_t i = 0; i < IP_REASM_BUCKETS; i++)
        while (reasm_buckets[i])
            ip_reasm_destroy(&reasm_buckets[i]);
    reasm_last_poll_ms = now() / 1000;
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}
