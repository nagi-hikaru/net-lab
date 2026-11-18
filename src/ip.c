#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"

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

    // 移除 ip 头部
    buf_remove_header(buf, sizeof(ip_hdr_t));

    // 向上层传递数码包
    if (net_in(buf, header->protocol, header->src_ip) != 0) {
        buf_add_header(buf, sizeof(ip_hdr_t));
        icmp_unreachable(buf, header->src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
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
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}