#include "ethernet.h"

#include "arp.h"
#include "driver.h"
#include "ip.h"
#include "utils.h"
/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 */
void ethernet_in(buf_t *buf) {
    // TO-DO
    // 判断数据长度是否合格
    if (buf->len < sizeof(ether_hdr_t)) {
        return;
    }
    // 解析头部
    ether_hdr_t *header = (ether_hdr_t *)buf->data;
    if (memcmp(header->dst, net_if_mac, NET_MAC_LEN) != 0 &&
        memcmp(header->dst, ether_broadcast_mac, NET_MAC_LEN) != 0) {
        return;
    }
    // 移除头部
    if (buf_remove_header(buf, sizeof(ether_hdr_t)) != 0) {
        return;
    }
    // 送往上一层
    net_in(buf, swap16(header->protocol16), header->src);
}
/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param mac 目标MAC地址
 * @param protocol 上层协议
 */
void ethernet_out(buf_t *buf, const uint8_t *mac, net_protocol_t protocol) {
    // TO-DO
    // 补够负载长度
    if (buf->len < ETHERNET_MIN_TRANSPORT_UNIT) {
        if (buf_add_padding(buf, ETHERNET_MIN_TRANSPORT_UNIT - buf->len) != 0) {
            return;
        }
    }
    // 添加 ether 头部
    ether_hdr_t header = {
        .src = NET_IF_MAC,
        .protocol16 = swap16(protocol)
    };
    memcpy(header.dst, mac, NET_MAC_LEN);
    if (buf_add_header(buf, sizeof(ether_hdr_t)) != 0) {
        return;
    }
    memcpy(buf->data, &header, sizeof(ether_hdr_t));
    // 传递到下一层
    driver_send(buf);
}
/**
 * @brief 初始化以太网协议
 *
 */
void ethernet_init() {
    buf_init(&rxbuf, ETHERNET_MAX_TRANSPORT_UNIT + sizeof(ether_hdr_t));
}

/**
 * @brief 一次以太网轮询
 *
 */
void ethernet_poll() {
    if (driver_recv(&rxbuf) > 0)
        ethernet_in(&rxbuf);
}
