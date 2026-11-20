#include "icmp.h"

#include "ip.h"
#include "net.h"

static net_handler_t echo_handler;

void icmp_set_echo_handler(net_handler_t handler) {
    echo_handler = handler;
}

void icmp_req(buf_t *buf, uint8_t *dst_ip, uint16_t id, uint16_t seq) {
    if (buf_add_header(buf, sizeof(icmp_hdr_t)) != 0)
        return;

    icmp_hdr_t *header = (icmp_hdr_t *)buf->data;
    header->type = ICMP_TYPE_ECHO_REQUEST;
    header->code = 0;
    header->checksum16 = 0;
    header->id16 = swap16(id);
    header->seq16 = swap16(seq);
    header->checksum16 = checksum16((uint16_t *)buf->data, buf->len);

    ip_out(buf, dst_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    if (buf_init(&txbuf, req_buf->len) != 0) return;

    // 复制数据包
    memcpy(txbuf.data, req_buf->data, req_buf->len);

    icmp_hdr_t *header = (icmp_hdr_t *)txbuf.data;
    // 填充 icmp 头部
    header->type = ICMP_TYPE_ECHO_REPLY;
    header->checksum16 = 0;
    // 计算校验和
    header->checksum16 = checksum16((uint16_t *)txbuf.data, txbuf.len);

    // 传递到 ip 层
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    // 丢弃长度不达标的数据包
    if (buf->len < sizeof(icmp_hdr_t)) return;
    // 检验校验和
    if (checksum16((uint16_t *)buf->data, buf->len) != 0) return;

    // 解析 icmp 头部
    icmp_hdr_t *header = (icmp_hdr_t *)buf->data;
    // 回复回显请求
    if (header->type == ICMP_TYPE_ECHO_REQUEST && header->code == 0) {
        icmp_resp(buf, src_ip);
    } else if (header->type == ICMP_TYPE_ECHO_REPLY && header->code == 0 && echo_handler) {
        echo_handler(buf, src_ip);
    }
}

/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    const ip_hdr_t *ip_header = (ip_hdr_t *)recv_buf->data;
    size_t ip_hdr_len = ip_header->hdr_len * IP_HDR_LEN_PER_BYTE;
    size_t ip_data_len = swap16(ip_header->total_len16) - ip_hdr_len;
    size_t ip_part_len = ip_hdr_len + ((ip_data_len < 8) ? ip_data_len : 8);

    if (buf_init(&txbuf, sizeof(icmp_hdr_t) + ip_part_len) != 0) return;

    // 填充 icmp 头部
    icmp_hdr_t *header = (icmp_hdr_t *)txbuf.data;
    header->type = ICMP_TYPE_UNREACH;
    header->code = code;
    header->checksum16 = 0;
    header->id16 = 0;
    header->seq16 = 0;

    // 填充 ip 数据包数据
    memcpy(header + 1, recv_buf->data, ip_part_len);

    // 计算校验和
    header->checksum16 = checksum16((uint16_t *)header, txbuf.len);

    // 传递到 ip 层
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}
