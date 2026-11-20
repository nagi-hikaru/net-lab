#include "ping.h"

#include "utils.h"

#include <math.h>

static ping_session_t ping;

void ping_begin(uint8_t *dst_ip, uint16_t id) {
    // 清除上一轮记录，重新开始统计
    memset(&ping, 0, sizeof(ping));
    memcpy(ping.dst_ip, dst_ip, NET_IP_LEN);
    ping.id = id;
    icmp_set_echo_handler(ping_reply);
}

void ping_send(uint8_t *dst_ip) {
    if (buf_init(&txbuf, PING_DATA_LEN) != 0)
        return;

    uint16_t seq = (uint16_t)(ping.sent + 1);

    ping_probe_t *probe = &ping.probes[ping.sent++];
    probe->seq = seq;
    probe->sent_us = now();
    probe->state = PING_WAITING;

    icmp_req(&txbuf, dst_ip, ping.id, seq);
}

void ping_check(void) {
    uint64_t now_us = now();
    // 主循环定期扫描已发送的请求
    for (unsigned i = 0; i < ping.sent; ++i) {
        ping_probe_t *probe = &ping.probes[i];
        // 仅处理等待中的请求
        if (probe->state == PING_WAITING &&
            now_us - probe->sent_us >= PING_TIMEOUT_US) {
            // 等待达到期限后标记超时，并立即打印
            probe->state = PING_TIMEOUT;
            printf("no answer yet for icmp_seq=%u\n", (unsigned)probe->seq);
            fflush(stdout);
        }
    }
}

int ping_finished(void) {
    // 四次请求全部发出且分别成功或超时后，才能结束
    if (ping.sent != PING_COUNT)
        return 0;
    for (unsigned i = 0; i < ping.sent; ++i) {
        if (ping.probes[i].state == PING_WAITING)
            return 0;
    }
    return 1;
}

void ping_reply(buf_t *buf, uint8_t *src_ip) {
    // 仅接收当前目标返回、长度符合预期的应答
    if (memcmp(src_ip, ping.dst_ip, NET_IP_LEN) != 0 ||
        buf->len != sizeof(icmp_hdr_t) + PING_DATA_LEN) return;

    const icmp_hdr_t *header = (const icmp_hdr_t *)buf->data;
    uint16_t seq = swap16(header->seq16);
    // 先校验标识符和序号范围，再访问对应记录
    if (swap16(header->id16) != ping.id || seq == 0 || seq > ping.sent) return;

    ping_probe_t *probe = &ping.probes[seq - 1];
    // 重复应答和已超时请求都不能再次计为成功
    if (probe->state != PING_WAITING) return;

    uint64_t now_us = now();
    uint64_t rtt_us = now_us - probe->sent_us;
    probe->state = PING_REPLIED;

    if (ping.received == 0 || rtt_us < ping.rtt_min_us)
        ping.rtt_min_us = rtt_us;
    if (rtt_us > ping.rtt_max_us)
        ping.rtt_max_us = rtt_us;
    ping.rtt_sum_us += rtt_us;
    ping.rtt_sum_squares_us += (double)rtt_us * rtt_us;
    ++ping.received;

    // 较大的 RTT 使用较少小数位
    int precision = rtt_us >= 99950 ? 0 : rtt_us >= 9995 ? 1 : rtt_us >= 1000 ? 2 : 3;
    uint64_t unit_us = precision == 0 ? 1000 : precision == 1 ? 100 : precision == 2 ? 10 : 1;
    double display_ms = ((rtt_us + unit_us / 2) / unit_us) * unit_us / 1000.0;
    printf("%zu bytes from %s: icmp_seq=%u time=%.*f ms\n",
           buf->len, iptos(src_ip), (unsigned)seq, precision, display_ms);
    fflush(stdout);
}

void ping_print_stats(void) {
    uint64_t elapsed_us = ping.sent ? ping.probes[ping.sent - 1].sent_us - ping.probes[0].sent_us : 0;
    printf("\n--- %s ping statistics ---\n", iptos(ping.dst_ip));
    printf("%u packets transmitted, %u received, %g%% packet loss, time %llums\n",
           ping.sent, ping.received, ping.sent ? 100.0 * (ping.sent - ping.received) / ping.sent : 0.0,
           (unsigned long long)((elapsed_us + 500) / 1000));
    if (ping.received != 0) {
        uint64_t average_us = ping.rtt_sum_us / ping.received;
        double mean_us = (double)ping.rtt_sum_us / ping.received;
        double variance = ping.rtt_sum_squares_us / ping.received - mean_us * mean_us;
        // mdev 是 RTT 的总体标准差，方差舍入为负时按零处理。
        uint64_t mdev_us = (uint64_t)sqrt(variance > 0.0 ? variance : 0.0);
        printf("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n",
               ping.rtt_min_us / 1000.0, average_us / 1000.0,
               ping.rtt_max_us / 1000.0, mdev_us / 1000.0);
    }
}
