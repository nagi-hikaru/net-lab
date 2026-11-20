#include "driver.h"
#include "ethernet.h"
#include "icmp.h"
#include "ip.h"
#include "ping.h"
#include "utils.h"

#include <arpa/inet.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    uint8_t dst_ip[NET_IP_LEN];
    // 不进行 DNS 解析
    if (argc != 2 || inet_pton(AF_INET, argv[1], dst_ip) != 1) {
        fprintf(stderr, "Usage: %s <IPv4 address>\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (net_init() != 0) {
        fprintf(stderr, "net init failed.\n");
        return EXIT_FAILURE;
    }

    uint16_t id = (uint16_t)getpid();  // 用进程号区分 ping 会话
    ping_begin(dst_ip, id);
    char *target = iptos(dst_ip);
    printf("PING %s (%s) %u(%zu) bytes of data.\n", target, target, PING_DATA_LEN,
           PING_DATA_LEN + sizeof(icmp_hdr_t) + sizeof(ip_hdr_t));
    fflush(stdout);

    uint64_t next_send_us = now();
    unsigned submitted = 0;
    while (!ping_finished()) {
        // 上一包剥头会推进 data；下一次收包前恢复接收位置
        if (buf_init(&rxbuf, ETHERNET_MAX_TRANSPORT_UNIT + sizeof(ether_hdr_t)) != 0) {
            driver_close();
            return EXIT_FAILURE;
        }
        net_poll();  // 持续收包，不阻塞等待发送时刻

        ping_check();  // 扫描每个请求的等待期限
        if (submitted < PING_COUNT && now() >= next_send_us) {
            ping_send(dst_ip);
            ++submitted;
            // 从本次提交结束后间隔一秒
            next_send_us = now() + PING_INTERVAL_US;
        }
    }

    ping_print_stats();  // 所有请求结算后统一统计
    driver_close();
    return EXIT_SUCCESS;
}
