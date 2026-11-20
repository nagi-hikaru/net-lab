#ifndef PING_H
#define PING_H

#include "icmp.h"

#define PING_COUNT 4                        // 每轮请求数
#define PING_DATA_LEN 56                    // ICMP 数据区字节数，不含首部
#define PING_INTERVAL_US UINT64_C(1000000)  // 发送间隔：1 秒
#define PING_TIMEOUT_US UINT64_C(3000000)   // 单次请求超时：3 秒

typedef enum {
    PING_UNUSED = 0,  // 未发送
    PING_WAITING,     // 等待应答
    PING_REPLIED,     // 已收到应答
    PING_TIMEOUT      // 已超时
} ping_state_t;

// 一次请求的记录
typedef struct {
    uint16_t seq;        // 请求序号
    uint64_t sent_us;    // 本地发送时间戳，用于 RTT 和超时，单位微秒
    ping_state_t state;  // 当前请求状态
} ping_probe_t;

// 一轮 ping 共用目标和标识符，各请求分别保存状态
typedef struct {
    uint8_t dst_ip[NET_IP_LEN];
    uint16_t id;                // 本轮 ICMP 标识符
    unsigned sent;              // 请求数
    unsigned received;          // 成功应答数
    uint64_t rtt_sum_us;         // 成功请求的 RTT 总和
    double rtt_sum_squares_us;   // 成功请求的 RTT 平方和
    uint64_t rtt_min_us;
    uint64_t rtt_max_us;
    ping_probe_t probes[PING_COUNT];
} ping_session_t;

void ping_begin(uint8_t *dst_ip, uint16_t id);  // 初始化一轮 ping
void ping_check(void);                       // 检查已发送请求是否超时
int ping_finished(void);                        // 是否已完成全部请求的等待
void ping_print_stats(void);  // 打印统计

void ping_send(uint8_t *dst_ip);  // 构造并登记请求，再交给 ICMP 层发送
void ping_reply(buf_t *buf, uint8_t *src_ip);

#endif
