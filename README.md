# net-lab · 用户态网络协议栈

基于 C 和 libpcap 的计算机网络实验项目。从以太网帧收发和 ARP 地址解析开始，实现 IPv4 分片与重组、ICMP、UDP 和简化的 TCP，并提供 ping、回显服务和 HTTP 静态文件服务。

[实验指导书](https://comp-network.p.cs-lab.top/) · [协议流程图](docs/flow.excalidraw)

## 编译与测试

Linux 下需要 GCC、CMake、Make 和 libpcap 开发库。安装依赖后，在项目根目录运行以下命令。

```bash
make build
ctest --test-dir build --output-on-failure
```

8 项组件测试使用 `testing/data/` 中的样例数据，无需 sudo 或虚拟网卡。运行 `make clean` 可删除构建目录。

## 运行实验

先在隔离的 Linux 实验环境中检查依赖。网络配置脚本需要 `ip`、`ethtool` 和 sudo 权限，**会删除已有的 `veth0` 并重建虚拟网卡对**。确认这些接口没有被其他程序使用后再运行。

```bash
bash scripts/env_check_linux.sh
bash scripts/setup_veth.sh
```

协议栈默认地址为 `192.168.254.2`，主机侧地址为 `192.168.254.1`。修改实验网段时，请同步更新 `include/config.h` 和 `scripts/setup_veth.sh`。

每次启动一个程序。回显服务和 HTTP 服务可从另一个终端访问。

| 功能 | 启动命令 | 验证方式 |
| --- | --- | --- |
| ICMP ping | `sudo ./build/ping 192.168.254.1` | 查看往返时间和丢包率 |
| UDP 回显 | `sudo ./build/udp_server` | `nc -u 192.168.254.2 60000` |
| TCP 回显 | `sudo ./build/tcp_server` | `nc 192.168.254.2 60000` |
| HTTP 静态文件服务 | `sudo ./build/web_server` | `curl http://192.168.254.2/` |

## 项目结构

| 目录 | 内容 |
| --- | --- |
| `src/`、`include/` | 协议实现、公共接口和配置 |
| `app/` | 示例程序和 HTTP 静态资源 |
| `testing/` | 组件测试、模拟接口和测试样例 |
| `scripts/`、`tools/` | Linux 网络配置和课程补丁导出工具 |
| `Npcap/` | 课程框架提供的 Windows 抓包开发库 |
| `docs/` | 实验报告和可编辑的 Excalidraw 流程图 |

## 实验报告

- [计算机网络协议栈](docs/计算机网络协议栈实验报告.pdf)
- [Ping 实现](docs/ping实现实验报告.pdf)
- [IP 重组](docs/ip重组实验报告.pdf)

## 导出课程补丁

在已提交所有修改且工作区干净时运行 `make diff`。该命令比较课程基线 `net-lab-base` 与当前提交，生成本地文件 `commit.patch`，其中也会包含已提交的报告和流程图。提交作业前请按实验指导书核对补丁内容。
