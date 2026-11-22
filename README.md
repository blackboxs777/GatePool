# GatePool — VPN Gate 多节点隔离代理池 (Docker + Socket + Web 面板)

GatePool 是一个专为 VPS 设计的多节点 VPN Gate 客户端代理池系统：
- **纯客户端模式**：仅作为 OpenVPN 客户端连接日本筑波大学 [VPN Gate](https://www.vpngate.net/) 公共节点，**不会**搭建或暴露任何 VPN Gate 公共中继服务。
- **多节点容器隔离**：每个代理槽位由独立轻量的 `gatepool-worker` Docker 容器承载，自带独立网络命名空间、`iptables` Kill-Switch 防漏开关与 IPv6 禁用，杜绝真实 VPS IP 泄露与路由冲突。
- **出口 IP 唯一性保证**：内置并发安全的 IP 注册表与实际出口探测，确保所有在线节点的**实际出口 IP 互不相同**（即使不同 VPN Gate 节点背后共享同一个 NAT 出口 IP 也会自动剔除重选）。
- **稳定性优选与故障自动切换**：按 VPN Gate `Score / Speed / Uptime / Ping` 排序，定期通过隧道真实探活；节点失效时自动切换至新的唯一 IP 节点。
- **双协议 Socket 代理接口**：每个节点端口同时支持 **SOCKS5**（含账密认证）与 **HTTP/HTTPS CONNECT**；另提供统一轮询网关端口（默认 `10800`）自动在所有在线节点间负载均衡。
- **Web 控制面板**：支持节点槽位增删改查（CRUD）、手动一键刷新 IP、实测延迟、查看刷新后的出口 IP / GeoIP / ISP / VPN Gate 节点详情与切换日志，以及浏览 VPN Gate 全量节点库。

---

## 架构概览

```
客户端 / 脚本 / 浏览器
   │  socks5://user:pass@<VPS_IP>:10801  (指定节点)
   │  socks5://user:pass@<VPS_IP>:10800  (统一轮询池)
   ▼
[gatepool-controller] (Web 面板 :8080 + SOCKS5/HTTP 代理监听 + 调度/健康检查)
   ├──▶ [gatepool-worker-slot1] (OpenVPN client + iptables Kill-Switch) ──▶ VPN Gate 节点 A (出口 IP 1)
   ├──▶ [gatepool-worker-slot2] (OpenVPN client + iptables Kill-Switch) ──▶ VPN Gate 节点 B (出口 IP 2)
   └──▶ [gatepool-worker-slotN] (OpenVPN client + iptables Kill-Switch) ──▶ VPN Gate 节点 N (出口 IP N)
```

---

## 快速部署（美国 VPS / Linux Docker）

### 1. 环境准备

确保 VPS 已安装 Docker 与 Docker Compose v2，且内核支持 `/dev/net/tun`（常见 KVM VPS 均默认开启）：

```bash
ls -l /dev/net/tun
```

### 2. 拉取项目并配置 `.env`

```bash
git clone git@github.com:blackboxs777/GatePool.git
cd GatePool
cp .env.example .env
```

请编辑 `.env`，**务必修改 `PANEL_PASSWORD`**（以及按需设置 `DEFAULT_PROXY_USER` / `DEFAULT_PROXY_PASS` 防止公网扫描）：

```env
PANEL_PORT=8080
PANEL_PASSWORD=你的强密码
SOCKS_PORT_START=10800
SOCKS_PORT_END=10850
POOL_GATEWAY_PORT=10800
```

### 3. 启动服务

```bash
docker compose up -d --build
```

查看运行日志：

```bash
docker compose logs -f gatepool
```

### 4. 防火墙放行端口

在 VPS 安全组 / `ufw` 中放行面板端口和所需 SOCKS5 端口范围：

```bash
ufw allow 8080/tcp
ufw allow 10800:10850/tcp
```

### 5. 访问 Web 控制面板

浏览器打开：`http://<你的VPS_IP>:8080`

登录后即可：
1. 点击 **「+ 新增代理节点」**，选择国家过滤或自动择优（端口默认从 `10801` 起自动分配）。
2. 等待连接成功后，卡片上会显示 **当前出口 IP、国家/城市、ISP、VPN Gate 节点详情、隧道实测延迟** 与专属 **SOCKS5 / HTTP Socket 地址**。
3. 点击 **「刷新 IP」** 可随时切换至一个全新的、且与所有其他节点不重复的出口 IP。

---

## Socket 调用示例

### `curl` 测试

```bash
# 通过指定节点端口 (例如 10801)
curl --socks5-hostname <VPS_IP>:10801 https://api.ipify.org

# 若启用了账密认证
curl --socks5-hostname <VPS_IP>:10801 -U 用户名:密码 https://api.ipify.org

# 通过统一轮询网关端口 (10800)
curl --socks5-hostname <VPS_IP>:10800 https://api.ipify.org

# 同一端口也支持 HTTP 代理模式
curl -x http://用户名:密码@<VPS_IP>:10801 https://api.ipify.org
```

### Python (`requests` / `PySocks`)

```python
import requests

proxies = {
    "http": "socks5h://用户名:密码@<VPS_IP>:10801",
    "https": "socks5h://用户名:密码@<VPS_IP>:10801",
}
print(requests.get("https://api.ipify.org", proxies=proxies, timeout=15).text)
```

### 原生 Socket (`PySocks` / Go)

```python
import socks
import socket

s = socks.socksocket()
s.set_proxy(socks.SOCKS5, "<VPS_IP>", 10801, username="用户名", password="密码")
s.connect(("example.com", 80))
```

---

## 安全特性说明

1. **`.ovpn` 指令白名单净化**：解析 VPN Gate 下发的 `.ovpn` 文件时，强制剥离 `up` / `down` / `plugin` / `script-security` / `dhcp-option` 等潜在风险指令，并自动补充 OpenVPN 2.6 `data-ciphers` 兼容参数。
2. **容器级 Kill-Switch**：每个 `gatepool-worker` 容器启动即启用 `iptables OUTPUT DROP` 策略，仅放行回环接口、Docker 内网网段、`tun+` 隧道以及当前目标 VPN 服务器的单一端口，并禁用容器内 IPv6；即使 VPN 断线也绝不回退走 VPS 真实公网 IP。
3. **内置 DNS 防泄露**：Worker 内 SOCKS5 服务使用自定义 Go 解析器直连公网 DNS（流量经 `tun0` 发出），避免经由 Docker `127.0.0.11` 从宿主机泄露 DNS 请求。
