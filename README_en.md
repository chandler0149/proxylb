# RaptorLB

[English](README_en.md) | [简体中文](README.md)

High-performance proxy load balancer written in Rust. Supports SOCKS5, Shadowsocks, HTTP, and MTProto inbound protocols, with built-in load balancing, health checks, and zero-downtime config reloads.

![web](./web/web.jpg)

---

## 🛠️ Features

### Protocols & Transport
- **Inbound:** SOCKS5 (TCP/UDS/UDP, auth, TLS), Shadowsocks (TCP/UDP, AEAD ciphers), HTTP (`CONNECT` tunnel, `GET` proxy, Basic Auth, TLS), and MTProto (FakeTLS for Telegram).
- **Outbound:** Direct, SOCKS5h (TCP/UDS/UDP), and Shadowsocks (TCP/UDP).
- **Transport Layer:** TCP, UDP, and Unix Domain Sockets (UDS) for both inbound and outbound.
- **Built-in FRPC Remote Forwarding:** Native compatibility with [`fatedier/frp`](https://github.com/fatedier/frp) (`frps`), supporting multiple remote `frps` servers, HashiCorp Yamux stream multiplexing (`tcp_mux`), TLS transport, and pre-established work connection pools (`pool_count`). Exposes local inbounds directly to remote public ports without external `frpc` binaries or loopback socket hops (`PrebuiltInboundHandler`).

### Routing & Load Balancing
- **Hierarchical Routing:** Bind specific inbounds to nested backend groups; groups can reference each other. Group members can be explicitly listed or dynamically mapped via **Regex pattern matching**.
- **Routing Strategies:**
  - `failover` — Uses the first healthy backend in configured order.
  - `urltest` — Routes to the backend with the lowest health-check latency.
  - `loadbalance` — Routes to the backend with the fewest active connections.
  - `consistent_hashing` — Consistent hashing for sticky domain-based routing; backend changes only remap a minimal set of keys.
  - `weighted_round_robin` — Distributes traffic proportionally by weight using the Nginx smooth weighted round-robin algorithm. Supports per-member `weight` configuration.
- **Global Fallback:** Any inbound without an explicit route uses the global `failover_order`. Internal group strategies are fully preserved (e.g., a WRR group inside `failover_order` still distributes by weight).

### Operations
- **Subcommand CLI:** Use standard CLI subcommands (e.g., `raptorlb run -c config.yaml`).
- **Zero-Downtime Reload:** Send `SIGHUP` to reload configurations without dropping active sessions.
- **Network Awareness:** Automatically reprobes when link or gateway changes are detected.
- **Embedded Web Dashboard:** A zero-dependency React Web UI compiled directly into the binary, featuring real-time bandwidth time-series charts, client tracking, and backend latency metrics. See [REST API Documentation](./restapi.md).
- **Built-in AdBlock:** Periodically fetches and updates AdGuard/Hosts blocklists (disabled by default for zero-overhead routing).
- **Event-Driven Hooks:** Integrate with external scripts (e.g., Telegram bots, webhooks) to receive instant, lock-free, real-time notifications whenever a backend or group health state changes.

---

## ⚡ Performance

👉 Deep Dive: [RaptorLB Worker Core Logic Performance Analysis](performance_en.md)

RaptorLB is built for maximum throughput and low latency:

- **Zero-Copy Relay:** Uses Linux `splice(2)` to bypass userspace for unencrypted connections. Encrypted relays use optimized buffer manipulation.
- **Pre-warmed Connection Pools:** Background out-of-band handshakes keep hot-path latency minimal.
- **Lock-Free Hot-Path:** Uses atomics and `ArcSwap` to prevent thread contention. Zero policy calculation on the hot-path.
- **Dedicated CPU Runtimes:** Forwarding threads and background tasks are pinned to specific CPU cores.
- **jemalloc:** Uses the `jemalloc` memory allocator optimized for concurrency.
- **Profile-Guided Optimization (PGO):** Integrated PGO pipeline in Makefile (`make pgo`) to generate workload-specific optimized binaries.

### Benchmarks

Tested on a Debian 13 guest via Parallels Desktop on macOS 14 (M3 Macbook Air).
*Parameters: 1 worker core (CPU-pinned) · pool_size=5 · 300 concurrent clients · 10s duration*

| Inbound | Connections Per Second (CPS) |
|---------|------------------------------|
| **UDS** | **~37,485** |
| **TCP** | **~15,346** |

RaptorLB handles tens of thousands of connections per second on a single core.

---

## 🛠️ Usage Scenarios

### Scenario 1: Reliable Proxy Gateway

Deploy RaptorLB as a unified SOCKS5/Shadowsocks entry point in front of local proxy clients like `sing-box`, `hysteria`, or `mihomo`.

**Deployment Options:**
- **Distributed Deployment:** Run RaptorLB on a public cloud server, routing traffic through WireGuard to a home server running `sing-box`/`hysteria`. RaptorLB's connection pool hides the handshake latency to the home server.
- **Local Deployment (UDS):** Run RaptorLB and `sing-box` on the same router. They communicate via Unix Domain Sockets (UDS), bypassing the network stack for better performance. Use `frp` to expose RaptorLB's UDS inbound to the public internet for remote access, while local devices connect to its local SOCKS5 port.

*(Note: The official `sing-box` and `hysteria` do not natively support UDS. Use modified versions with UDS support: [sing-box](https://github.com/chandler0149/sing-box) and [hysteria](https://github.com/chandler0149/hysteria)).*

### Scenario 2: Multi-Protocol Load Balancing

Route different inbound protocols to specific backend groups.

```text
    [ Inbounds ]                                   [ RaptorLB Routing ]                          [ Backends ]

                  |                                                                             +----------+
    Shadowsocks   |                                   +------------------+                      |          |
    (route: asia) +-------------+               +---->| Group: Asia      |--------------------->| sing-box |-->
                  |             |               |     | (urltest)        |                      |          |
                  |             |               |     +------------------+                      +----------+
                  |             |               |
                  |         +---+-----+         |                                               +----------+
    SOCKS5        |         |         |         |     +------------------+                      |          |
    (no route)    +-------->|         |---------+---->| Global Fallback  |--------------------->| hysteria |-->
--------------------------->| RaptorLB |         |     | (failover)       |                      |          |
                  +-------->|         |---------+     +------------------+                      +----------+
                  |         |         |         |              ^
    HTTP          |         +---+-----+         |              |
    (no route)    |             |               |              | (nested fallback)
                  |             |               |     +--------+---------+                      +----------+
                  |             |               |     | Group: Telegram  |                      |          |
    MTProto       |             +---------------+---->| (failover)       |--------------------->| sing-box |-->
    (route: tg)   |                                   +------------------+                      |          |
                  |                                                                             +----------+
```

---

## ⚙️ Configuration

```yaml
# Global FRPC remote server configuration (compatible with fatedier/frp frps)
frpc:
  - name: "frps-hk"
    endpoint: "frps-hk.example.com:7000"
    user: "raptorlb-hk"          # Optional: frpc user (sent in Login & prefixed to proxy names as "<user>.<name>")
    key: "my-frps-auth-token"
    pool_count: 5
    tcp_mux: true
    tls: false
    hooks: ["tg_bot"]           # Optional: trigger hooks on FRPC login and disconnect
  - name: "frps-us"
    endpoint: "frps-us.example.com:7000"
    user: "raptorlb-us"
    key: "another-frps-token"
    pool_count: 8
    tcp_mux: true
    tls: true

inbounds:
  - type: socks5
    listen: "127.0.0.1:1080"
    forward:
      server: "frps-hk"
      remote_port: 11080
  - type: http
    listen: "127.0.0.1:8080"
  - type: mtproto
    listen: "0.0.0.0:8443"
    password: "00000000000000000000000000000000"
    route: "telegram-group"  # Bind this inbound to a specific nested group
  - type: shadowsocks
    listen: "127.0.0.1:8388"
    password: "securepassword"
    method: "chacha20-ietf-poly1305"
    route: "telegram-group"
    forward:
      - server: "frps-hk"
        remote_port: 18388
      - server: "frps-us"
        remote_port: 18388

backends:
  - name: "direct-out"
    type: "direct"
    force_healthy: true
  - name: "socks-us-1"
    type: "socks5"
    address: "12.34.56.78:1080"
    username: "user"
    password: "pass"
    unhealthy_threshold: 1
    recover_threshold: 3
    pool_size: 10
  - name: "ss-hk-1"
    type: "shadowsocks"
    address: "88.99.11.22:8388"
    password: "backendpassword"
    method: "chacha20-ietf-poly1305"
    pool_size: 15

groups:
  # Sub-groups
  - name: "asia-group"
    enabled: true
    unhealthy_ratio: 0.8
    strategy: "urltest"
    members: ["ss-hk-1"]
  - name: "us-fallback"
    strategy: "failover"
    members: ["socks-us-1", "direct-out"]
  
  # Weighted round robin group
  - name: "weighted-group"
    strategy: "weighted_round_robin"
    members:
      - name: "asia-group"
        weight: 5
      - name: "us-fallback"
        weight: 1

  # Nested group (incorporating other groups as members)
  - name: "telegram-group"
    strategy: "failover"
    members: ["asia-group", "us-fallback"]

failover_order: ["asia-group", "us-fallback"]

health_check:
  interval_secs: 10
  timeout_secs: 5
  check_target: "http://www.gstatic.com/generate_204"

web:
  enabled: true
  listen: "0.0.0.0:9090"

# Pin forwarding threads to cores 0-1, background tasks to core 2
cpu_affinity:
  worker_cores: [0, 1]
  ancillary_cores: [2]

advanced:
  zero_copy: true   # splice(2) on Linux, default on

# Hook Plugin Framework (e.g., Telegram Bot Notification)
hooks:
  - name: "tg_bot"
    type: script
    script_path: "/var/lib/raptorlb/tg_bot.sh"

# You can bind hooks to specific backends:
# backends:
#   - name: "us-east-1"
#     hooks: ["tg_bot"]
# 
# Or bind them to groups:
# groups:
#   - name: "region-us"
#     hooks: ["tg_bot"]
#
# Or bind them to FRPC servers (login / disconnect notifications):
# frpc:
#   - name: "frps-hk"
#     hooks: ["tg_bot"]
```

---

## 🚀 Quick Start

```bash
# Build
cargo build --release

# Run
./target/release/raptorlb run -c config.yaml

# Hot reload (no dropped connections)
kill -SIGHUP $(pgrep raptorlb)

# Benchmark
make bench
```

---

## 🐳 Docker

```bash
docker build -t raptorlb .
docker run -v $(pwd)/config.yaml:/config.yaml raptorlb
```

---

## 📄 License

[GPL-3.0](LICENSE)
