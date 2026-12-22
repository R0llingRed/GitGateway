# GitGateway — 企业级 Git 代码防外泄监控网关平台（Tier-B 终端协同版 & Shadowsocks 联动版）

针对个人开发 PC 向外部（GitHub / GitLab / Gitee / 个人自建 GitLab 私服）通过 Git 外传代码的企业级监控与阻断平台。支持两种互补的接入模式：
- **Tier-B 终端协同模式**：通过防篡改垫片（`gitgw-git` / `gitgw-ssh`）与守护进程（`gitgw-agent`）精准接管终端 Git 流量；
- **Shadowsocks 出口联动模式**：在受控 Linux 出口机上与二开的 `shadowsocks-python/` 同机部署，启用 `--trusted-proxy-mode`，按目标域名与端口将 Git HTTPS 流量分流至网关审计并拒绝指定 Git SSH 目标。

**核心设计原则（不封禁全网 22 / 80 / 443）**：
- 普通浏览器网页访问（80/443）与正常运维 SSH（`ssh -p 22222 root@my-vps`、`scp`、`sftp`）**100% 直连公网放行**；
- 已知公共代码托管平台（`KNOWN_SAAS_HOST`）默认**透明审计告警**；
- **个人自建 GitLab / Gitea 私服（裸 IP、自定义非标 SSH/HTTP/HTTPS 端口、`~/.ssh/config` 别名、未知外部域名）默认蜜罐阻断取证**：不向个人私服发送任何字节，先完整解包留证再阻断推送！

## 文档导航

| 文档 | 说明 |
| :--- | :--- |
| [docs/ARCHITECTURE_DESIGN.md](docs/ARCHITECTURE_DESIGN.md) | 整体架构设计与 Tier-B 四层防绕过纵深方案 |
| [docs/OPERATION_GUIDE.md](docs/OPERATION_GUIDE.md) | SecOps 可视化看板操作手册、参数参考与终端接入指南 |
| [docs/SHADOWSOCKS_GITGATEWAY_INTEGRATION.md](docs/SHADOWSOCKS_GITGATEWAY_INTEGRATION.md) | Shadowsocks 与 GitGateway 联动改造说明、分流规则与边界 |
| [docs/LINUX_DEPLOYMENT_AND_PILOT.md](docs/LINUX_DEPLOYMENT_AND_PILOT.md) | Ubuntu 24.04 同机部署、灰度试点、`gitgwctl` 运维与回退手册 |
| [docs/ENTERPRISE_ARCHITECTURE.md](docs/ENTERPRISE_ARCHITECTURE.md) | 千人规模容量估算、代码审计限制与演进方案 |

## 核心组件

| 组件 | 职责 |
| :--- | :--- |
| `bin/gitgw` | 网关服务端（HTTPS MITM `:8080` + SSH Git 跳板 `:2222` + 管理控制台与 API `:9090`，支持 `--trusted-proxy-mode`） |
| `bin/gitgw-git` | 防篡改 Git CLI 垫片：拦截 `-c http.proxy=""` / `NO_PROXY=*` / `GIT_SSH_COMMAND` 绕过并透传篡改告警 |
| `bin/gitgw-ssh` | 双模智能 SSH 垫片：非 Git 运维 SSH 直连原生 `ssh` 放行；Git SSH 通过 `ssh -G` 解析自定义端口与别名走网关 |
| `bin/gitgw-agent` | 终端守护服务：同步合并证书 `ca-bundle.crt`、自动自愈被篡改的 Git 配置、查杀直连 `ssh ... git-receive-pack` 旁路进程、上报心跳 |
| `shadowsocks-python/` | 二开 Shadowsocks-Python 联动服务端：支持 `port_users` 映射、`gitgateway` 域名/端口分流、`enabled_ports` 灰度与非阻塞 CONNECT 握手 |
| `scripts/deploy_linux.sh` | Ubuntu 24.04 + systemd 同机部署打包与 `gitgwctl` 灰度运维脚本 |
| `scripts/verify_linux_docker.sh` | Ubuntu 24.04 Docker 容器回归验证脚本（epoll、AES-256-GCM、多 Worker、Go 原生单测） |

## 快速构建与运行

```bash
# 1. 构建管理控制台前端 (输出到 web/dist)
cd web && npm install && npm run build && cd ..

# 2. 编译全套 4 个二进制
mkdir -p bin
go build -o bin/gitgw ./cmd/gitgw
go build -o bin/gitgw-ssh ./cmd/gitgw-ssh
go build -o bin/gitgw-git ./cmd/gitgw-git
go build -o bin/gitgw-agent ./cmd/gitgw-agent

# 3. 启动网关
./bin/gitgw --proxy-addr :8080 --ssh-addr :2222 --admin-addr :9090
```

打开浏览器访问管理控制台：`http://127.0.0.1:9090`。

## 自动化测试与沙箱冒烟

```bash
# 运行全部 Go 单元测试与端到端测试（含个人自定义端口 GitLab 阻断、防绕过垫片与 SS 联动 E2E）
go test -count=1 -v -race ./...

# 运行 Shadowsocks-Python 联动单元测试与联调测试
PYTHONPATH=shadowsocks-python python3 -m unittest discover -s shadowsocks-python/tests -p 'test_gitgateway*.py' -v

# 运行沙箱一键冒烟验证
./scripts/demo_sandbox.sh --once

# 在 Ubuntu 24.04 Docker 容器中回归 Linux 运行环境（需 Docker）
bash scripts/verify_linux_docker.sh
```
