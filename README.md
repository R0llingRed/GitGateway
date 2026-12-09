# GitGateway — 企业级 Git 代码防外泄监控网关平台（Tier-B 终端协同版）

针对个人开发 PC 向外部（GitHub / GitLab / Gitee / 个人自建 GitLab 私服）通过 Git 外传代码的企业级监控与阻断平台。

**核心设计原则（不封禁全网 22 / 80 / 443）**：
- 普通浏览器网页访问（80/443）与正常运维 SSH（`ssh -p 22222 root@my-vps`、`scp`、`sftp`）**100% 直连公网放行**；
- 已知公共代码托管平台（`KNOWN_SAAS_HOST`）默认**透明审计告警**；
- **个人自建 GitLab / Gitea 私服（裸 IP、自定义非标 SSH/HTTP/HTTPS 端口、`~/.ssh/config` 别名、未知外部域名）默认蜜罐阻断取证**：不向个人私服发送任何字节，先完整解包留证再阻断推送！

详细架构与防绕过纵深设计见：[docs/ARCHITECTURE_DESIGN.md](docs/ARCHITECTURE_DESIGN.md)。

## 核心组件

| 二进制 | 职责 |
| :--- | :--- |
| `bin/gitgw` | 网关服务端（HTTPS MITM `:8080` + SSH Git 跳板 `:2222` + 管理控制台与 API `:9090`） |
| `bin/gitgw-git` | 防篡改 Git CLI 垫片：拦截 `-c http.proxy=""` / `NO_PROXY=*` / `GIT_SSH_COMMAND` 绕过并透传篡改告警 |
| `bin/gitgw-ssh` | 双模智能 SSH 垫片：非 Git 运维 SSH 直连原生 `ssh` 放行；Git SSH 通过 `ssh -G` 解析自定义端口与别名走网关 |
| `bin/gitgw-agent` | 终端守护服务：同步合并证书 `ca-bundle.crt`、自动自愈被篡改的 Git 配置、查杀直连推送旁路进程、上报心跳 |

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
# 运行全部单元测试与真实 git 客户端端到端测试（含个人自定义端口 GitLab 阻断与防绕过垫片）
go test -count=1 -v -race ./...

# 运行沙箱一键冒烟验证
./scripts/demo_sandbox.sh --once
```
