# GitGateway 操作手册与安全看板平台使用指南

**GitGateway 已内置完整的可视化 SecOps 看板平台（Web Console）**，直接随网关服务端 `bin/gitgw` 一体化运行（默认监听 `http://127.0.0.1:9090`），无需单独启动后端数据库或额外前端服务器。

---

## 第 1 章：可视化安全看板平台（SecOps Console）

启动 `bin/gitgw` 后，用浏览器访问 **`http://<网关IP>:9090`** 即可打开安全看板平台（前后端静态资源位于 `web/dist/`，由网关直接托管）。看板左侧导航栏包含 **5 个核心功能页面**，用于实时查看所有抓取与阻断到的代码外传信息：

### 1.1 监控态势总览（Dashboard）
- **核心 KPI 卡片**：
  - **累计审计 / 已阻断私服**：展示捕获的外部推送总次数及被蜜罐拦截的个人私服推送次数；
  - **待处置安全告警**：高亮显示未关闭的高危/严重告警数量；
  - **累计解包代码流量**：统计网关已还原分析的 Packfile 代码总字节数；
  - **在线终端守护 Agent**：实时显示最近 60 秒内有心跳上报的研发终端数量。
- **分布与高频仓库**：直观展示 `HTTPS`、`SSH`、`GIT_LFS`、`SSH_OVER_443`、`ENDPOINT_AGENT` 五类通道及风险等级（`CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `CLEAN`）分布，并列出 **Top 6 高频外部目标仓库**。
- **最新事件流**：直接点击任意推送记录即可弹出 **Packfile 深度解包详情抽屉**。

### 1.2 Push 审计检索 & Packfile 深度解包详情抽屉
进入「**Push 审计检索**」页面，可按 **协议类型**、**风险等级** 或 **关键词**（仓库 URL、员工账号、设备名、Commit 邮箱、文件路径）过滤历史外传记录（支持每页 50 条分页翻页）。

点击任意一条记录的「**解包详情**」，右侧会展开深度取证抽屉，可查看完整还原的信息：
1. **四维实名归属卡片**：同时展示「员工/代理账号」「终端设备标识（`主机名/用户名`）」「源 IP / 外部平台账号」「推送耗时 / Packfile 体积」以及「阻断状态（`已阻断 BLOCKED` / `透明审计`）」。
2. **引用分支变更（`pkt-line Ref Updates`）**：展示本次推送修改的分支与前后 Commit OID（`old_oid → new_oid`）。
3. **命中风险规则与证据高亮**：逐条列出触发的风险（如内部仓库指纹、企业邮箱、AWS/阿里云 AK、私钥头、`终端防绕过篡改尝试`）及脱敏后的证据文本。
4. **解包文件与源码在线预览 + Commit 历史 Tab**：
   - **解包文件 Tab**：左侧为完整还原出的目录文件路径树（如 `src/service.go`、`.env`、或增量推送提取出的 `<incremental-delta-base:...>` 片段），右侧为深色代码预览器，**可直接查看员工外传或试图外传的源代码内容**；
   - **Commit 提交历史 Tab**：展示每次推送包含的全部 Commit Hash、Author 姓名与邮箱、Parent Hash 及 Commit Message。

### 1.3 风险告警处置与 Webhook 联动
进入「**风险告警处置**」页面：
- **告警闭环**：对每条 `MEDIUM` / `HIGH` / `CRITICAL` 告警，安全人员可填写核查备注，并执行 **「确认跟进（ACKNOWLEDGED）」「标记已处置（RESOLVED）」「标记误报（FALSE_POSITIVE）」**，同时可一键跳转到关联的 Push 解包详情。
- **Webhook 实时推送**：支持配置飞书、企业微信、钉钉或 SIEM 的 Webhook 地址与最低触发等级（`MEDIUM` / `HIGH` / `CRITICAL`），并提供 **「测试通知」** 按钮立即验证连通性。

### 1.4 DLP 规则、私服阻断与内部仓库代码指纹
进入「**DLP 规则与代码指纹**」页面，支持热更新全部策略（立即生效，无需重启网关）：
1. **个人自建 GitLab / 非标端口私服防护策略**（页面顶部红色卡片）：
   - 可随时切换处置动作：**「蜜罐阻断并取证 (`BLOCK`)」** 或 **「仅透明审计告警 (`AUDIT`)」**；
   - 可独立开关 4 个检测维度：**拦截裸 IP 推送**、**拦截自定义 SSH 端口（≠22）**、**拦截非标 HTTP/HTTPS 端口**、**拦截未报备未知外部域名**。
2. **DLP 检测规则 Tab**：可开关内置规则（企业邮箱域、AWS AK、阿里云 AK、RSA/OpenSSH/EC 私钥头、口令硬编码、机密声明、`.env`/`*.pem` 文件名），也可新增自定义 `REGEX` / `KEYWORD` / `FILENAME` / `EMAIL_DOMAIN` 规则。
3. **内部仓库代码指纹 Tab**：录入公司内部核心仓库的 **根 Commit SHA** 或 **内部包路径标识**（如 `git.corp.internal/`）。获取内部仓库根 Commit Hash 的命令：
   ```bash
   git -C /path/to/internal-repo rev-list --max-parents=0 HEAD
   ```
   一旦有员工将内部项目克隆或改名后推送到外部仓库（哪怕只推了一个派生分支），网关命中历史 Parent/Commit Hash 立即触发 **`CRITICAL`** 告警。
4. **直通与仓库白名单 Tab**：支持配置四类条目：
   - `INTERNAL_HOST`：企业内网 Git 域名（如 `*.corp.internal`），直通免解密且免拦截；
   - `PASSTHROUGH_HOST`：TLS 免解密直通域名（如 `ocsp.digicert.com`）；
   - `KNOWN_SAAS_HOST`：已知公共平台域名（默认已内置 `github.com`、`ssh.github.com`、`gitlab.com`、`gitee.com`、`bitbucket.org`、`codeberg.org`、`e.coding.net`），保持透明审计模式；
   - `APPROVED_REPO`：已审批报备的开源共建外部仓库（如 `github.com/myorg/public-sdk`），推送到此仓库不报“未报备外部仓库”告警。

### 1.5 终端接入与证书下发中心
进入「**终端接入与证书下发**」页面：
- **终端守护 Agent 在线监控**：展示已接入终端的在线/离线状态、主机名、员工名、OS/架构、IP、垫片就绪状态、配置自愈篡改次数、直连旁路查杀次数及最近心跳时间。
- **CA 证书下载**：展示 `GitGateway Enterprise Root CA` 的 SHA-256 指纹与有效期，提供 **Root CA (`ca.crt`)** 与 **防断网合并证书包 (`ca-bundle.crt`)** 一键下载。
- **一键部署脚本**：按平台提供参数化渲染好的 **Windows AD 域控 GPO 脚本**、**macOS / Linux MDM 脚本** 及 **本地沙箱单次实测命令**。

---

## 第 2 章：5 分钟本地快速启动与真实效果体验

以下步骤可在单机上直接编译启动，在不改动你本机 `~/.gitconfig` 的前提下完整体验看板效果。

### 2.1 编译前后端与启动网关

```bash
cd <仓库根目录>

# 1. 构建看板前端页面 (产出到 web/dist/)
cd web && npm install && npm run build && cd ..

# 2. 编译服务端与 Tier-B 终端组件
mkdir -p bin
go build -o bin/gitgw ./cmd/gitgw
go build -o bin/gitgw-ssh ./cmd/gitgw-ssh
go build -o bin/gitgw-git ./cmd/gitgw-git
go build -o bin/gitgw-agent ./cmd/gitgw-agent

# 3. 启动网关 (数据保存在 ./data，看板运行在 :9090)
./bin/gitgw --proxy-addr :8080 --ssh-addr :2222 --admin-addr :9090
```

浏览器打开 **`http://127.0.0.1:9090`** 即可看到看板控制台。

### 2.2 在沙箱中模拟一次真实推送（无需真实外网 Git 账号）

打开第二个终端执行以下命令：

```bash
cd <仓库根目录>

# 1. 运行单次 Agent 心跳，让看板「终端接入与证书下发」出现当前电脑在线记录
./bin/gitgw-agent --once --admin-url http://127.0.0.1:9090 --git-shim ./bin/gitgw-git --ssh-shim ./bin/gitgw-ssh

# 2. 下载合并证书包
curl -s http://127.0.0.1:9090/api/v1/enroll/ca-bundle.crt -o /tmp/gitgw-ca-bundle.crt

# 3. 准备一个带敏感代码和企业邮箱的测试仓库，并尝试通过防篡改垫片向个人裸 IP/非标端口推代码
mkdir -p /tmp/test-leak-repo && cd /tmp/test-leak-repo
git init -b main
cat <<'EOF' > .env
DB_PASSWORD='prod_db_password_9988'
EOF
cat <<'EOF' > cloud.go
package main
const AwsAccessKey = "AKIAIOSFODNN7EXAMPLE"
EOF
git add .
GIT_AUTHOR_NAME="Zhang San" GIT_AUTHOR_EMAIL="zhangsan@corp.com" \
GIT_COMMITTER_NAME="Zhang San" GIT_COMMITTER_EMAIL="zhangsan@corp.com" \
git commit -m "test external push"

# 4. 模拟员工使用 -c http.proxy="" 绕过，向自定义端口个人私服推代码
REPO_ROOT="$(pwd)" # 或替换为实际仓库根目录绝对路径
GITGW_PROXY_URL=http://127.0.0.1:8080 \
GITGW_CA_BUNDLE=/tmp/gitgw-ca-bundle.crt \
GITGW_DEVICE="DEV-PC/zhangsan" \
"$REPO_ROOT/bin/gitgw-git" -c http.proxy="" push https://127.0.0.1:8443/dev/personal-gitlab.git main || true
```

回到浏览器刷新 **`http://127.0.0.1:9090`**：
- 在 **监控态势总览** 中会看到推送与阻断次数 +1、在线终端 +1；
- 在 **Push 审计检索** 点击这条 `已阻断 BLOCKED` 记录，即可看到 **被拦截的源码 `.env` 和 `cloud.go` 全文**、**企业邮箱 `zhangsan@corp.com`**、**AWS Key** 以及 **「终端防绕过篡改尝试」** 证据（同时本地并没有向 `127.0.0.1:8443` 外传任何数据）。

> 如需运行完整的端到端自动化测试集（包含真实本地 HTTPS/SSH Git 服务端）：
> ```bash
> cd <仓库根目录> && go test -count=1 -v -race ./...
> ```

---

## 第 3 章：服务端生产部署与参数参考

### 3.1 跨平台交叉编译

由于 SQLite 使用纯 Go 实现（`modernc.org/sqlite`），全套组件均可零 CGO 依赖跨平台编译：

```bash
cd <仓库根目录>
mkdir -p dist

# 1. Linux amd64 服务端（网关主机部署）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/gitgw-linux-amd64 ./cmd/gitgw

# 2. Windows amd64 终端三件套（AD GPO 分发到研发 Windows PC）
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o dist/gitgw-git.exe ./cmd/gitgw-git
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o dist/gitgw-ssh.exe ./cmd/gitgw-ssh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o dist/gitgw-agent.exe ./cmd/gitgw-agent

# 3. macOS arm64 (Apple Silicon) / amd64 终端三件套（MDM 分发到研发 Mac）
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o dist/gitgw-git-darwin-arm64 ./cmd/gitgw-git
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o dist/gitgw-ssh-darwin-arm64 ./cmd/gitgw-ssh
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o dist/gitgw-agent-darwin-arm64 ./cmd/gitgw-agent
```

### 3.2 `gitgw` 网关服务端命令行参数与环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--proxy-addr` | `GITGW_PROXY_ADDR` | `:8080` | HTTPS MITM 显式正向代理监听地址 |
| `--ssh-addr` | `GITGW_SSH_ADDR` | `:2222` | 内置 SSH Git 跳板监听地址 |
| `--admin-addr` | `GITGW_ADMIN_ADDR` | `:9090` | SecOps 看板控制台与 REST API 监听地址 |
| `--public-host` | `GITGW_PUBLIC_HOST` | `127.0.0.1` | 渲染到域控/MDM 下发脚本中的网关对外域名或 IP（**生产部署务必设为网关内网域名/IP，如 `gitgw.corp.internal`**） |
| `--data-dir` | `GITGW_DATA_DIR` | `./data` | 存放 SQLite 库（`gitgw.db`）、Root CA（`certs/ca.crt`, `ca.key`）及 SSH 主机密钥（`certs/ssh_host_ed25519_key`） |
| `--web-dist` | `GITGW_WEB_DIST` | `./web/dist` | 编译后的看板前端静态资源目录 |
| `--corp-domains` | `GITGW_CORP_DOMAINS` | `corp.com,company.com,internal.local` | 企业内部邮箱域名（逗号分隔） |
| `--max-inspect-bytes` | `GITGW_MAX_INSPECT_BYTES` | `67108864` (64MB) | 单次推送内存旁路解包上限（超限自动截断缓冲区并 Fail-Open 放行） |
| `--upstream-insecure-skip-verify` | `GITGW_UPSTREAM_INSECURE` | `false` | 是否允许网关连接自签证书的上游（仅本地沙箱测试设为 `true`，生产环境保持 `false`） |
| `--upstream-ssh-fallback-key` | `GITGW_UPSTREAM_SSH_FALLBACK_KEY` | 空 | 可选回退 SSH 私钥路径（正常通过 Agent Forwarding 使用终端自身私钥） |
| `--trusted-proxy-mode` | `GITGW_TRUSTED_PROXY_MODE` | `false` | 启用可信联动代理模式（**仅限**与 `ssserver` 隔离同机部署时开启，信任外层 `X-GitGW-Client-IP` 等身份头并强化 SNI/目标一致性校验与上游 CIDR 防护） |
| `--upstream-forbidden-cidrs` | `GITGW_UPSTREAM_FORBIDDEN_CIDRS` | 可信模式下默认：`127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10,0.0.0.0/8`（非可信模式默认空） | 可信代理模式下禁止网关代拨的上游 CIDR 列表（逗号分隔），设为 `none` 可显式关闭 |
| `--admin-allowed-origin` | `GITGW_ADMIN_ALLOWED_ORIGIN` | 空（默认不返回通配 CORS 头） | 管理 API 允许的显式 CORS Origin（如按需开放跨域调试时配置） |

### 3.3 `gitgw-agent` 终端守护服务参数

| 参数 | 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--admin-url` | `GITGW_ADMIN_URL` | `http://127.0.0.1:9090` | 网关管理 API 地址 |
| `--proxy-url` | `GITGW_PROXY_URL` | `http://127.0.0.1:8080` | 网关 HTTPS 代理地址 |
| `--ssh-addr` | `GITGW_SSH_SERVER` | `127.0.0.1:2222` | 网关 SSH 跳板地址 |
| `--agent-dir` | `GITGW_AGENT_DIR` | `./gitgw-agent-data` | 本地状态与同步的 `ca-bundle.crt` 存放目录 |
| `--gitconfig` | `GITGW_MONITORED_GITCONFIG` | 空 | 受控系统 `gitconfig` 文件路径（设置后启用篡改检测与自动自愈，如 `C:\Program Files\Git\etc\gitconfig` 或 `/etc/gitconfig`） |
| `--git-shim` | `GITGW_GIT_SHIM` | 空 | 已部署的 `gitgw-git` 垫片路径 |
| `--ssh-shim` | `GITGW_SSH_SHIM` | 空 | 已部署的 `gitgw-ssh` 垫片路径 |
| `--bypass-hosts` | `GITGW_BYPASS_HOSTS` | `*.corp.internal` | 内网直连域名白名单（逗号分隔） |
| `--kill-unproxied-push` | — | `false` | 是否主动终止绕过垫片直连外部的 `ssh ... git-receive-pack` 进程 |
| `--heartbeat` | — | `15s` | 心跳上报周期 |
| `--poll` | — | `2s` | 配置自愈与进程巡检周期 |
| `--once` | — | `false` | 执行单次同步、自愈、巡检与心跳后退出 |

### 3.4 Linux 生产环境 `systemd` 部署示例与防火墙端口矩阵

将 `dist/gitgw-linux-amd64` 拷贝至 `/opt/gitgateway/gitgw`，`web/dist` 拷贝至 `/opt/gitgateway/web/dist`，创建 `/etc/systemd/system/gitgateway.service`：

```ini
[Unit]
Description=GitGateway Code Exfiltration Monitoring Gateway
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/gitgateway
ExecStart=/opt/gitgateway/gitgw \
  --proxy-addr :8080 \
  --ssh-addr :2222 \
  --admin-addr :9090 \
  --public-host gitgw.corp.internal \
  --data-dir /var/lib/gitgateway \
  --web-dist /opt/gitgateway/web/dist \
  --corp-domains yourcompany.com
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

**网络与防火墙放行要求（无需封堵全网 22/80/443）：**

| 端口 | 源地址 | 目的地址 | 用途 |
| :--- | :--- | :--- | :--- |
| `TCP 8080` | 研发办公网 / VPN 网段 | GitGateway 服务器 | Git HTTPS MITM 代理端口 |
| `TCP 2222` | 研发办公网 / VPN 网段 | GitGateway 服务器 | Git SSH 跳板代理端口 |
| `TCP 9090` | **仅安全团队管理网段**（`ca.crt`/`ca-bundle.crt` 和 `/api/v1/agent/*` 可开放给研发网段或通过 Nginx 拆出只读端点） | GitGateway 服务器 | SecOps 看板控制台与 Agent 上报口 |
| 出网 `TCP 443/22` | GitGateway 服务器 | 公网 Git 托管平台 | 网关代为访问 GitHub / GitLab.com / Gitee 等 |

> **备份建议**：所有配置、证书与历史审计均在 `--data-dir`（`gitgw.db` + `certs/`）中，定期对 `/var/lib/gitgateway` 做热备（SQLite 可用 `sqlite3 gitgw.db ".backup gitgw-bak.db"`）即可完整保留 CA 根证书与审计历史。
>
> **Shadowsocks 同机联动部署**：如需在受控 Linux 出口机上与二开的 `shadowsocks-python/` 同机联动并启用灰度控制，请直接参考 [docs/LINUX_DEPLOYMENT_AND_PILOT.md](LINUX_DEPLOYMENT_AND_PILOT.md) 与 [scripts/deploy_linux.sh](../scripts/deploy_linux.sh)。

---

## 第 4 章：研发个人 PC 终端接入操作手册（档位 B）

### 4.1 接入原则与安全体验验证
接入后研发终端具备以下特征：
1. **日常上网不受影响**：浏览器访问任意 80/443 网站直连公网，不走网关；
2. **个人服务器 SSH 运维不受影响**：`ssh -p 22222 root@my-vps`、`scp`、`sftp`、`VS Code Remote-SSH` 等非 Git 命令由 `gitgw-ssh` 识别后直接调用系统原生 `ssh` 直连；
3. **内网 GitLab 全直连**：匹配 `--bypass-hosts`（如 `*.corp.internal`）的仓库自动绕过代理与跳板；
4. **防绕过与私服阻断**：任何针对外网仓库的 `git push`（含 `-c http.proxy=""`、`NO_PROXY=*`、`http.<url>.proxy=`、`~/.ssh/config` 自定义端口别名）均被强制收口至网关审计或阻断。

### 4.2 Windows 终端（AD 域控 GPO + 软件分发）
1. 在启动 `gitgw` 时务必指定 `--public-host <网关域名或IP>`；
2. 打开看板 `http://<网关IP>:9090` → **「终端接入与证书下发」** → 选择 **「Windows AD 域控 GPO 脚本」**；
3. 通过软件分发工具或域控文件共享将 `gitgw-git.exe`（改名或硬链为 `shims\git.exe`）、`gitgw-ssh.exe`（`shims\ssh.exe` + `shims\gitgw-ssh.exe`）、`gitgw-agent.exe` 分发至 `C:\ProgramData\GitGateway\`；
4. 将 `C:\ProgramData\GitGateway\shims` 置于系统 `PATH` 环境变量的最前面（优先于 `C:\Program Files\Git\cmd`）；
5. 在 AD 域控创建 GPO 计算机开机启动脚本，运行页面生成的 PowerShell 脚本（会自动导入企业 Root CA 到计算机根证书库、配置 `http.sslBackend schannel`、`core.sshCommand`、JetBrains JRE `cacerts` 并注册启动 `GitGatewayAgent` 系统服务）。

### 4.3 macOS / Linux 终端（MDM 下发）
1. 打开看板 → **「终端接入与证书下发」** → 选择 **「macOS / Linux MDM 脚本」**；
2. 通过 MDM 安装包将 `gitgw-git`、`gitgw-ssh`、`gitgw-agent` 放入 `/usr/local/bin/`；
3. 推送并执行页面生成的 Bash 部署脚本，脚本会自动：
   - 下载 `ca.crt` 并导入系统钥匙串；
   - 下载合并版证书包 `ca-bundle.crt` 并配置 `http.sslCAInfo`；
   - 在 `/usr/local/opt/gitgateway/shims/` 创建 `git`、`ssh` 垫片软链并写入 `/etc/paths.d/01-gitgateway`；
   - 在 macOS 上写入 `/Library/LaunchDaemons/com.gitgateway.agent.plist` 并用 `launchctl bootstrap` 拉起 `gitgw-agent` 常驻守护。

---

## 第 5 章：常见问题排查与应急回退（Troubleshooting）

| 现象 / 问题 | 原因定位 | 解决办法 |
| :--- | :--- | :--- |
| 访问某外部普通网站或内部 GitLab 报 `SSL certificate problem` | 误将 `http.sslCAInfo` 指向了单独的 `ca.crt` 而不是合并包 `ca-bundle.crt`，或企业内网 Git 域名未加直通白名单 | 1. 确认 Git 使用 `http.sslBackend schannel`（Win）或合并包 `ca-bundle.crt`（macOS/Linux）；<br>2. 在看板「DLP 规则与代码指纹 → 直通与仓库白名单」添加内网域名到 `INTERNAL_HOST`，并在终端 `--bypass-hosts` 中加入该域名。 |
| 员工推 GitHub 报错 `Permission denied (publickey)` | 私钥放在 `ssh-agent` 中或使用了有口令保护的私钥 | 请确认使用的是最新编译的 `gitgw-ssh`（会自动检测 `SSH_AUTH_SOCK` 并优先透传本地 Agent 签名，私钥不出终端）。 |
| 员工使用 `git push` 报错 `fatal: ssh variant 'simple' does not support setting port` | Git 未设置 `ssh.variant = ssh` | 确认 `git config --system ssh.variant ssh` 已配置（`gitgw-git` 垫片会自动强制注入该参数）。 |
| 某开源协同项目需要经常往 GitHub 推送且不希望每次报「未报备外部仓库」 | 该外部仓库尚未加入白名单 | 在看板 **「DLP 规则与代码指纹 → 直通与仓库白名单」** 新增 `APPROVED_REPO`（例如 `github.com/myorg/public-sdk`）。 |
| 测试或异常情况下需要临时将某个终端回退到直连状态 | — | 停止 `gitgw-agent` 服务，移除 `/etc/paths.d/01-gitgateway`（或移走 `shims` 目录），并清理系统配置：<br>`git config --system --unset http.proxy; git config --system --unset https.proxy; git config --system --unset core.sshCommand` |
