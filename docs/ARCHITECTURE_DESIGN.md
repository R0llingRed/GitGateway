# 企业级 Git 代码防外泄监控网关（GitGateway）架构设计方案（档位 B 终端协同版）

## 1. 背景与核心设计约束

### 1.1 业务需求与办公网约束
企业需在研发个人 PC 上持续监控与阻断代码向外部平台外传，且必须同时满足以下实际网络约束：
1. **不能一刀切封禁开发机直连公网 22 端口**：研发人员日常需要通过 SSH 连接个人云主机、测试环境或跳板机进行运维，必须放行普通交互式 SSH / SCP / VS Code Remote-SSH（包含自定义 SSH 端口）。
2. **不能封禁或全量劫持普通 80/443 上网流量**：面对普通开发 PC，浏览器访问网页、IM 软件、系统更新等 80/443 流量必须保持直接出网，不可因代码监控影响日常办公网络。
3. **重点防堵个人自建 GitLab / Gitea 私服（含自定义端口）**：允许对已知公共代码平台（如 GitHub / GitLab.com / Gitee，或已报备开源仓库）进行透明审计告警，但**必须精准识别并阻断向个人 VPS 裸 IP、自定义非标 SSH/HTTP/HTTPS 端口或未知外部域名自建的 GitLab 私服推代码**。

### 1.2 原思路评审：“域控下发系统证书 + 指定 Git 证书”

| # | 原思路缺口与风险 | 档位 B 终端协同补齐方案 |
| :--- | :--- | :--- |
| 1 | **仅有证书不改变路由，清空本地代理即可绕过** | 下发 **防篡改 Git Shim (`gitgw-git`)** + **终端守护 Agent (`gitgw-agent`)** + **系统级内核/扩展驱动（WFP/NETransparentProxy）**，在终端侧精准锁定 Git 进程与 `git-receive-pack` 流量强行引流，普通浏览器与运维 SSH 全直连。 |
| 2 | **SSH 协议及个人自建 GitLab 自定义 SSH 端口盲区** | 升级 **`gitgw-ssh` 双模智能垫片**：若为普通运维 SSH（如 `ssh -p 22222 root@vps`）则**直接交由系统原生 `ssh` 直连放行**；一旦检测到 Git 传输指令（`git-receive-pack`），调用 `ssh -G` 解析 `~/.ssh/config` 别名与自定义端口（如 `Port 22222`），强制路由至 `GitGateway:2222`。 |
| 3 | **个人自建 GitLab 阻断导致“拿不到推送内容证据”** | 在 `GitGateway` 的 HTTPS MITM 与 SSH 跳板内置 **“取证蜜罐阻断（Forensic Honeypot Blocking）”**：不向个人私服发送任何字节，先由网关模拟空仓接收客户端流出的 `pkt-line + PACK`，完整解包落库并标为 `BLOCKED` + `CRITICAL` 告警，再向终端返回阻断错误使 `git push` 失败。 |
| 4 | **直接替换 `http.sslCAInfo` 会导致直通 HTTPS 断网** | Windows 域控导入系统根证书后配置 `http.sslBackend schannel`；macOS/Linux 由 `gitgw-agent` 自动同步并维持**「系统公共 CA + 企业 Root CA」合并包 `ca-bundle.crt`**。 |
| 5 | **本地修改 `.gitconfig` / 环境变量逃逸** | `gitgw-git` 在子命令前追加高优先级 `-c` 覆盖用户 `-c http.proxy=""` 并上报 `X-GitGW-Tamper`；`gitgw-agent` 持续巡检修复配置漂移并主动查杀未走网关的直连 `git-receive-pack` 进程。 |

---

## 2. 档位 B 总体系统架构

```mermaid
flowchart TB
    subgraph Endpoints["研发个人 PC（域控 / 软件下发 · 不封全网 22/80/443）"]
        Browser["浏览器 / IM / 系统更新<br/>(普通 80/443 直连公网)"]
        DevOpsSSH["ssh -p 22222 root@my-vps<br/>(非 Git 运维 SSH 直连放行)"]

        subgraph TierB["GitGateway Tier-B 终端防护套件"]
            GitShim["gitgw-git 防篡改垫片<br/>• 识别 -c proxy='' / NO_PROXY=* 篡改<br/>• 子命令前强注最高优先级 -c 代理与 CA"]
            SSHShim["gitgw-ssh 双模智能垫片<br/>• 非 Git 指令直接 exec 原生 ssh 放行<br/>• Git 指令调用 ssh -G 解析别名/自定义端口"]
            Agent["gitgw-agent 守护服务<br/>• 自动同步 ca-bundle.crt<br/>• 监测并自愈 .gitconfig 篡改<br/>• 查杀未走网关的直连推送进程 & 心跳上报"]
            KernelHook["生产态内核/系统扩展强化<br/>Win: WFP (ALE_AUTH_CONNECT) + ETW<br/>macOS: EndpointSecurity + TransparentProxy"]
        end
    end

    subgraph Gateway["GitGateway 统一监控与阻断网关"]
        HTTPSProxy["HTTPS MITM 代理 (:8080)<br/>• 动态签发域名/裸 IP 叶子证书<br/>• 自签上游 TLS 识别 · SSH-over-443 探测"]
        SSHBastion["SSH Git 跳板 (:2222)<br/>• Agent Forwarding (私钥不出 PC)<br/>• 非 Git Shell 命令拒绝"]
        Guard{"私服识别与分类引擎<br/>裸 IP / 非标 SSH(≠22) / 非标 HTTP / 未知域名"}
        Honeypot["取证蜜罐阻断器<br/>0 字节发往私服 · 接收 PACK 完整取证"]
        Audit["PACK v2 解包 & DLP / 代码指纹引擎"]
        Store[("SQLite WAL / PostgreSQL<br/>审计 · 告警 · 终端 Agent 状态")]
    end

    subgraph Targets["外部目标分类处理"]
        SaaS["已知公共平台 (GitHub / GitLab.com / Gitee)<br/>→ 透明审计 + DLP/指纹告警"]
        PersonalGitLab["个人自建 GitLab / 裸 IP 私服 (含自定义端口)<br/>→ 蜜罐阻断 + 全量代码取证 + CRITICAL"]
    end

    Browser -->|"直连公网 80/443"| SaaS
    DevOpsSSH -->|"原生 ssh 直连自定义端口"| PersonalGitLab
    GitShim -->|"HTTPS Git / LFS"| HTTPSProxy
    GitShim --> SSHShim -->|"Git SSH (含自定义 Port)"| SSHBastion
    Agent -.->|"心跳 & 篡改/旁路告警"| Store

    HTTPSProxy --> Guard
    SSHBastion --> Guard
    Guard -->|"Known SaaS / Approved"| Audit
    Guard -->|"透明流式放行"| SaaS
    Guard -->|"Self-Hosted Blocked"| Honeypot --> Audit
    Honeypot -.->|"绝不建连 / 0 字节外传"| PersonalGitLab
    Audit --> Store
```

---

## 3. 个人自建 GitLab（含自定义端口）阻断与取证时序

```mermaid
sequenceDiagram
    participant Dev as 开发者 PC
    participant SSHShim as gitgw-ssh (双模垫片)
    participant GW as GitGateway SSH Bastion (:2222)
    participant Policy as SelfHostedGuard 策略引擎
    participant PrivateGL as 个人自建 GitLab (1.2.3.4:22222)

    Note over Dev,PrivateGL: 场景 A：正常运维 SSH（无 git-receive-pack）
    Dev->>SSHShim: ssh -p 22222 root@1.2.3.4 "docker ps"
    SSHShim-->>PrivateGL: 直接 exec 原生 ssh 直连放行（不经过网关）

    Note over Dev,PrivateGL: 场景 B：向个人自建 GitLab（~/.ssh/config 别名 + 自定义 22222 端口）推代码
    Dev->>SSHShim: git push my-private-gitlab:core/billing.git main
    SSHShim->>SSHShim: 调用 real-ssh -G 解析真实 HostName=1.2.3.4, Port=22222
    SSHShim->>GW: 连接 :2222 (GITGW_TARGET=git@1.2.3.4:22222)
    GW->>Policy: 判定目标 (裸 IP + 非标 SSH 端口 22222)
    Policy-->>GW: 命中拦截规则 → Action = BLOCK
    Note over GW,PrivateGL: 网关绝不向 1.2.3.4:22222 发起任何 TCP 连接
    GW-->>Dev: 蜜罐返回空仓 git-receive-pack 能力协商 (0000)
    Dev->>GW: 发送真实 pkt-line + PACK 代码包
    GW->>GW: 解包还原全部 Commit 与源码 → 写入审计库 (BLOCKED) + 触发 CRITICAL 告警
    GW-->>Dev: 返回 unpack [GitGateway 安全阻断] 并退出码 1（推送失败，代码零外泄）
```

---

## 4. 终端防绕过四层纵深设计（用户态原型 + 生产内核加固）

### 4.1 已落地的跨平台用户态防绕过组件（本平台直接编译交付）
1. **`cmd/gitgw-git`（防篡改 Git CLI 垫片）**：
   - 使用 `os.SameFile` 安全解析真实 `git` 路径，防止 PATH 劫持死循环；
   - 扫描用户参数与环境变量中的逃逸企图（`-c http.proxy=`、`-c core.sshCommand=`、`GIT_SSH_COMMAND`、`NO_PROXY=*`、`GIT_SSL_NO_VERIFY`、`GIT_CONFIG_NOSYSTEM`）；
   - 利用 Git 命令行 **“右侧 `-c` 参数覆盖左侧 `-c` 参数”** 的机制，在子命令（如 `push`）之前强行插入受控的代理、证书与 `ssh.variant=ssh` 参数，并将篡改证据通过 `X-GitGW-Tamper` / `GITGW_TAMPER` 透传给网关记录。
2. **`cmd/gitgw-ssh`（双模智能 SSH 垫片 + `ssh -G` 自定义端口解析）**：
   - 识别命令是否为 `git-receive-pack` / `git-upload-pack` / `git-upload-archive` / `git-lfs-authenticate`，非 Git 操作立即 `exec` 原生 `ssh` 直连；
   - Git 操作先调用 `real-ssh -G` 完整解析 `~/.ssh/config` 中的 `Host` 别名、`HostName`、自定义 `Port` 与 `IdentityFile`，再通过 Agent Forwarding（私钥不出终端）连入网关 SSH 跳板。
3. **`cmd/gitgw-agent`（终端守护服务）**：
   - 定时从网关同步合并版 `ca-bundle.crt`；
   - 持续巡检并自动修复被员工手动改坏的 Git 配置文件；
   - 轮询系统进程列表，若发现未通过 `gitgw-ssh` / 网关代理而直接发起的 `ssh ... git-receive-pack` 推送进程，支持实时终止（`KillUnproxiedPush`）并向控制台上报 `CRITICAL` 绕过告警；
   - 定期发送设备心跳，控制台可实时查看研发终端在线率与篡改统计。

### 4.2 生产态内核级加固蓝图（应对高对抗场景）
在具备内核驱动签名与 MDM 授权的企业生产环境下，可在 `gitgw-agent` 中对接系统原生拦截层，实现即使用户自带绿色版/免安装版 `git.exe` 或 `curl` 也无法绕过：
- **Windows**：基于 **WFP (`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`)** 挂载进程级重定向过滤器，结合 **ETW (`Microsoft-Windows-Kernel-Process`)** 监听进程命令行。仅当进程为 `git*.exe`（或携带 `git-receive-pack` 的 `ssh.exe`）且目标非内网白名单时，在内核传输层将连接透明重定向至本地代理转发至 `GitGateway`。
- **macOS**：基于 **`EndpointSecurity` (`ES_EVENT_TYPE_NOTIFY_EXEC`)** 识别携带 `git-receive-pack` 的进程与目标 IP，配合 **`NETransparentProxyProvider`**（Network Extension）按进程签名透明接管外网 Git 流量，普通浏览器与运维 `ssh` 零干预直通。

---

## 5. 四维实名溯源与分级管控策略

- **四维实名关联**：源 IP + `X-GitGW-Device`（终端主机名/域账号）+ 外部仓库账号/Token 指纹 + 解包后的 `Commit Author Email`。
- **分级响应**：
  - **已知公共平台（`KNOWN_SAAS_HOST`）或已报备开源仓库（`APPROVED_REPO`）**：默认**透明审计（`AUDIT`）**，仅在命中内部仓库 Commit 指纹、企业邮箱或高危凭据时触发告警与 Webhook 通知；
  - **个人自建 GitLab / 裸 IP / 自定义非标端口 / 未知外部域名（`SelfHostedGuard`）**：默认启用 **蜜罐阻断（`BLOCK`）**，在控制台可随时按需切换开关与子项策略（裸 IP、非标 SSH 端口、非标 HTTP/HTTPS 端口、未知域名）。

---

## 6. 扩展部署模式与相关文档

除上述 Tier-B 终端协同架构外，本仓库已支持 **Shadowsocks 出口联动模式**（`shadowsocks-python/` + `--trusted-proxy-mode`），相关设计、部署与运维文档如下：
- [SHADOWSOCKS_GITGATEWAY_INTEGRATION.md](SHADOWSOCKS_GITGATEWAY_INTEGRATION.md)：Shadowsocks 出口分流规则、可信代理校验与异常处理边界；
- [LINUX_DEPLOYMENT_AND_PILOT.md](LINUX_DEPLOYMENT_AND_PILOT.md)：Ubuntu 24.04 同机部署、灰度试点与回退操作手册；
- [OPERATION_GUIDE.md](OPERATION_GUIDE.md)：SecOps 可视化看板使用指南、参数参考与终端接入说明；
- [ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md)：千人规模容量估算、代码审计限制与演进方案。
