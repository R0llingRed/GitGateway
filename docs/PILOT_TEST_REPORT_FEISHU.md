# GitGateway + Shadowsocks-Python 实机部署测试报告

> 说明：本文档专为飞书云文档导入排版优化。建议通过飞书「新建 → 导入为在线文档」上传本 `.md` 文件，再按引用块提示直接粘贴对应截图；拓扑图请参考 2.2 节说明使用飞书原生 `/文本绘图` 渲染。

| 项目 | 内容 |
| :--- | :--- |
| 测试日期 | 2026-12-22 ~ 2026-12-23 |
| 测试人员 | <填写测试人员> |
| 服务端环境 | Oracle Cloud Ampere ARM64（aarch64）/ Ubuntu 24.04 / systemd / Python 3.12 / OpenSSL 3 |
| 客户端环境 | Windows PC（PowerShell + Git Bash + Git for Windows + 本地 Shadowsocks 客户端 / local.py + gitgw-ssh.exe） |
| 节点与账号 | node_id: ss-sg-arm2 / 灰度端口: 10001 / 映射员工: zhangsan |
| 代码基线 | GitGateway（含 shadowsocks-python 联动与 --trusted-proxy-mode，commit <填写实际 commit>） |
| 测试结论 | ☐ 通过 / ☐ 部分通过 / ☐ 不通过 |

## 一、测试目标与覆盖边界

### 1.1 测试目标

1. 验证 GitGateway 与二开 shadowsocks-python 在 Oracle Cloud ARM64（Ubuntu 24.04）上通过 `scripts/deploy_linux.sh` 一键打包部署与 systemd 托管运行是否正常；
2. 验证不修改 OCI 安全组、`iptables`、`ufw` 的前提下，通过 SSH 端口转发打通业务流量、SSH 跳板与管理面；
3. 验证 `gitgwctl gray` 单端口灰度分流：未启用时走原 SS 路径，启用后仅精准命中 `https_hosts`（如 `github.com`）的 TCP 443 连接进入网关 MITM 换证，普通站点保持原证书；
4. 验证 HTTPS 通道真实 Git Push 经 GitGateway 转发后，能完整解包 Commit 与源码、正确记录实名归属（员工、节点端口、源 IP）并命中 DLP 告警；
5. 验证两条 SSH 通道机制：
   - 通道一（Shadowsocks 联动拒连）：通过真实 `ssh` / `git` 协议访问 `ssh_targets`（`github.com:22`、`ssh.github.com:443`）时，由 `sslink` 直接拒绝连接并记录日志；
   - 通道二（GitGateway 内置 `:2222` SSH 跳板 + `gitgw-ssh.exe`）：验证个人自建私服（裸 IP / 非标端口）蜜罐阻断取证、GitHub SSH 真实推送透明审计，以及普通运维 SSH 零干扰直连放行；
6. 验证 `gitgwctl rollback` 回退、服务停用及 Windows 客户端无侵入零残留清理。

### 1.2 覆盖边界说明

- 本次验证采用 SSH 端口转发加单次 `git -c` 命令的无侵入模式，仅代表功能实测，未覆盖千人并发压测、真实公网直连吞吐、UDP/QUIC 及宿主机重启自启恢复；
- `sslink` 域名分流仅覆盖客户端以域名方式提交（如 `socks5h://`）且精确命中 `https_hosts` 的 TCP 443 流量；命中域名的普通网页同样会经过网关换证；
- 命中 `ssh_targets` 的拒绝记录仅写入 `journalctl -u sslink` 服务日志，不会自动同步至 GitGateway 看板告警页；
- `:2222` SSH 跳板通道需终端协同配合 `gitgw-ssh` 垫片使用，纯 Shadowsocks 出口联动模式下默认由 `sslink` 直接拦截 `ssh_targets` 而不走 `:2222`。

相关参考文档：`docs/LINUX_DEPLOYMENT_AND_PILOT.md`、`docs/SHADOWSOCKS_GITGATEWAY_INTEGRATION.md`、`docs/ARCHITECTURE_DESIGN.md`、`docs/ENTERPRISE_ARCHITECTURE.md`。

## 二、测试环境与流量拓扑

### 2.1 环境与端口矩阵

| 节点 / 组件 | 地址与端口 | 用途说明 | 网络暴露范围 |
| :--- | :--- | :--- | :--- |
| Windows 测试 PC | 127.0.0.1:1080 | 本地 SOCKS5 入口（代理客户端或 local.py） | 仅本机 |
| Windows SSH 隧道 | 127.0.0.1:10001 -> server:10001 | 复用 SSH 22 端口转发 Shadowsocks 流量 | 仅本机 |
| Windows SSH 隧道 | 127.0.0.1:12222 -> server:2222 | 复用 SSH 22 端口转发 Git SSH 跳板流量 | 仅本机 |
| Windows SSH 隧道 | 127.0.0.1:19090 -> server:9090 | 复用 SSH 22 端口访问看板与下载 CA | 仅本机 |
| OCI ARM sslink | 0.0.0.0:10001（aes-256-gcm，双 Worker） | 二开 Shadowsocks 服务端与域名/SSH 分流 | 免改防火墙（经 SSH 隧道访问） |
| OCI ARM gitgw | 127.0.0.1:8080 | HTTPS MITM 代理（--trusted-proxy-mode） | 仅回环 |
| OCI ARM gitgw | 127.0.0.1:2222 | Git SSH 跳板（用于 TC-06 ~ TC-08 实测） | 仅回环 |
| OCI ARM gitgw | 127.0.0.1:9090 | SecOps 管理控制台、REST API 与 CA 下载 | 仅回环 |

### 2.2 流量拓扑图

> 飞书渲染方法：在飞书文档空行输入 `/文本绘图` → 选择 `Mermaid` → 将下方代码块内容粘贴进去，即可生成原生矢量流程图。

```mermaid
graph LR
  A["Windows Git 与 curl"] -->|"socks5h 传域名"| B["本地 SS 127.0.0.1:1080"]
  B -->|"SSH 隧道 :10001"| C["OCI sslink 10001/TCP"]
  C -->|"命中 https_hosts:443"| D["OCI gitgw 127.0.0.1:8080"]
  C -->|"命中 ssh_targets"| E["拒绝连接并记 sslink 日志"]
  C -->|"普通站点 example.org"| F["直连公网 原证书"]
  D -->|"转发与异步审计"| G["github.com"]
  D --> H["SQLite WAL gitgw.db"]
  I["Windows 浏览器 :19090"] -.->|"SSH 隧道 :9090"| D
  J["Windows gitgw-ssh.exe"] -->|"Git SSH 经隧道 :12222"| K["OCI gitgw SSH 跳板 :2222"]
  K -->|"私服裸 IP / 非标端口"| L["蜜罐阻断并全量取证"]
  K -->|"GitHub SSH 透明审计"| G
  K --> H
  J -->|"非 Git 运维 SSH"| M["原生 ssh 直连放行"]
```

纯文本示意（保底对照）：

```text
HTTPS 与 SS 联动通道：
  Windows (Git / curl / Git Bash ssh+connect, socks5h://)
    -> 本地 SS 客户端 (127.0.0.1:1080)
    -> SSH 隧道 (127.0.0.1:10001 -> OCI:10001)
    -> OCI sslink (10001/TCP, 双 Worker)
         |-- 命中 https_hosts:443 -> OCI gitgw (127.0.0.1:8080) -> github.com（异步审计写入 gitgw.db）
         |-- 命中 ssh_targets     -> 拒绝连接并记录 journalctl -u sslink
         |-- 普通站点             -> 直连公网（保持原证书）

SSH 跳板通道（TC-06 ~ TC-08）：
  Windows (gitgw-ssh.exe)
    |-- Git SSH 指令   -> SSH 隧道 (127.0.0.1:12222 -> OCI:2222) -> OCI gitgw SSH 跳板
    |                       |-- 裸 IP / 非标端口私服 -> 蜜罐阻断（零字节外发 + 全量取证写入 gitgw.db）
    |                       |-- github.com:22        -> 透明放行 + 异步审计写入 gitgw.db
    |-- 普通运维 SSH   -> 直接调用原生 ssh 直连放行（不经过网关）

管理面路径：
  Windows 浏览器 (127.0.0.1:19090)
    -> SSH 隧道 (127.0.0.1:19090 -> OCI:9090)
    -> OCI gitgw SecOps 控制台与 CA 下载
```

## 三、部署与环境准备步骤

### 3.1 ARM64 服务端部署与状态确认

在 OCI ARM 服务器 `sg-arm-2` 上确认架构为 `aarch64` 后，使用 `scripts/deploy_linux.sh` 执行首次安装（若服务器无 Go 1.27.1，则在构建机执行 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o gitgw ./cmd/gitgw` 后上传至仓库根目录再运行安装）：

```bash
cd ~/github/GitGateway
uname -m
sudo bash scripts/deploy_linux.sh install 10001 zhangsan ss-sg-arm2 example.com
```

检查服务状态、读取 `10001` 端口随机口令与新生成的 Root CA SHA-256 指纹：

```bash
sudo gitgwctl status
sudo jq -r '.port_password["10001"]' /etc/sslink/config.json
sudo openssl x509 -in /var/lib/gitgw/certs/ca.crt -noout -subject -fingerprint -sha256
```

关键记录值：

- CA SHA-256 指纹：`<填写实际指纹，勿填私钥>`
- 节点公网 IP：`140.245.xx.xx`（已建议补入 `/etc/sslink/config.json` 的 `forbidden_ip`，格式 `140.245.xx.xx/32`）
- 初始灰度集合 `enabled_ports`：`[]`（默认全不联动）

> 【此处插入截图 1】ARM 服务端部署完成与 gitgwctl status 输出（注意遮挡完整口令）

### 3.2 Windows 建立保活 SSH 端口转发隧道

在 Windows PowerShell 窗口 1 中建立端口转发（一次转发 `19090` 看板、`10001` SS 入口与 `12222` SSH 跳板，免改 OCI 安全组、`iptables` 或 `ufw`，并加入心跳保活参数防止长时测试断线）：

```powershell
while ($true) {
  Write-Host "[$(Get-Date -Format 'HH:mm:ss')] 正在建立 SSH 隧道..."
  ssh -i "$env:USERPROFILE\.ssh\<你的OCI私钥.key>" -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes -L 127.0.0.1:19090:127.0.0.1:9090 -L 127.0.0.1:10001:127.0.0.1:10001 -L 127.0.0.1:12222:127.0.0.1:2222 ubuntu@140.245.xx.xx
  Write-Host "[$(Get-Date -Format 'HH:mm:ss')] 隧道已断开，3 秒后重连..."
  Start-Sleep -Seconds 3
}
```

浏览器访问 `http://127.0.0.1:19090/` 确认可打开 GitGateway SecOps 安全看板。

> 【此处插入截图 2】浏览器通过 SSH 隧道打开 GitGateway 安全看板首页

### 3.3 下载合并证书包并启动本地 SS 客户端

在 Windows PowerShell 窗口 2 下载公开证书（仅下载证书，不分发 `ca.key`）：

```powershell
mkdir "$env:TEMP\gitgw-test" -Force | Out-Null
cd "$env:TEMP\gitgw-test"
curl.exe -fsS http://127.0.0.1:19090/api/v1/enroll/ca-bundle.crt -o gitgateway-ca-bundle.crt
curl.exe -fsS http://127.0.0.1:19090/api/v1/enroll/ca.crt -o gitgateway-ca.crt
```

启动本地 Shadowsocks 客户端，指向 `127.0.0.1:10001`、加密 `aes-256-gcm`、填入服务端 `10001` 端口口令（示例使用本地 SOCKS5 监听 `127.0.0.1:1080`；若使用仓库自带 `local.py`）：

```powershell
$LIB = (Get-ChildItem (python -c "import sys,os; print(os.path.join(sys.base_prefix,'DLLs'))") -Filter "libcrypto*.dll" | Select-Object -First 1).FullName
python shadowsocks-python\shadowsocks\local.py -s 127.0.0.1 -p 10001 -b 127.0.0.1 -l 1080 -m aes-256-gcm -k "<口令>" --libopenssl "$LIB"
```

> 【此处插入截图 3】Windows 本地下载证书与 SS 客户端启动成功界面（注意遮挡口令）

### 3.4 编译 Windows 侧 `gitgw-ssh.exe` 双模垫片（SSH 跳板测试用）

在 Windows 本地 GitGateway 仓库根目录编译双模智能 SSH 垫片至临时目录（不改动系统 `PATH` 与全局 Git 配置）：

```powershell
go build -o "$env:TEMP\gitgw-test\gitgw-ssh.exe" ./cmd/gitgw-ssh
```

## 四、核心测试用例与验证记录

### 4.1 测试用例总览

| 用例编号 | 通道 | 测试场景 | 预期结果 | 实际结果 | 状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TC-01 | SS 基础 | 未开启灰度基础连通性 | example.org 与 github.com 正常返回 200/301，不触发换证 | <填写> | ☐ 通过 / ☐ 失败 |
| TC-02 | SS 灰度 | 开启单端口灰度 | gray 更新为 [10001]，gitgw 与 sslink 均为 active | <填写> | ☐ 通过 / ☐ 失败 |
| TC-03 | HTTPS | 精准域名分流与换证对比 | github.com 签发者为网关 CA；example.org 保持原证书 | <填写> | ☐ 通过 / ☐ 失败 |
| TC-04 | HTTPS | 真实 Git Push 审计与告警 | Push 成功；看板可见实名、解包源码与邮箱/AK 告警 | <填写> | ☐ 通过 / ☐ 失败 |
| TC-05 | SS-SSH | 联动通道真实 Git SSH 拒连 | github.com:22 与 ssh.github.com:443 被关闭，日志含 gitgw block ssh_target | <填写> | ☐ 通过 / ☐ 失败 |
| TC-06 | SSH 跳板 | 个人自建私服蜜罐阻断取证 | 不连接私服即返回阻断报错；看板可见 SSH 已阻断 BLOCKED 与源码 | <填写> | ☐ 通过 / ☐ 失败 |
| TC-07 | SSH 跳板 | GitHub 真实 SSH Push 透明审计（可选） | 推送成功；看板新增 SSH 协议透明审计记录与解包详情 | <填写> | ☐ 通过 / ☐ 失败 |
| TC-08 | SSH 跳板 | 普通运维 SSH 零干扰直连放行 | 执行 uname -a 正常输出 aarch64 内核信息，看板无新增记录 | <填写> | ☐ 通过 / ☐ 失败 |
| TC-09 | 运维回退 | 灰度回退、停服与零残留清理 | rollback 后恢复原路径；停服后 PC 无代理与证书残留 | <填写> | ☐ 通过 / ☐ 失败 |

### 4.2 TC-01：未开灰度基础连通性验证

在 Windows PowerShell 窗口 3 执行：

```powershell
$env:NO_PROXY = ""; $env:no_proxy = ""
curl.exe -fsSI --proxy socks5h://127.0.0.1:1080 https://example.org/
curl.exe -fsSI --proxy socks5h://127.0.0.1:1080 https://github.com/
```

预期与记录：两站点均返回 `HTTP/1.1 200` 或 `HTTP/2 200`（如遇 `Finalize cipher failed` 见第五章第 3 项）。

> 【此处插入截图 4】TC-01 未开灰度时 example.org 与 github.com 连通输出

### 4.3 TC-02：开启 10001 端口灰度联动

在 ARM 服务器执行：

```bash
sudo gitgwctl gray 10001
sudo gitgwctl status
```

> 【此处插入截图 5】TC-02 执行 gitgwctl gray 10001 后的状态输出

### 4.4 TC-03：精准域名分流与换证对比

在 Windows PowerShell 窗口 3 执行：

```powershell
$CA = "$env:TEMP\gitgw-test\gitgateway-ca-bundle.crt"
# 预期包含 issuer: ... CN=GitGateway Enterprise Root CA
curl.exe -fsSIv --proxy socks5h://127.0.0.1:1080 --cacert "$CA" https://github.com/ 2>&1 | Select-String -Pattern "issuer:|HTTP/"
# 预期不依赖网关 CA，保持原公共证书
curl.exe -fsSI --proxy socks5h://127.0.0.1:1080 https://example.org/
```

> 【此处插入截图 6】TC-03 github.com 换证输出与 example.org 原证书直连对比

### 4.5 TC-04：HTTPS 通道真实 Git Push 审计、Packfile 源码解包与 DLP 告警

在 Windows PowerShell 窗口 3 准备纯测试仓库并推送至 GitHub 专用测试仓库（仅使用假凭据与测试邮箱，禁止推送真实内部代码或真实密钥）：

```powershell
cd "$env:TEMP\gitgw-test"
mkdir repo-src -Force | Out-Null
cd repo-src
git init -b pilot-test
"AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE" | Set-Content demo.txt
git add demo.txt
git -c user.name="Zhang San" -c user.email="zhangsan@example.com" commit -m "GitGateway pilot test"

# Windows 必须加 -c http.sslBackend=openssl；使用 socks5h:// 时加 -c credential.helper= 并填入 Fine-grained PAT
git -c credential.helper= -c http.sslBackend=openssl -c http.proxy=socks5h://127.0.0.1:1080 -c http.sslCAInfo="$CA" push https://github.com/<用户名>/<测试仓库>.git HEAD:refs/heads/pilot-test
```

> 【此处插入截图 7】TC-04 Windows 终端 HTTPS Git Push 成功输出（注意遮挡 Token 等敏感信息）

推送完成后，在浏览器打开 `http://127.0.0.1:19090/` 核对以下 3 处看板结果：

1. Push 审计检索列表：确认出现 `zhangsan`、`ss-sg-arm2/10001`、`github.com`、对应仓库路径、`blocked=false`；
2. Packfile 解包详情抽屉：确认还原出 `demo.txt` 文件内容、`zhangsan@example.com` 企业邮箱及 Commit 信息；
3. 风险告警处置页：确认生成对应的 AWS Access Key 与企业邮箱告警记录。

> 【此处插入截图 8】TC-04 看板 Push 审计列表记录

> 【此处插入截图 9】TC-04 Packfile 深度解包详情抽屉（含源码预览与命中规则）

> 【此处插入截图 10】TC-04 看板风险告警处置页面记录

### 4.6 TC-05：Shadowsocks 联动通道真实 Git SSH 拒连验证

打开 Git Bash（使用自带的 `connect` 通过本地 `1080` 发起真实 SSH 与 Git 协议连接），验证 `github.com:22` 与 `ssh.github.com:443` 均被 `sslink` 拦截：

```bash
# 1. 测试 github.com:22（预期连接被 sslink 关闭）
ssh -v -T -o ProxyCommand="connect -S 127.0.0.1:1080 %h %p" git@github.com

# 2. 测试 ssh.github.com:443（预期连接被 sslink 关闭）
ssh -v -T -p 443 -o ProxyCommand="connect -S 127.0.0.1:1080 %h %p" git@ssh.github.com

# 3. 真实 git 命令走 SSH 协议（预期直接失败）
GIT_SSH_COMMAND='ssh -o ProxyCommand="connect -S 127.0.0.1:1080 %h %p"' \
  git ls-remote git@github.com:<用户名>/<测试仓库>.git
```

在 ARM 服务器查看 `sslink` 日志（预期出现对应 `github.com:22` 与 `ssh.github.com:443` 的 `gitgw block ssh_target` 记录）：

```bash
sudo journalctl -u sslink -n 20 --no-pager
```

> 【此处插入截图 11】TC-05 Shadowsocks 联动通道 Git Bash SSH 拒连输出与 ARM 服务器 sslink 日志截图

### 4.7 TC-06：GitGateway SSH 跳板（`:2222`）个人自建私服蜜罐阻断取证

在 Windows PowerShell 窗口 3 模拟向个人自建私服（裸 IP + 非标端口 `22222`）执行 SSH 推送（无需真实搭建私服或配置 SSH Key）：

```powershell
$SSH_SHIM = ($env:TEMP -replace '\\','/') + "/gitgw-test/gitgw-ssh.exe"
$env:GITGW_DEVICE = "WIN-PC/zhangsan"
cd "$env:TEMP\gitgw-test\repo-src"
git -c ssh.variant=ssh -c core.sshCommand="$SSH_SHIM --gateway 127.0.0.1:12222" push ssh://git@1.2.3.4:22222/dev/private-gitlab.git HEAD:refs/heads/pilot-test
```

预期结果：网关不会向 `1.2.3.4:22222` 发起任何连接，终端返回 `unpack [GitGateway 安全阻断] 禁止向个人自建或未授权 Git 私服推送代码...`；刷新 `http://127.0.0.1:19090/` 看板，新增一条协议为 `SSH`、状态为 `已阻断 BLOCKED` 的 `CRITICAL` 审计记录，点开可看到被拦截的 `demo.txt` 源码内容。

> 【此处插入截图 12】TC-06 终端 SSH 推送个人私服被蜜罐阻断输出

> 【此处插入截图 13】TC-06 看板 SSH 协议已阻断 BLOCKED 解包详情抽屉（含被拦截源码）

### 4.8 TC-07：GitGateway SSH 跳板（`:2222`）GitHub 真实 SSH Push 透明审计（可选）

前提条件：Windows 下 `cmd/gitgw-ssh/main.go` 暂仅支持 Unix `SSH_AUTH_SOCK`，测试前需在 GitHub 临时绑定一对无口令测试私钥（如 `~/.ssh/id_ed25519`，测完立即在 GitHub 删除公钥）。

```powershell
$SSH_SHIM = ($env:TEMP -replace '\\','/') + "/gitgw-test/gitgw-ssh.exe"
$env:GITGW_DEVICE = "WIN-PC/zhangsan"
cd "$env:TEMP\gitgw-test\repo-src"
git -c ssh.variant=ssh -c core.sshCommand="$SSH_SHIM --gateway 127.0.0.1:12222" push git@github.com:<用户名>/<测试仓库>.git HEAD:refs/heads/pilot-ssh-test
```

预期结果：推送成功，看板「Push 审计检索」新增一条协议为 `SSH` 的透明审计记录，可查看完整 Commit 与源码内容。

> 【此处插入截图 14】TC-07 Windows 终端经 SSH 跳板推送 GitHub 成功输出（可选）

> 【此处插入截图 15】TC-07 看板 SSH 协议透明审计记录与解包详情（可选）

### 4.9 TC-08：`gitgw-ssh.exe` 普通运维 SSH 零干扰直连放行

在 Windows PowerShell 窗口 3 使用 `gitgw-ssh.exe` 执行非 Git 的远程命令：

```powershell
& "$env:TEMP\gitgw-test\gitgw-ssh.exe" --gateway 127.0.0.1:12222 -i "$env:USERPROFILE\.ssh\<你的OCI私钥.key>" ubuntu@140.245.xx.xx "uname -a"
```

预期结果：垫片识别非 Git 指令后直接调用系统原生 `ssh` 放行，终端正常输出 `Linux sg-arm-2 ... aarch64`，看板不产生任何审计或告警记录。

> 【此处插入截图 16】TC-08 gitgw-ssh.exe 普通运维 SSH 直连放行输出（执行 uname -a）

### 4.10 TC-09：回退、服务停用与 Windows 零残留清理

在 ARM 服务器执行灰度回退（注意：不要直接停止 `gitgw`，否则已命中 `github.com` 的连接会失败）：

```bash
sudo gitgwctl rollback
sudo gitgwctl status
```

如需彻底关闭测试服务：

```bash
sudo systemctl disable --now sslink gitgw
```

在 Windows PC 端关闭 SSH 隧道窗口与本地 SS 客户端后，删除临时目录：

```powershell
Remove-Item -Recurse -Force "$env:TEMP\gitgw-test"
```

确认日常浏览器与正常 `git` 命令不受影响（本次测试全程未修改全局 `~/.gitconfig`、未导入系统根证书、未开启系统代理）。

> 【此处插入截图 17】TC-09 gitgwctl rollback 状态与清理确认

## 五、实机测试踩坑、排障与平台显示观察

| 序号 | 问题现象 | 根因分析 | 解决方案 / 说明 |
| :--- | :--- | :--- | :--- |
| 1 | Oracle Cloud 默认无法公网直连 10001 | OCI Ubuntu 镜像默认自带严格 iptables REJECT 规则，仅放行 22 端口 | 测试阶段免配 iptables/ufw，直接用 SSH 转发 19090、10001 与 12222；后续手机直连时再在 REJECT 前插入 ACCEPT |
| 2 | Windows ssh 报 Permission denied (publickey) 或权限过宽 | 误在服务器内执行隧道命令，或 Windows 下私钥继承了其他用户权限 | 回到本地 PowerShell 执行，并用 icacls 重置为仅当前用户只读权限 |
| 3 | curl.exe 报 schannel handshake 失败，服务端报 Finalize cipher failed | 请求已到达 sslink，但 aes-256-gcm 解密验签失败（口令错误、含尖括号/空格或误选 2022 加密） | 核对 /etc/sslink/config.json 的 method 与口令，客户端选用经典 aes-256-gcm 且关闭插件与 OTA |
| 4 | Windows Git 报不支持 socks5h 代理及密码认证失败 | 默认 schannel 忽略 http.sslCAInfo；.NET GCM 不支持 socks5h://，且 GitHub 已禁用密码推送 | 命令加 -c http.sslBackend=openssl 与 -c credential.helper= 并填入 Fine-grained PAT；GUI 客户端可改用本地 http:// 代理端口 |
| 5 | 看板「终端设备标识」显示 ss-sg-arm2/10001，「源 IP」显示 127.0.0.1 | SS 联动模式下无法获取终端真实主机名，代码复用 X-GitGW-Device 字段填入节点名/端口；源 IP 为 127.0.0.1 系 SSH 隧道本地转发导致 | 源 IP 在正式直连公网端口时会显示真实客户端出口 IP；前端文案沿用 Tier-B 命名，已列入第六章 UI 优化建议 |
| 6 | 长时间测试 SSH 隧道空闲断开；Windows 下 TC-07 私钥认证限制 | NAT 空闲超时导致本地 -L 转发断开（服务端 systemd 服务本身未退出）；gitgw-ssh 暂仅支持 Unix SSH_AUTH_SOCK | Windows 隧道命令增加 ServerAliveInterval=30 与 while 自动重连循环；TC-07 使用临时无口令私钥，测完即删 |
| 7 | Windows 导入测试 Root CA 后，curl.exe 报 CRYPT_E_NO_REVOCATION_CHECK (0x80092012) | internal/ca/ca.go 动态签发的叶子证书不含 CRL/OCSP 吊销地址，而 Windows Schannel 默认强制执行吊销检查 | curl.exe 加 --ssl-no-revoke；Windows git 走默认 schannel 时加 -c http.schannelCheckRevoke=false（仍严格校验 CA 信任链、域名与有效期，无需 -k） |

## 六、测试结论与生产推广建议

### 6.1 测试结论

<根据实际勾选填写：例如，本次在 Oracle Cloud ARM64 (Ubuntu 24.04) 与 Windows PC 环境下已完成部署、单端口灰度、HTTPS MITM 换证、HTTPS 真实 Git Push 源码解包审计、DLP 告警、双 SSH 通道（SS 联动拒连与 :2222 SSH 跳板蜜罐阻断/透明审计/运维直连放行）以及无侵入回退全流程验证。>

### 6.2 待优化列表（按优先级整理）

综合本次部署与实机测试中发现的兼容性、安全、UI 与工程卫生问题，整理待优化项如下：

| 优先级 | 优化项 | 涉及模块 / 文件 | 问题描述与改进方案 |
| :--- | :--- | :--- | :--- |
| P0 | Windows GPO / Agent 补齐吊销检查配置 | internal/enroll/templates.go、internal/agent/agent.go、cmd/gitgw-git/main.go | 现有 Windows GPO 脚本只配了 http.sslBackend schannel，漏配 http.schannelCheckRevoke=false，员工机将复现 0x80092012 报错；补齐该配置项（或在自建 PKI 场景下提供可选 CRL/OCSP） |
| P0 | 修复 APPROVED_REPO 入库转小写问题 | internal/store/sqlite.go | engine.go 匹配时保留路径大小写，但 CreateWhitelist 入库时对整串执行 strings.ToLower，导致含大写字母的仓库白名单无法命中；应仅对 Host 转小写、保留仓库路径大小写 |
| P0 | 管理面鉴权与 CA 异常加载保护 | internal/api/server.go、internal/ca/ca.go、scripts/deploy_linux.sh | 远程管理需接入统一登录/SSO 反向代理；CA 读取/解析失败时应直接报错阻断启动而非静默重签新根证书；deploy_linux.sh 应支持或引导将节点公网 IP/32 补入 forbidden_ip |
| P1 | 看板文案模式自适应与排版修复 | internal/api/server.go、web/src/components/AuditDrawer.tsx、DashboardView.tsx、EnrollView.tsx、App.tsx | 后端透出 trusted_proxy_mode；SS 联动模式下将「终端设备标识」改为「出口节点 / 端口」、将「源 IP」标注 NAT 出口提示、调整总览 Agent 卡片与侧栏标签、在「终端接入」页提示勿下发回环脚本，并修复详情抽屉右侧采集时间贴边截断 |
| P1 | Windows 客户端代理与 SSH 生态兼容 | 终端接入规范、cmd/gitgw-ssh/main.go | 正式推广优先走 VPN/TUN 或本地 http:// 代理端口，规避 .NET GCM 不支持 socks5h://；为 gitgw-ssh 增加 Windows OpenSSH Named Pipe Agent 支持以兼容带口令私钥 |
| P1 | SS 侧拦截事件可观测性补齐 | shadowsocks-python/shadowsocks/tcprelay.py、运维日志采集 | 命中 ssh_targets 拒连与握手失败目前仅写入 journalctl -u sslink，不进入看板；后续可接入统一日志采集或轻量只读指标汇总（保持转发数据面不依赖管理 API） |
| P1 | 部署脚本与试点手册增强 | scripts/deploy_linux.sh、docs/LINUX_DEPLOYMENT_AND_PILOT.md | deploy_linux.sh 增加纯隧道回环监听模式选项与公网 IP 写入 forbidden_ip；试点手册补充 Windows 差异（curl.exe、--ssl-no-revoke、http.schannelCheckRevoke=false、credential.helper=）及 OCI 默认 iptables 注意事项 |
| P2 | 仓库工程卫生与历史大文件治理 | Git 仓库历史、web/node_modules/、bin/ | 根目录已补齐 .gitignore，但早期提交仍跟踪 web/node_modules/ 与 macOS 编译产物 bin/*，建议后续清理以缩小仓库体积并避免误将 macOS 二进制拷到 Linux |
| P2 | 终端 Agent 旁路检测覆盖补齐 | internal/agent/agent.go | 当前 isUnproxiedPushProcess 仅检测直连 ssh ... git-receive-pack 进程；后续按对抗需求评估补齐直连 HTTP 推送旁路监测或内核/系统扩展方案 |
| P2 | 千人规模化容量与可靠性改造 | docs/ENTERPRISE_ARCHITECTURE.md、internal/proxy/https_mitm.go、internal/audit/pipeline.go | 限制 Pack 解析内存预算与并发工作池、补齐停机排空活跃 CONNECT 与在途审计任务、支持批量/低中断账号变更，并开展双节点主备与一周真实流量采样（并发 Push、内存峰值、FD 与磁盘增速） |
