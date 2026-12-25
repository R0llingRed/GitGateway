# GitGateway + Shadowsocks-Python 实机部署测试报告

> [!NOTE]
> 本文档为 Oracle Cloud ARM64 实机试点测试报告模板，已按实际操作与排障步骤编排完成。在标注 `<!-- 插入截图：... -->` 的位置替换为实际截图后即可定稿（建议将图片统一放在 `docs/images/` 目录下）。

| 项目 | 内容 |
| :--- | :--- |
| **测试日期** | 2026-12-22 |
| **测试人员** | `<填写测试人员>` |
| **服务端环境** | Oracle Cloud Ampere ARM64（`aarch64`）/ Ubuntu 24.04 / systemd / Python 3.12 / OpenSSL 3 |
| **客户端环境** | Windows PC（PowerShell + Git for Windows + 本地 Shadowsocks 客户端 / `local.py`） |
| **节点标识 / 账号** | `node_id`: `ss-sg-arm2` / 灰度端口: `10001` / 映射员工: `zhangsan` |
| **代码基线** | `GitGateway`（含 `shadowsocks-python/` 联动改造与 `--trusted-proxy-mode`，commit `<填写实际 commit>`） |
| **测试结论** | `[ ] 通过  [ ] 部分通过  [ ] 不通过`（详见第六章） |

---

## 一、测试目标与覆盖边界

### 1.1 测试目标
1. 验证 `GitGateway` 与二开 `shadowsocks-python` 在 Oracle Cloud ARM64（Ubuntu 24.04）上通过 [deploy_linux.sh](../scripts/deploy_linux.sh) 一键打包部署与 systemd 托管运行是否正常；
2. 验证不修改 OCI 安全组 / `iptables` / `ufw` 前提下，通过 SSH 端口转发打通测试链路与管理面；
3. 验证 `gitgwctl gray` 单端口灰度分流：未启用时走原 SS 路径，启用后仅精准命中 `https_hosts`（如 `github.com`）的 TCP 443 连接进入网关 MITM 换证，普通站点保持原证书；
4. 验证真实 Git Push 经 `GitGateway` 转发后，能完整解包 Commit 与源码、正确记录实名归属（员工/节点端口/源 IP）并命中 DLP 告警；
5. 验证命中 `ssh_targets`（如 `ssh.github.com:443`）的 Git SSH 连接被 `sslink` 拒绝并记录日志；
6. 验证 `gitgwctl rollback` 回退、服务停用及 Windows 客户端无侵入零残留清理。

### 1.2 覆盖边界说明
- 本次验证采用 **SSH 端口转发 + 单次 `git -c` 命令**的无侵入模式，仅代表域名分流路径的功能实测，**未覆盖**千人并发压测、真实公网直连吞吐、UDP/QUIC 及宿主机重启自启恢复；
- `sslink` 域名分流仅覆盖客户端以**域名方式提交**（如 `socks5h://`）且精确命中 `https_hosts` 的 TCP 443 流量；命中域名的普通网页同样会经过网关换证；
- 命中 `ssh_targets` 的拒绝记录仅写入 `journalctl -u sslink` 服务日志，不会自动同步至 `GitGateway` 看板告警页。

相关参考：[LINUX_DEPLOYMENT_AND_PILOT.md](LINUX_DEPLOYMENT_AND_PILOT.md)、[SHADOWSOCKS_GITGATEWAY_INTEGRATION.md](SHADOWSOCKS_GITGATEWAY_INTEGRATION.md)、[ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md)。

---

## 二、测试环境与流量拓扑

### 2.1 环境与端口矩阵

| 节点 / 组件 | 地址与端口 | 用途说明 | 网络暴露范围 |
| :--- | :--- | :--- | :--- |
| Windows 测试 PC | `127.0.0.1:1080` | 本地 SOCKS5 入口（代理客户端或 `local.py`） | 仅本机 |
| Windows SSH 隧道 | `127.0.0.1:10001 -> server:10001` | 复用 SSH 22 端口转发 Shadowsocks 流量 | 仅本机 |
| Windows SSH 隧道 | `127.0.0.1:19090 -> server:9090` | 复用 SSH 22 端口访问看板与下载 CA | 仅本机 |
| OCI ARM `sslink` | `0.0.0.0:10001`（`aes-256-gcm`，双 Worker） | 二开 Shadowsocks 服务端与域名分流 | 免改 OCI 防火墙（经 SSH 隧道访问） |
| OCI ARM `gitgw` | `127.0.0.1:8080` | HTTPS MITM 代理（`--trusted-proxy-mode`） | 仅回环 |
| OCI ARM `gitgw` | `127.0.0.1:9090` | SecOps 管理控制台、REST API 与 CA 下载 | 仅回环 |
| OCI ARM `gitgw` | `127.0.0.1:2222` | Git SSH 跳板（本次试点未使用） | 仅回环 |

### 2.2 流量拓扑图

```mermaid
flowchart LR
    subgraph PC["Windows 测试 PC"]
        Git["Git / curl.exe (socks5h + ca-bundle)"]
        LocalSS["本地 SS 客户端 (127.0.0.1:1080)"]
        Browser["浏览器 (127.0.0.1:19090)"]
    end

    subgraph OCI["Oracle Cloud ARM64 服务器 (Ubuntu 24.04)"]
        SS["sslink (10001/TCP, 双 Worker)"]
        GW["gitgw (127.0.0.1:8080 MITM / 9090 控制台)"]
        DB[("SQLite WAL (gitgw.db)")]
    end

    Git -->|"SOCKS5h (传域名)"| LocalSS
    LocalSS -->|"SSH 隧道 (:10001)"| SS
    Browser -.->|"SSH 隧道 (:19090 -> :9090)"| GW
    SS -->|"命中 https_hosts:443"| GW
    SS -->|"命中 ssh_targets"| Block["拒绝连接并记 sslink 日志"]
    SS -->|"普通站点 (example.org)"| Internet["直连公网 (原证书)"]
    GW -->|"透明转发 + 异步审计"| GitHub["github.com"]
    GW --> DB
```

---

## 三、部署与环境准备步骤

### 3.1 ARM64 服务端部署与状态确认

在 OCI ARM 服务器 `sg-arm-2` 上确认架构为 `aarch64` 后，使用 [deploy_linux.sh](../scripts/deploy_linux.sh) 执行首次安装（若服务器无 Go 1.27.1，则在构建机执行 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o gitgw ./cmd/gitgw` 后上传至仓库根目录再运行安装）：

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

- **记录值**：
  - `CA SHA-256 指纹`：`<填写实际指纹，勿填私钥>`
  - `节点 public IP`：`140.245.xx.xx`（已建议补入 `/etc/sslink/config.json` 的 `forbidden_ip`，格式 `140.245.xx.xx/32`）
  - 初始灰度集合 `enabled_ports`：`[]`（默认全不联动）

<!-- 插入截图：图1 - ARM 服务器 gitgwctl status 输出与服务 active 状态（请遮挡完整口令） -->
![图1：ARM 服务端部署完成与 gitgwctl status 状态](./images/fig01-arm-install-status.png)

### 3.2 Windows 建立 SSH 端口转发隧道

在 Windows PowerShell 窗口 1 中建立端口转发（无需修改 OCI 安全组、`iptables` 或 `ufw`）：

```powershell
ssh -i "$env:USERPROFILE\.ssh\<你的OCI私钥.key>" -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19090:127.0.0.1:9090 -L 127.0.0.1:10001:127.0.0.1:10001 ubuntu@140.245.xx.xx
```

浏览器访问 `http://127.0.0.1:19090/` 确认可打开 GitGateway SecOps 安全看板。

<!-- 插入截图：图2 - 浏览器通过 SSH 隧道打开 GitGateway 安全看板首页 -->
![图2：通过 SSH 隧道访问 GitGateway SecOps 控制台](./images/fig02-console-home.png)

### 3.3 下载合并证书包并启动本地 SS 客户端

在 Windows PowerShell 窗口 2 下载公开证书（**仅下载证书，不分发 `ca.key`**）：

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

<!-- 插入截图：图3 - Windows 本地下载证书与 SS 客户端启动成功界面（请遮挡口令） -->
![图3：本地证书下载与 SS 客户端启动](./images/fig03-local-ss-start.png)

---

## 四、核心测试用例与验证记录

### 4.1 测试用例总览

| 用例编号 | 测试场景 | 预期结果 | 实际结果 | 状态 |
| :--- | :--- | :--- | :--- | :--- |
| TC-01 | 未开启灰度时基础代理连通性 | `example.org` 与 `github.com` 均正常返回 200/301，不触发换证 | `<填写>` | `[ ] 通过 [ ] 失败` |
| TC-02 | 开启单端口灰度 `gitgwctl gray 10001` | `gray` 更新为 `[10001]`，双服务均为 `active` | `<填写>` | `[ ] 通过 [ ] 失败` |
| TC-03 | 精准域名分流与换证对比 | `github.com` 签发者为 `GitGateway Enterprise Root CA`；`example.org` 保持原证书 | `<填写>` | `[ ] 通过 [ ] 失败` |
| TC-04 | 真实 Git Push 审计与 DLP 告警 | Push 成功；看板可见 `zhangsan`、`ss-sg-arm2/10001`、解包源码与邮箱/AK 告警 | `<填写>` | `[ ] 通过 [ ] 失败` |
| TC-05 | 指定 Git SSH 目标拒连 | 访问 `ssh.github.com:443` 连接被关闭，`sslink` 日志出现 `gitgw block ssh_target` | `<填写>` | `[ ] 通过 [ ] 失败` |
| TC-06 | 灰度回退、停服与 Windows 零残留清理 | `rollback` 后普通站点与原证书恢复；关闭服务后 PC 无代理与证书残留 | `<填写>` | `[ ] 通过 [ ] 失败` |

---

### 4.2 TC-01：未开灰度基础连通性验证

在 Windows PowerShell 窗口 3 执行：

```powershell
$env:NO_PROXY = ""; $env:no_proxy = ""
curl.exe -fsSI --proxy socks5h://127.0.0.1:1080 https://example.org/
curl.exe -fsSI --proxy socks5h://127.0.0.1:1080 https://github.com/
```

- **记录**：两站点均返回 `HTTP/1.1 200` / `HTTP/2 200`（如出现 `Finalize cipher failed` 见第五章 5.3 节）。

<!-- 插入截图：图4 - TC-01 未开灰度时 example.org 与 github.com 连通输出 -->
![图4：TC-01 基础代理连通性验证](./images/fig04-tc01-baseline.png)

### 4.3 TC-02：开启 `10001` 端口灰度联动

在 ARM 服务器执行：

```bash
sudo gitgwctl gray 10001
sudo gitgwctl status
```

<!-- 插入截图：图5 - TC-02 执行 gitgwctl gray 10001 后的状态输出 -->
![图5：TC-02 开启 10001 单端口灰度联动](./images/fig05-tc02-gray-enable.png)

### 4.4 TC-03：精准域名分流与换证对比

在 Windows PowerShell 窗口 3 执行：

```powershell
$CA = "$env:TEMP\gitgw-test\gitgateway-ca-bundle.crt"
# 预期包含 issuer: ... CN=GitGateway Enterprise Root CA
curl.exe -fsSIv --proxy socks5h://127.0.0.1:1080 --cacert "$CA" https://github.com/ 2>&1 | Select-String -Pattern "issuer:|HTTP/"
# 预期不依赖网关 CA，保持原公共证书
curl.exe -fsSI --proxy socks5h://127.0.0.1:1080 https://example.org/
```

<!-- 插入截图：图6 - TC-03 github.com 换证输出与 example.org 原证书直连对比 -->
![图6：TC-03 精准域名分流与换证验证](./images/fig06-tc03-mitm-cert.png)

### 4.5 TC-04：真实 Git Push 审计、Packfile 源码解包与 DLP 告警

在 Windows PowerShell 窗口 3 准备纯测试仓库并推送至 GitHub 专用测试仓库（**使用假凭据与测试邮箱，禁止使用真实内部代码或真实密钥**）：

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

<!-- 插入截图：图7 - Windows 终端 Git Push 成功输出（请遮挡 Token 等敏感信息） -->
![图7：TC-04 终端 Git Push 成功输出](./images/fig07-tc04-git-push.png)

推送完成后，在浏览器打开 `http://127.0.0.1:19090/` 核对以下 3 处看板结果：
1. **Push 审计检索列表**：确认出现 `zhangsan`、`ss-sg-arm2/10001`、`github.com`、对应仓库路径、`blocked=false`；
2. **Packfile 解包详情抽屉**：确认还原出 `demo.txt` 文件内容、`zhangsan@example.com` 企业邮箱及 Commit 信息；
3. **风险告警处置页**：确认生成对应的 `AWS Access Key` / 企业邮箱告警记录。

<!-- 插入截图：图8 - Push 审计列表页面记录 -->
![图8：TC-04 看板 Push 审计列表记录](./images/fig08-tc04-audit-list.png)

<!-- 插入截图：图9 - Packfile 深度解包详情抽屉（含源码预览与命中规则） -->
![图9：TC-04 Packfile 深度解包详情与源码预览](./images/fig09-tc04-audit-drawer.png)

<!-- 插入截图：图10 - 风险告警处置页面告警记录 -->
![图10：TC-04 看板风险告警记录](./images/fig10-tc04-alerts.png)

### 4.6 TC-05：指定 Git SSH 目标拒连验证

在 Windows PowerShell 窗口 3 发起测试请求（预期连接被关闭）：

```powershell
curl.exe -v --max-time 8 --proxy socks5h://127.0.0.1:1080 https://ssh.github.com/
```

在 ARM 服务器查看 `sslink` 日志（预期包含 `gitgw block ssh_target`）：

```bash
sudo journalctl -u sslink -n 20 --no-pager
```

<!-- 插入截图：图11 - Windows curl 拒连输出与 ARM 服务器 sslink 日志 gitgw block ssh_target 截图 -->
![图11：TC-05 Git SSH 目标拒连与服务端日志](./images/fig11-tc05-ssh-block.png)

### 4.7 TC-06：回退、服务停用与 Windows 零残留清理

在 ARM 服务器执行灰度回退（注意：**不要直接停止 `gitgw`**，否则已命中 `github.com` 的连接会失败）：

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

<!-- 插入截图：图12 - gitgwctl rollback 后状态与清理确认 -->
![图12：TC-06 灰度回退与服务关闭确认](./images/fig12-tc06-rollback.png)

---

## 五、实机测试踩坑与排障记录

| # | 问题现象 | 根因分析 | 解决方案 |
| :--- | :--- | :--- | :--- |
| 1 | Oracle Cloud 默认无法公网直连 `10001` | OCI Ubuntu 镜像默认自带严格 `iptables` `REJECT` 规则，仅放行 22 端口，仅改云 Security List 不生效 | 测试阶段免配 `iptables`/`ufw`，直接使用 SSH `-L 19090` 与 `-L 10001` 隧道转发；如后续需手机直连公网端口，再按规则将 `ACCEPT` 插在 `REJECT` 之前 |
| 2 | Windows `ssh -i <key>` 报 `Permission denied (publickey)`（或私钥权限过宽） | 误在服务器内执行了隧道命令，或 Windows 下 OCI 私钥继承了其他用户读取权限 | 回到本地 Windows PowerShell 执行，并用 `icacls` 重置权限：`icacls $key /reset` → `icacls $key /inheritance:r` → `icacls $key /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(R)"` |
| 3 | `curl.exe` 报 `schannel: failed to receive handshake`，服务端日志报 `ERROR Finalize cipher failed` | 请求已到达 `sslink`，但 `aes-256-gcm` AEAD 解密验签失败（口令不匹配、多带了尖括号/空格，或误选了 `2022-blake3-aes-256-gcm`） | 用 `sudo jq -r '.method, .port_password["10001"]' /etc/sslink/config.json` 核对并确认客户端使用经典 `aes-256-gcm` 且无插件/OTA |
| 4 | Windows Git 推送报 `ServicePointManager 不支持具有 socks5h 方案的代理` 及密码认证失败 | Windows Git 默认 `schannel` 会忽略 `http.sslCAInfo`；.NET 版 Git Credential Manager 不支持 `socks5h://` 协议头，回退后 GitHub 已禁用密码推送 | 测试命令显式加 `-c http.sslBackend=openssl` 与 `-c credential.helper=` 并使用 GitHub Fine-grained PAT；若使用 GUI 客户端也可改用其本地 `http://` 代理端口（仍传域名给服务端） |

---

## 六、测试结论与生产推广建议

### 6.1 测试结论
`<根据实际勾选填写：例如，本次在 Oracle Cloud ARM64 (Ubuntu 24.04) 与 Windows PC 环境下已完成部署、单端口灰度、HTTPS MITM 换证、真实 Git Push 源码解包审计、DLP 告警、Git SSH 拒连及无侵入回退全流程验证。>`

### 6.2 后续推广与优化建议
1. **Windows 正式接入优化**：生产下发时将企业 Root CA 导入 Windows 受信任根证书库，Git 保持默认 `schannel`，避免依赖单次 `-c http.sslBackend=openssl`；
2. **客户端代理模式**：正式使用 Shadowrocket / Clash / v2rayN / Shadowsocks-Windows 时优先走 VPN/TUN 或本地 `http://` 代理端口，规避 .NET GCM 不支持 `socks5h://` 的问题；
3. **服务端安全加固**：正式面向多员开放时，仅对办公出口 IP 放行 SS 端口、将服务器自身公网 IP（`/32`）加入 `forbidden_ip`，并保持 `8080/9090/2222` 仅监听回环；
4. **文档与白名单细节**：建议将 Windows 试点差异（`curl.exe`、`http.sslBackend=openssl`、`credential.helper=`）补充至部署手册，并留意控制台录入 `APPROVED_REPO` 时 `CreateWhitelist` 入库转小写的大小写差异；
5. **规模化前准备**：参照 [ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md) 开展第二节点备机与一周真实流量采样（并发 Push、内存峰值、FD 与磁盘增速），再逐步扩围。
