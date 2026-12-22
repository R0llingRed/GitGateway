# Linux 同机部署与灰度试点手册

适用环境为 Ubuntu 24.04、systemd、Python 3.12、OpenSSL 3。按一台独立出口机、一个试点账号、一个 GitHub 测试仓库编写。已有 SS 服务时，先用空闲端口并行部署，保留原节点供回退。设计依据见[联动方案](SHADOWSOCKS_GITGATEWAY_INTEGRATION.md)。

**建议顺序**　部署双服务 → 保持联动关闭 → 安装 CA → 仅启用 10001 → 验证 Git 与普通业务 → 分批扩围。紧急退出见[第 7 节](#7-回退)。

| 入口 | 用途 | 网络范围 |
|---|---|---|
| SS `10001/TCP` | Shadowrocket 或电脑 SS 客户端 | 安全组仅放行试点来源。程序同时监听 UDP，确需 UDP 时再开放同端口 |
| `127.0.0.1:8080` | SS 向 GitGateway 发 CONNECT | 仅本机受控进程 |
| `127.0.0.1:9090` | 控制台、API、CA 下载 | 仅通过管理员 SSH 隧道访问 |
| `127.0.0.1:2222` | Git SSH 跳板 | 程序启动时会监听，本试点不使用 |

**覆盖边界**　SS 只将指定端口上以域名提交、精确命中 `https_hosts` 的 TCP 443 连接送入网关。同域名网页也会换证。新库中 GitHub 默认放行并异步审计 Git Push，浏览网页、Clone 和 Fetch 不要求产生推送记录。裸 IP、UDP/QUIC、未匹配域名和网页/API 上传不保证审计。明确列出的 Git SSH 目标会拒绝连接，包括拉取。其余流量沿用 SS 转发规则。

可信模式按入口信任身份头，管理 API 没有统一登录认证。选择无不可信本机用户或工作负载的专用节点，限制本机访问，勿把共享代理直接切到可信模式。身份表示端口凭据归属，来源 IP 可能是 NAT 出口。

## 快速部署（推荐）

使用 [deploy_linux.sh](../scripts/deploy_linux.sh) 替代下文第 1、2 节手工步骤，两种方式选一种。适用于 Ubuntu 24.04 + systemd 新实例，已有同名手工服务时保留原节点，另选试点机。先限制安全组来源，脚本不修改防火墙。SSH 管理用户需有 sudo 权限，首次安装需要可访问 Ubuntu 软件源。

**服务器已有项目源码、Go 1.27.1 和 web/dist** 时，从项目根目录直接执行以下命令。四个参数依次是 SS 端口、员工标识、ASCII 节点名和企业邮箱域（多域以英文逗号分隔）。确保 sudo 环境能找到 Go。

```bash
sudo bash scripts/deploy_linux.sh install 10001 zhangsan ss-hk-01 example.com
```

**生产机不安装 Go** 时，在构建机项目根目录打包上传。下例目标为 x86_64，ARM64 将 `amd64` 换成 `arm64`。使用工作区已有前端产物，改过前端时先执行 `(cd web && npm ci && npm run build)`。

```bash
HOST=admin@ss.example.com
bash scripts/deploy_linux.sh package amd64 gitgw-linux.tgz &&
scp gitgw-linux.tgz "$HOST:gitgw-linux.tgz" &&
ssh -t "$HOST" 'd=$(mktemp -d) && tar -xzf "$HOME/gitgw-linux.tgz" -C "$d" && sudo bash "$d/scripts/deploy_linux.sh" install 10001 zhangsan ss-hk-01 example.com'
```

首次安装默认双 Worker、AES-256-GCM、仅配置 GitHub、全部端口退出联动。程序在 `/opt/gitgw/current`，数据和 SS 配置沿用手工部署路径，企业邮箱域在 `/etc/gitgw.env`。有公网地址时按第 2 节补充 `forbidden_ip`。先执行第 3 节分发 CA，再按第 4 节配置 Shadowrocket。**用下列命令替代手工修改灰度列表**，再执行第 5 节验收。

```bash
sudo gitgwctl status
sudo jq -r '.port_password["10001"]' /etc/sslink/config.json
sudo gitgwctl gray 10001
```

| 需要的操作 | 服务器命令和影响 |
|---|---|
| 增加普通账号 | `sudo gitgwctl add 10002 lisi`，生成独立口令，按第 4 节下发并调整安全组 |
| 扩围或缩小 | `sudo gitgwctl gray 10001 10002` **替换**整个灰度集合。仅保留第二人用 `sudo gitgwctl gray 10002` |
| 网关故障，全员退出联动 | `sudo gitgwctl rollback`，保留口令，停止联动审计和指定 SSH 拒绝。网关停机也可用 |
| 撤销最近一次 SS 配置变更 | `sudo gitgwctl restore`，与 `config.previous.json` 交换完整配置。撤销新增账号会一并移除该账号 |
| 升级 | 先按第 7 节备份，再在新发布包目录执行 `sudo bash scripts/deploy_linux.sh install`。保留配置、CA、数据库和原服务单元，相同程序不主动重启已运行服务 |
| 回退程序 | `sudo gitgwctl revert` 在当前与上一版本间切换，重启双服务，不回退数据库、配置或服务单元。跨数据库版本先确认兼容 |

配置有变动时会重启整个 SS 实例，现有连接短暂中断。启动失败会尝试恢复上一次可用配置或程序，随后用 `sudo gitgwctl status` 和日志复核。首次安装没有上一版本。旧包保留在 `/opt/gitgw/releases`，按空间需要清理未被 `current`、`previous` 引用的历史版本。

千人规模的容量估算和迁移顺序见[企业架构升级方案](ENTERPRISE_ARCHITECTURE.md)。

## 1. 构建与安装

以下示例用 `admin@ss.example.com` 表示有 sudo 权限的服务器账号。替换主机名、架构、企业邮箱域和试点账号。先在服务器执行 `uname -m`，`x86_64` 对应 `amd64`，`aarch64` 对应 `arm64`。

在**构建机项目根目录**执行，使用 Go 1.27.1 和已有的 `web/dist`。前端有改动时先执行 `(cd web && npm ci && npm run build)`。用当前工作区打包，确保包含二开的 Python 源码，不能直接复制 macOS 的 `bin/gitgw`。

```bash
set -e
HOST=admin@ss.example.com
ARCH=amd64
OUT=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$OUT/gitgw" ./cmd/gitgw
test -s web/dist/index.html
COPYFILE_DISABLE=1 tar --exclude='__pycache__' --exclude='*.pyc' -czf "$OUT/gitgw-linux.tgz" \
  web/dist shadowsocks-python/shadowsocks -C "$OUT" gitgw
scp "$OUT/gitgw-linux.tgz" "$HOST:gitgw-linux.tgz"
```

在**服务器**执行。下文服务端命令均使用 root shell。首次安装前用 `ss -lntup` 确认端口未占用。

```bash
sudo install -m 600 "$HOME/gitgw-linux.tgz" /root/gitgw-linux.tgz
sudo -i
```

```bash
apt-get update
apt-get install -y python3 openssl ca-certificates curl jq sqlite3 iproute2
for u in gitgw sslink; do
  id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$u"
done
install -d -m 755 /opt/gitgw
install -d -m 700 -o gitgw -g gitgw /var/lib/gitgw
install -d -m 750 -o root -g sslink /etc/sslink
tar -xzf /root/gitgw-linux.tgz -C /opt/gitgw --no-same-owner
chmod 755 /opt/gitgw/gitgw
/opt/gitgw/gitgw --help 2>&1 | grep trusted-proxy-mode
```

## 2. 配置两个服务

首次生成 SS 配置。口令随机生成，重复部署保留原文件。修改 `zhangsan` 和 `ss-hk-01`，节点名使用无空格、无斜杠的可见 ASCII。若节点有公网 IP，把本机公网地址也加入 `forbidden_ip`，IPv4 用 `/32`，IPv6 用 `/128`。

```bash
if [ ! -e /etc/sslink/config.json ]; then
  umask 077
  cat >/etc/sslink/config.json <<JSON
{
  "server": "0.0.0.0",
  "method": "aes-256-gcm",
  "workers": 2,
  "timeout": 300,
  "port_password": {"10001": "$(openssl rand -hex 24)"},
  "port_users": {"10001": "zhangsan"},
  "forbidden_ip": ["127.0.0.0/8","::1/128","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","fc00::/7","fe80::/10"],
  "gitgateway": {
    "proxy": "127.0.0.1:8080",
    "node_id": "ss-hk-01",
    "https_hosts": ["github.com"],
    "ssh_targets": ["github.com:22","ssh.github.com:443"],
    "enabled_ports": []
  }
}
JSON
  chown root:sslink /etc/sslink/config.json
  chmod 640 /etc/sslink/config.json
  umask 022
fi
```

使用两个独立的 systemd 服务。只指定启动顺序，不把 SS 的存活绑定到网关。将 `example.com` 改为实际企业邮箱域，多个域用英文逗号隔开。

```bash
cat >/etc/systemd/system/gitgw.service <<'UNIT'
[Unit]
Description=GitGateway
After=network-online.target

[Service]
User=gitgw
LimitNOFILE=65536
WorkingDirectory=/opt/gitgw
UMask=0077
ExecStart=/opt/gitgw/gitgw --trusted-proxy-mode --proxy-addr 127.0.0.1:8080 --admin-addr 127.0.0.1:9090 --ssh-addr 127.0.0.1:2222 --data-dir /var/lib/gitgw --web-dist /opt/gitgw/web/dist --corp-domains example.com
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

cat >/etc/systemd/system/sslink.service <<'UNIT'
[Unit]
Description=Shadowsocks with GitGateway routing
After=network-online.target gitgw.service

[Service]
User=sslink
LimitNOFILE=65536
WorkingDirectory=/opt/gitgw/shadowsocks-python
ExecStart=/usr/bin/python3 -B -u /opt/gitgw/shadowsocks-python/shadowsocks/server.py -c /etc/sslink/config.json
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now gitgw sslink
systemctl is-active gitgw sslink
ss -lntup | grep -E ':(8080|9090|2222|10001)\b'
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:9090/api/v1/health
openssl x509 -in /var/lib/gitgw/certs/ca.crt -noout -subject -fingerprint -sha256
```

预期两个服务均为 `active`，三个网关端口只监听回环。记录根证书指纹。健康接口只说明管理服务可响应。此时 `enabled_ports: []` 表示所有端口均走原 SS 路径，**删除该字段反而会让所有端口参与联动**。

## 3. 控制台与证书

在**管理员电脑**打开隧道并保持运行。浏览器访问 [本地控制台](http://127.0.0.1:19090/)。

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19090:127.0.0.1:9090 admin@ss.example.com
```

另开终端，下载公开证书并与服务器指纹逐字核对。只分发证书，不分发 `ca.key`。不使用控制台生成的远程终端注册脚本，当前网关入口仅供同机 SS 使用。

```bash
API=http://127.0.0.1:19090/api/v1
curl -fsS "$API/enroll/ca.crt" -o gitgateway-ca.crt
curl -fsS "$API/enroll/ca-bundle.crt" -o gitgateway-ca-bundle.crt
openssl x509 -in gitgateway-ca.crt -noout -subject -fingerprint -sha256
openssl x509 -in gitgateway-ca.crt -outform DER -out GitGateway.cer
```

- **iPhone / iPad**：用 AirDrop 或企业设备管理分发 `GitGateway.cer`。手动安装时打开“设置 → 已下载描述文件”，或“通用 → VPN 与设备管理”，安装后到“通用 → 关于本机 → 证书信任设置”，为 `GitGateway Enterprise Root CA` 开启完全信任。参见 Apple 的[描述文件安装](https://support.apple.com/en-us/102400)和[根证书信任说明](https://support.apple.com/en-us/102390)。
- **电脑 Git**：试点优先使用第 5 节的单次命令指定合并包，避免改动全局 Git 设置。Ubuntu 需要系统信任时，执行 `sudo install -m 644 gitgateway-ca.crt /usr/local/share/ca-certificates/gitgateway.crt && sudo update-ca-certificates`。macOS 可用“钥匙串访问”导入系统钥匙串并设置信任。自带证书库的 IDE 需在其实际信任库导入根证书。
- 不关闭 TLS 校验。使用证书固定的应用可能无法连接，先把该账号退出灰度排查。

## 4. Shadowrocket 与单账号灰度

在 [Shadowrocket](https://apps.apple.com/us/app/shadowrocket/id932747118) 首页点“+”手动添加节点。在服务器用 `jq -r '.port_password["10001"]' /etc/sslink/config.json` 读取该账号口令。只向对应用户下发该节点参数。

| Shadowrocket 新增节点 | 示例值 |
|---|---|
| 类型 | Shadowsocks |
| 地址、端口 | SS 服务器可达域名或 IP、`10001`，不要填网关的三个回环端口 |
| 密码、加密 | 对应端口口令、`aes-256-gcm` |
| 插件、混淆 | 无。无需开启客户端 HTTPS 解密 |
| 路由 | 选中试点节点，短时用“代理”验证，日常恢复“配置”并确认目标域名走该节点 |

开启连接并允许系统 VPN 配置。先访问普通网站和 GitHub，确认未启用联动时均正常。Shadowrocket 连接记录应显示目标走试点节点。具体菜单因版本而异，客户端仅提交 IP 时服务端域名规则不会命中。iPhone 的 VPN 不会自动代理另一台电脑的 Git。

在**服务器**启用 10001。SS 没有配置热加载，重启会短暂断开该实例全部连接，选择低峰执行。

```bash
(
  set -e
  umask 077
  cd /etc/sslink
  cp -p config.json config.before-pilot.json
  jq '.gitgateway.enabled_ports = [10001]' config.json >config.next
  install -o root -g sslink -m 640 config.next config.json
  unlink config.next
  systemctl restart sslink
)
journalctl -u sslink -n 15 --no-pager
```

重连 Shadowrocket 后重新访问 GitHub。若客户端支持查看服务端证书，检查签发者是否为网关 CA。确认普通站点仍使用原证书。网页连通不等于 Git 审计成功，继续验证实际推送。

## 5. 验证真实推送、下载与阻断

在**测试电脑**使用同一试点账号的本地 SOCKS5 入口（电脑须在允许的来源范围内）。已有入口时替换下面的 `1080`。只有手机装了 Shadowrocket 时，可在具备 Python 3 和 OpenSSL 的电脑上，从项目根目录启动随附的本地客户端，保持前台运行。把服务器域名替换成实际值。

```bash
(
  set -e
  umask 077
  cfg=$(mktemp)
  trap 'unlink "$cfg"' EXIT
  python3 - "$cfg" <<'PY'
import getpass, json, sys
with open(sys.argv[1], "w") as f:
    json.dump(dict(server="ss.example.com", server_port=10001,
                   local_address="127.0.0.1", local_port=1080, method="aes-256-gcm",
                   password=getpass.getpass("SS password: ")), f)
PY
  python3 -B shadowsocks-python/shadowsocks/local.py -c "$cfg"
)
```

另开 Bash 终端，在合并证书包所在目录执行。使用有读写权限的**专用测试仓库**，事先配置好 Git 凭据。示例仅推送新建的测试文件和唯一测试分支。用原生 Git，避免现有 `gitgw-git` 垫片重写代理。

```bash
(
  set -eo pipefail
  URL=https://github.com/ORG/gitgw-pilot.git
  CA="$PWD/gitgateway-ca-bundle.crt"
  PROXY=socks5h://127.0.0.1:1080
  unset NO_PROXY no_proxy
  curl -fsSIv --proxy "$PROXY" --cacert "$CA" https://github.com/ 2>&1 | grep -Ei 'issuer:|^HTTP/'
  curl -fsSI --proxy "$PROXY" https://example.org/
  pilot_git() { git -c http.proxy="$PROXY" -c http.sslCAInfo="$CA" "$@"; }
  work=$(mktemp -d)
  branch="pilot-$(date +%Y%m%d%H%M%S)"
  cd "$work"
  git init -b "$branch" src
  echo v1 >src/pilot.txt
  git -C src add pilot.txt
  git -C src commit -m "GitGateway pilot v1"
  pilot_git -C src push "$URL" "HEAD:refs/heads/$branch"
  pilot_git clone -b "$branch" "$URL" dst
  cmp src/pilot.txt dst/pilot.txt
  echo v2 >>src/pilot.txt
  git -C src commit -am "GitGateway pilot v2"
  pilot_git -C src push "$URL" "HEAD:refs/heads/$branch"
  pilot_git -C dst fetch origin "$branch"
  test "$(git -C src rev-parse HEAD)" = "$(git -C dst rev-parse FETCH_HEAD)"
  echo "通过，测试分支 $branch，目录 $work"
)
```

在控制台按仓库查看，或在管理员电脑执行以下命令。异步审计可能稍有延迟。

```bash
curl -fsS 'http://127.0.0.1:19090/api/v1/audits?protocol=HTTPS&limit=20' |
  jq '.items[] | {created_at,employee,device_id,client_ip,target_host,repo_path,upstream_status,blocked,commit_count}'
```

- 正常推送应看到 `zhangsan`、`ss-hk-01/10001`、`github.com`、正确仓库、`blocked=false`。在详情核对 Commit 和文件，远端实际提交以 Fetch 校验为准。
- 在测试电脑执行 `curl -v --max-time 8 --proxy socks5h://127.0.0.1:1080 https://ssh.github.com/`，预期连接被关闭，SS 日志出现 `gitgw block ssh_target`。此项只验证 SSH 路由拒绝。
- 私服推送阻断、网关无响应和双进程回收可在隔离的构建机执行 `bash scripts/verify_linux_docker.sh`，需要 Docker、Go 和联网安装 Ubuntu 依赖。无需修改生产白名单或停生产网关。5 秒超时只覆盖 CONNECT 握手，不代表整次 Git 操作的时限。

## 6. 扩围与排障

先试 1 人，再扩到 3～5 人。每人新增独立 `port_password`、同端口 `port_users` 和对应安全组规则。安装 CA 后把端口追加到 `enabled_ports`，例如 `[10001,10002]`。修改前备份，执行 `jq empty /etc/sslink/config.json && systemctl restart sslink`，重连复测。回退单人时仅从列表中移除该端口，保留账号。观察正常推拉、普通网站、进程内存、连接数及磁盘余量。

```bash
systemctl status gitgw sslink --no-pager
journalctl -u gitgw -u sslink --since '15 min ago' --no-pager | tail -80
ps -eo pid,rss,pcpu,args | grep -E 'opt/gitgw/(.*/)?gitgw\b|shadowsocks/server.py'
ss -s
df -h /var/lib/gitgw
```

| 现象 | 优先检查 |
|---|---|
| SS 无法连接 | 服务日志、监听端口、安全组、账号对应口令和加密方式。检查是否误装了未改造的 SS 包 |
| 普通网站正常，GitHub 失败 | 看 `gitgw handshake failed`，检查 8080、网关进程、出口 DNS 和 TCP 443。网关异常时受控流量不会自动直连 |
| 证书错误 | 核对本实例 CA 指纹、设备时间、iOS 完全信任和 Git 实际证书库。检查数据目录是否被更换 |
| 推送成功但无审计 | 检查实际端口、域名、`socks5h`、客户端直连规则、URL 专属 Git 代理、网关透传/内部域名白名单。只做网页测试不会生成 Push 记录 |
| 员工名为 `ss-port-数字` | 检查 `port_users` 键是否与实际端口一致，重启后新连接生效 |
| 503 或策略异常 | 查网关日志、SQLite 文件权限、磁盘和策略 JSON。先恢复有效配置，不清空数据库 |
| 大包 RPC 失败 | 用另一版本 Git 和同一测试仓库对照，确认上游支持分块传输。不要全局关闭 TLS 校验或盲目调大缓冲 |

## 7. 回退

**网关故障时先退出联动，单独停止 GitGateway 会让已命中的站点继续失败。** 以下命令保留当前所有 SS 账号和口令，仅清空灰度列表。此后这些连接恢复普通 SS 转发，联动审计和指定 Git SSH 拒绝同时停止。

```bash
(
  set -e
  umask 077
  cd /etc/sslink
  cp -p config.json config.before-rollback.json
  jq '.gitgateway.enabled_ports = []' config.json >config.next
  install -o root -g sslink -m 640 config.next config.json
  unlink config.next
  systemctl restart sslink
)
systemctl is-active sslink
journalctl -u sslink -n 15 --no-pager
```

1. 客户端重连，复测普通网站和测试仓库读取。若配置已损坏，恢复最近可用备份再重启。首次试点的 `config.before-pilot.json` 不含后来新增的账号，勿直接覆盖扩围后的配置。
2. 若 SS 本身异常，切回保留的旧节点。确认业务恢复且无其他调用方后，才执行 `systemctl disable --now gitgw`。本手册未改全局 Git 配置，结束临时客户端和 SSH 隧道即可。Ubuntu 若按第 3 节安装了系统 CA，确认不再使用后执行 `sudo unlink /usr/local/share/ca-certificates/gitgateway.crt && sudo update-ca-certificates --fresh`。正式退出时恢复 Shadowrocket 原路由，移除仅用于本次试点的 CA。
3. 升级前保留旧发布包、服务配置、`/var/lib/gitgw/certs/` 和 SQLite 一致性备份，可执行 `sqlite3 /var/lib/gitgw/gitgw.db ".backup '/root/gitgw-$(date +%Y%m%d-%H%M%S).db'"`。版本回退优先恢复原程序和配置，保留审计数据。不要删除数据目录，CA 缺失或不可读时程序可能生成新根证书。
