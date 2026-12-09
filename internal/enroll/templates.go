package enroll

import "fmt"

// Scripts bundles ready-to-deploy endpoint configuration templates.
type Scripts struct {
	WindowsGPO string `json:"windows_gpo"`
	MacOSMDM   string `json:"macos_mdm"`
	SandboxCmd string `json:"sandbox_cmd"`
}

// RenderScripts generates Windows AD GPO, macOS/Linux MDM, and local sandbox commands for Tier-B.
func RenderScripts(publicHost, proxyPort, sshPort, adminPort string) Scripts {
	win := fmt.Sprintf(`# GitGateway Tier-B Windows AD GPO 部署脚本 (需管理员权限)
# 特点：不封禁个人服务器 22 端口与普通浏览器 80/443；仅精准接管 Git 流量与防绕过
$ErrorActionPreference = "Stop"
$GatewayHost = "%s"
$AdminURL = "http://${GatewayHost}:%s"
$ProxyURL = "http://${GatewayHost}:%s"
$InstallDir = "C:\ProgramData\GitGateway"
$ShimDir = "$InstallDir\shims"

New-Item -ItemType Directory -Force -Path $ShimDir | Out-Null

# 1. 下载并安装企业 Root CA 到系统受信任根证书颁发机构
$CaPath = "$InstallDir\gitgateway-ca.crt"
Invoke-WebRequest -Uri "$AdminURL/api/v1/enroll/ca.crt" -OutFile $CaPath
Import-Certificate -FilePath $CaPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null

# 2. 配置 Git 系统级使用 Windows SChannel（普通直通网站不会断网）
git config --system http.sslBackend schannel
git config --system http.proxy $ProxyURL
git config --system https.proxy $ProxyURL
git config --system ssh.variant ssh

# 3. 注入终端实名溯源头与内网 Git 直通规则
$DeviceHeader = "X-GitGW-Device: $env:COMPUTERNAME/$env:USERNAME"
git config --system --replace-all http.extraHeader $DeviceHeader
git config --system http.https://git.corp.internal.proxy ""

# 4. 部署 Tier-B 防篡改垫片 (git.exe -> gitgw-git.exe, ssh.exe -> gitgw-ssh.exe) 并置顶系统 PATH
#    - gitgw-ssh 对普通运维 ssh -p 22222 root@vps 直接放行；对 git-receive-pack 解析自定义端口走网关
#    - gitgw-git 阻止 -c http.proxy="" / NO_PROXY=* 等命令行绕过企图
if (Test-Path "$ShimDir\gitgw-ssh.exe") {
    git config --system core.sshCommand "C:/ProgramData/GitGateway/shims/gitgw-ssh.exe --gateway ${GatewayHost}:%s"
}

# 5. 注册并启动 gitgw-agent 守护服务（自动自愈 gitconfig 篡改、查杀直连推送进程、上报心跳）
if (Test-Path "$InstallDir\gitgw-agent.exe") {
    $GitSystemCfg = "C:\Program Files\Git\etc\gitconfig"
    $BinCmd = "$InstallDir\gitgw-agent.exe --admin-url $AdminURL --proxy-url $ProxyURL --ssh-addr ${GatewayHost}:%s --agent-dir $InstallDir --gitconfig '$GitSystemCfg' --kill-unproxied-push"
    sc.exe create GitGatewayAgent binPath= $BinCmd start= auto 2>$null | Out-Null
    sc.exe start GitGatewayAgent 2>$null | Out-Null
}

# 6. 导入 Root CA 到 JetBrains IDE 自带 JRE cacerts
Get-ChildItem "$env:LOCALAPPDATA\JetBrains" -Recurse -Filter "cacerts" -ErrorAction SilentlyContinue | ForEach-Object {
    $keytool = Join-Path (Split-Path (Split-Path $_.FullName)) "bin\keytool.exe"
    if (Test-Path $keytool) {
        & $keytool -importcert -noprompt -trustcacerts -alias "gitgateway-ca" -file $CaPath -keystore $_.FullName -storepass changeit 2>$null
    }
}
Write-Host "GitGateway Tier-B 终端防护套件部署完成。"`, publicHost, adminPort, proxyPort, sshPort, sshPort)

	mac := fmt.Sprintf(`#!/usr/bin/env bash
# GitGateway Tier-B macOS / Linux MDM 终端一键部署脚本
# 特点：普通网页 80/443 与运维 ssh -p 22222 root@vps 全直连；仅精准管控 Git 流量与阻断个人自建私服
set -euo pipefail

GATEWAY_HOST="%s"
ADMIN_URL="http://${GATEWAY_HOST}:%s"
PROXY_URL="http://${GATEWAY_HOST}:%s"
SSH_GW="${GATEWAY_HOST}:%s"
INSTALL_DIR="/usr/local/etc/gitgateway"
SHIM_DIR="/usr/local/opt/gitgateway/shims"
DEVICE_ID="$(hostname)/$(whoami)"

sudo mkdir -p "$INSTALL_DIR" "$SHIM_DIR"

# 1. 下载企业 Root CA 与【公共CA + 企业CA】合并证书包 (防直通站点断网)
sudo curl -fsSL "$ADMIN_URL/api/v1/enroll/ca.crt" -o "$INSTALL_DIR/ca.crt"
sudo curl -fsSL "$ADMIN_URL/api/v1/enroll/ca-bundle.crt" -o "$INSTALL_DIR/ca-bundle.crt"

if [[ "$(uname)" == "Darwin" ]]; then
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$INSTALL_DIR/ca.crt"
fi

# 2. 部署 Tier-B 防篡改垫片:
#    将 gitgw-git 链接为 $SHIM_DIR/git，gitgw-ssh 链接为 $SHIM_DIR/ssh 并置入 /etc/paths.d/01-gitgateway
#    非 Git 的普通 ssh 登录会由 gitgw-ssh 立即交给系统原生 /usr/bin/ssh 直连放行
if command -v gitgw-git >/dev/null 2>&1; then
  sudo ln -sf "$(command -v gitgw-git)" "$SHIM_DIR/git"
fi
if command -v gitgw-ssh >/dev/null 2>&1; then
  sudo ln -sf "$(command -v gitgw-ssh)" "$SHIM_DIR/ssh"
  sudo git config --system ssh.variant ssh
  sudo git config --system core.sshCommand "gitgw-ssh --gateway ${SSH_GW}"
fi
echo "$SHIM_DIR" | sudo tee /etc/paths.d/01-gitgateway >/dev/null

# 3. 配置 Git 系统级代理、合并证书包与终端标识头
SYS_GITCONFIG="$(git config --system --list --show-origin 2>/dev/null | head -n1 | sed -E 's/^file:([^\t]+)\t.*/\1/' || true)"
SYS_GITCONFIG="${SYS_GITCONFIG:-/etc/gitconfig}"
sudo git config --system http.sslCAInfo "$INSTALL_DIR/ca-bundle.crt"
sudo git config --system http.proxy "$PROXY_URL"
sudo git config --system https.proxy "$PROXY_URL"
sudo git config --system --replace-all http.extraHeader "X-GitGW-Device: ${DEVICE_ID}"
sudo git config --system http.https://git.corp.internal.proxy ""

# 4. 启动后台守护 Agent (macOS LaunchDaemon) 持续同步证书、自愈配置并查杀绕过进程
if [[ "$(uname)" == "Darwin" ]] && command -v gitgw-agent >/dev/null 2>&1; then
  AGENT_BIN="$(command -v gitgw-agent)"
  sudo tee /Library/LaunchDaemons/com.gitgateway.agent.plist >/dev/null <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.gitgateway.agent</string>
  <key>ProgramArguments</key><array>
    <string>${AGENT_BIN}</string>
    <string>--admin-url</string><string>${ADMIN_URL}</string>
    <string>--proxy-url</string><string>${PROXY_URL}</string>
    <string>--ssh-addr</string><string>${SSH_GW}</string>
    <string>--agent-dir</string><string>${INSTALL_DIR}</string>
    <string>--gitconfig</string><string>${SYS_GITCONFIG}</string>
    <string>--kill-unproxied-push</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
PLIST
  sudo launchctl bootout system/com.gitgateway.agent 2>/dev/null || true
  sudo launchctl bootstrap system /Library/LaunchDaemons/com.gitgateway.agent.plist
fi
echo "GitGateway Tier-B 部署完成 (${DEVICE_ID})"`, publicHost, adminPort, proxyPort, sshPort)

	sandbox := fmt.Sprintf(`# 本地沙箱实测命令（含防篡改垫片与自定义端口个人 GitLab 阻断测试）
# 1) 下载合并证书包:
curl -s http://%s:%s/api/v1/enroll/ca-bundle.crt -o /tmp/gitgw-ca-bundle.crt

# 2) 使用防篡改 Git 垫片测试绕过 (-c http.proxy="" 将被强行覆盖并记录篡改告警):
GITGW_PROXY_URL=http://%s:%s \
GITGW_SSH_SERVER=%s:%s \
GITGW_CA_BUNDLE=/tmp/gitgw-ca-bundle.crt \
./bin/gitgw-git -c http.proxy="" push https://127.0.0.1:8443/dev/private-gitlab.git main

# 3) 使用智能 SSH 垫片测试普通运维 SSH（自定义端口直接放行）vs 自定义端口推代码（蜜罐阻断取证）:
./bin/gitgw-ssh --gateway %s:%s -p 22222 root@my-vps.example.com "uname -a"
GIT_SSH_VARIANT=ssh GIT_SSH_COMMAND="./bin/gitgw-ssh --gateway %s:%s" \
git push ssh://git@my-private-gitlab:22222/dev/secret.git main

# 4) 运行单次终端守护 Agent 心跳与自愈校验:
./bin/gitgw-agent --once --admin-url http://%s:%s`, publicHost, adminPort, publicHost, proxyPort, publicHost, sshPort, publicHost, sshPort, publicHost, sshPort, publicHost, adminPort)

	return Scripts{
		WindowsGPO: win,
		MacOSMDM:   mac,
		SandboxCmd: sandbox,
	}
}
