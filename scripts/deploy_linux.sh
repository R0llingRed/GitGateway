#!/usr/bin/env bash
# Ubuntu 24.04 + systemd. Run "package" on the build host, other commands as root.
set -euo pipefail
usage() {
  cat <<'HELP'
deploy_linux.sh package amd64|arm64 [output.tgz]
deploy_linux.sh install [PORT USER NODE_ID CORP_DOMAINS]   # 首次安装需四个参数，默认不联动
gitgwctl add PORT USER       # 增加普通 SS 账号
gitgwctl gray PORT ...       # 用所列端口替换灰度集合
gitgwctl rollback            # 全部退出联动，保留账号
gitgwctl restore             # 恢复上次变更前的 SS 配置
gitgwctl revert              # 切换回上一程序版本，保留数据和配置
gitgwctl status
HELP
}
die() { echo "$*" >&2; exit 1; }
action=${1:-help}
case "$action" in
  help|-h|--help) usage; exit ;;
  package)
    arch=${2:-}
    [[ $arch == amd64 || $arch == arm64 ]] || die '请指定 amd64 或 arm64'
    src=$(cd "$(dirname "$0")/.." && pwd)
    out=${3:-gitgw-linux-$arch.tgz}
    [[ $out == /* ]] || out="$PWD/$out"
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    cd "$src"
    test -s web/dist/index.html || die '先在 web 目录执行 npm ci && npm run build'
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$stage/gitgw" ./cmd/gitgw
    COPYFILE_DISABLE=1 tar --no-xattrs --exclude='__pycache__' --exclude='*.pyc' -czf "$out" \
      scripts/deploy_linux.sh shadowsocks-python/shadowsocks web/dist -C "$stage" gitgw
    echo "$out"
    exit ;;
  install|add|gray|rollback|restore|revert|status) shift ;;
  *) usage; exit 2 ;;
esac

[[ $EUID == 0 ]] || die '请使用 sudo'
umask 027
base=/opt/gitgw
conf=/etc/sslink/config.json
previous=/etc/sslink/config.previous.json
units=/etc/systemd/system
exec 9>/run/gitgw-deploy.lock
flock 9
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

check_port() {
  if [[ ! $1 =~ ^[1-9][0-9]{0,4}$ ]] || (( $1 < 1024 || $1 > 65535 )); then die "无效端口 $1"; fi
}
free_port() {
  check_port "$1"
  local sockets
  sockets=$(ss -H -lntu "sport = :$1")
  [[ -z $sockets ]] || die "端口 $1 已占用"
}
validate() {
  # 与 ssserver 共用解析器，检查配置不启动监听。
  (cd "$1/shadowsocks-python" && /usr/bin/python3 -B -c '
from shadowsocks import shell
shell.get_config(False)
' -c "$2")
}
write_conf() {
  install -o root -g sslink -m 640 "$1" "$2.next" && mv -f "$2.next" "$2"
}
ss_ready() {
  local ports listening
  ports=$(jq -r '.port_password | keys[]' "$conf") || return 1
  for _ in {1..20}; do
    sleep 0.25
    listening=$(ss -H -lnt | awk '{sub(/^.*:/,"",$4);print $4}')
    if systemctl is-active --quiet sslink && ! grep -Fvxq -f <(echo "$listening") <<<"$ports"; then
      return 0
    fi
  done
  return 1
}
gw_ready() {
  for _ in {1..20}; do
    sleep 0.25
    if systemctl is-active --quiet gitgw && curl --noproxy '*' -fs --max-time 1 http://127.0.0.1:9090/api/v1/health >/dev/null; then
      return 0
    fi
  done
  return 1
}
switch_link() {
  ln -s "$1" "$base/$2.next" && mv -Tf "$base/$2.next" "$base/$2"
}
activate() {
  local target=$1 old
  old=$(readlink "$base/current" || true)
  validate "$target" "$conf"
  switch_link "$target" current
  if systemctl restart gitgw && gw_ready && systemctl restart sslink && ss_ready; then
    if [[ -n $old && $old != "$target" ]]; then switch_link "$old" previous; fi
    echo "已运行 $target"
    openssl x509 -in /var/lib/gitgw/certs/ca.crt -noout -fingerprint -sha256
    return
  fi
  if [[ -n $old && $old != "$target" ]]; then
    echo "新版启动失败，恢复 $old" >&2
    switch_link "$old" current
    systemctl restart gitgw sslink
    if ! gw_ready || ! ss_ready; then die '旧版恢复失败，请查 journalctl -u gitgw -u sslink'; fi
  fi
  die '部署失败，请查 journalctl -u gitgw -u sslink'
}
install_services() {
  cat >"$units/gitgw.service" <<'UNIT'
[Unit]
Description=GitGateway
After=network-online.target

[Service]
User=gitgw
LimitNOFILE=65536
WorkingDirectory=/opt/gitgw/current
EnvironmentFile=/etc/gitgw.env
UMask=0077
ExecStart=/opt/gitgw/current/gitgw --trusted-proxy-mode --proxy-addr 127.0.0.1:8080 --ssh-addr 127.0.0.1:2222 --admin-addr 127.0.0.1:9090 --data-dir /var/lib/gitgw --web-dist /opt/gitgw/current/web/dist
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
  cat >"$units/sslink.service" <<'UNIT'
[Unit]
Description=Shadowsocks GitGateway routing
After=network-online.target gitgw.service

[Service]
User=sslink
LimitNOFILE=65536
WorkingDirectory=/opt/gitgw/current/shadowsocks-python
ExecStart=/usr/bin/python3 -B -u /opt/gitgw/current/shadowsocks-python/shadowsocks/server.py -c /etc/sslink/config.json
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$units/gitgw.service" "$units/sslink.service"
  systemctl daemon-reload
  systemctl enable gitgw sslink
}
install_release() {
  local src release
  src=$(dirname "$(dirname "$(readlink -f "$0")")")
  if [[ ! -f $src/gitgw && -f $src/go.mod ]]; then
    (cd "$src" && CGO_ENABLED=0 go build -o "$work/gitgw" ./cmd/gitgw)
  else
    cp "$src/gitgw" "$work/gitgw"
  fi
  chmod 755 "$work/gitgw"
  # gitgw 使用 flag.ContinueOnError，--help 输出帮助后返回非零。
  "$work/gitgw" --help >"$work/help" 2>&1 || :
  grep -qF -- '-trusted-proxy-mode' "$work/help" || die '请检查 Linux 发布包架构'
  [[ -s $src/web/dist/index.html ]] || die '缺少 web/dist'
  if [[ ! -L $base/current ]]; then
    systemctl daemon-reload
    [[ $# == 4 && -n $2 && $4 =~ ^[a-zA-Z0-9.,-]+$ ]] || die '首次安装请指定 PORT USER NODE_ID CORP_DOMAINS'
    [[ ! -e $units/gitgw.service && ! -e $units/sslink.service && ! -e $conf ]] || die '检测到已有手工部署，请先保留旧节点并使用独立实例'
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends python3 openssl ca-certificates curl jq sqlite3 iproute2
    for port in 8080 9090 2222 "$1"; do free_port "$port"; done
    [[ $1 != 8080 && $1 != 9090 && $1 != 2222 ]] || die 'SS 端口不能和网关重叠'
    jq -n --arg p "$1" --arg u "$2" --arg node "$3" --rawfile pass <(openssl rand -hex 24) '
      {server:"0.0.0.0",method:"aes-256-gcm",workers:2,timeout:300,
       port_password:{($p):($pass|rtrimstr("\n"))},port_users:{($p):$u},
       forbidden_ip:["127.0.0.0/8","::1/128","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","fc00::/7","fe80::/10"],
       gitgateway:{proxy:"127.0.0.1:8080",node_id:$node,https_hosts:["github.com"],
        ssh_targets:["github.com:22","ssh.github.com:443"],enabled_ports:[]}}' >"$work/init"
    validate "$src" "$work/init"
    for u in gitgw sslink; do
      id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$u"
    done
    install -d -m 700 -o gitgw -g gitgw /var/lib/gitgw
    install -d -m 750 -g sslink /etc/sslink
    write_conf "$work/init" "$conf"
    printf 'GITGW_CORP_DOMAINS=%s\n' "$4" >/etc/gitgw.env
  fi
  install -d -m 755 "$base" "$base/releases"
  release=$(mktemp -d "$base/releases/$(date +%Y%m%d-%H%M%S).XXXXXX")
  mkdir -p "$release"/{web,shadowsocks-python,scripts}
  cp -R "$src/web/dist" "$release/web/"
  cp -R "$src/shadowsocks-python/shadowsocks" "$release/shadowsocks-python/"
  install -m 755 "$work/gitgw" "$release/gitgw"
  install -m 755 "$src/scripts/deploy_linux.sh" "$release/scripts/"
  chmod -R a+rX "$release"
  if [[ -L $base/current ]] && diff -qr "$base/current/" "$release/" >/dev/null; then
    rm -rf "$release"
    echo '版本一致，保留现有配置和连接'
    systemctl start gitgw sslink
    if ! gw_ready || ! ss_ready; then die '服务未就绪'; fi
    return
  fi
  if [[ ! -L $base/current ]]; then install_services; fi
  ln -sfn "$base/current/scripts/deploy_linux.sh" /usr/local/sbin/gitgwctl
  activate "$release"
}

if [[ $action == install ]]; then install_release "$@"; exit; fi
[[ -L $base/current ]] || die '请先执行 install'
case "$action" in
  status)
    readlink "$base/current"
    jq '{node:.gitgateway.node_id,accounts:.port_users,gray:.gitgateway.enabled_ports}' "$conf"
    systemctl is-active gitgw sslink
    if ! gw_ready || ! ss_ready; then die '服务未就绪'; fi
    exit ;;
  revert)
    [[ -d $base/previous ]] || die '没有上一版本'
    activate "$(readlink "$base/previous")"
    exit ;;
  add)
    [[ $# == 2 && -n $2 ]] || die 'add PORT USER'
    free_port "$1"
    [[ $1 != 8080 && $1 != 9090 && $1 != 2222 ]] || die "端口与网关重叠"
    jq --arg p "$1" --arg u "$2" --rawfile pass <(openssl rand -hex 24) '
      if .port_password[$p] then error("端口已配置") else
      .port_password[$p]=($pass|rtrimstr("\n")) | .port_users[$p]=$u end' "$conf" >"$work/new" ;;
  gray|rollback)
    if [[ $action == gray && $# == 0 ]]; then die 'gray PORT ...，关闭全部请用 rollback'; fi
    if [[ $action == rollback ]]; then set --; fi
    for port in "$@"; do check_port "$port"; done
    jq --args '(.port_password|keys) as $known |
      if ($ARGS.positional - $known | length)>0 then error("含未配置端口")
      else .gitgateway.enabled_ports=($ARGS.positional|map(tonumber)|unique) end' \
      "$@" <"$conf" >"$work/new" ;;
  restore)
    [[ -s $previous ]] || die '没有配置备份'
    cp "$previous" "$work/new" ;;
esac
validate "$base/current" "$work/new"
if jq -e -s '.[0]==.[1]' "$conf" "$work/new" >/dev/null; then echo '配置无变化'; exit; fi
write_conf "$conf" "$previous"
write_conf "$work/new" "$conf"
if ! systemctl restart sslink || ! ss_ready; then
  write_conf "$previous" "$conf"
  systemctl restart sslink
  ss_ready || die '原配置恢复失败，请查 journalctl -u sslink'
  die '新配置启动失败，已恢复原配置'
fi
jq '{accounts:.port_users,gray:.gitgateway.enabled_ports}' "$conf"
