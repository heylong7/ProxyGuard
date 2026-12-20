#!/usr/bin/env sh
set -eu

DEFAULT_REPO="${PG_REPO:-heylong7/ProxyGuard}"
REPO="$DEFAULT_REPO"
VERSION="latest"
LOCAL_BIN=""
UNINSTALL=0
SETUP_SSH_ALERT=0
SETUP_FAIL2BAN=0
CONFIG_PATH="/etc/proxy-guard/config.yaml"

info()  { printf '\033[36m[INFO]\033[0m %s\n' "$*"; }
ok()    { printf '\033[32m[OK]\033[0m %s\n' "$*"; }
warn()  { printf '\033[33m[WARN]\033[0m %s\n' "$*" >&2; }
fatal() { printf '\033[31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
ProxyGuard v0.2 独立一键部署脚本（内嵌 sing-box，支持 systemd / Alpine OpenRC 与导入 233boy 配置）

用法:
  curl -fsSL https://github.com/${DEFAULT_REPO}/raw/main/install.sh | sh -s -- [选项]
  bash <(curl -fsSL https://github.com/${DEFAULT_REPO}/raw/main/install.sh) [选项]

选项:
  -v, --version <tag>     安装指定版本（默认 latest，例如 v0.2.0-beta.2）
      --repo <owner/repo> 指定 GitHub 仓库（默认 ${DEFAULT_REPO}）
      --local <path>      使用本地已编译二进制安装
      --ssh-alert         配置 Linux pam_exec：SSH 登录成功即时推送 Telegram
      --fail2ban          自动安装并启用 fail2ban 防 SSH 爆破
      --uninstall         卸载 ProxyGuard（如原有机子装过 233boy sing-box，可一键恢复启用）
  -h, --help              显示帮助
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version) VERSION="$2"; shift 2 ;;
    --repo)       REPO="$2"; shift 2 ;;
    --local)      LOCAL_BIN="$2"; shift 2 ;;
    --ssh-alert)  SETUP_SSH_ALERT=1; shift ;;
    --fail2ban)   SETUP_FAIL2BAN=1; shift ;;
    --uninstall)  UNINSTALL=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            fatal "未知参数: $1 (使用 -h 查看帮助)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || fatal "请使用 root 权限运行"
[ "$(uname -s)" = "Linux" ] || fatal "仅支持 Linux 服务器"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  INIT_SYS="systemd"
elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
  INIT_SYS="openrc"
elif command -v systemctl >/dev/null 2>&1; then
  INIT_SYS="systemd"
else
  fatal "未检测到 systemd 或 OpenRC"
fi

do_uninstall() {
  info "正在卸载 ProxyGuard..."
  if [ "$INIT_SYS" = "systemd" ]; then
    systemctl stop proxy-guard 2>/dev/null || true
    systemctl disable proxy-guard 2>/dev/null || true
    rm -f /etc/systemd/system/proxy-guard.service
    systemctl daemon-reload
  else
    rc-service proxy-guard stop 2>/dev/null || true
    rc-update del proxy-guard default 2>/dev/null || true
    rm -f /etc/init.d/proxy-guard
  fi

  rm -f /usr/local/bin/proxy-guard /usr/local/bin/pg /run/proxy-guard.sock
  rm -f /usr/local/bin/pg-ssh-notify.sh
  if [ -f /etc/pam.d/sshd ]; then
    sed -i '/pg-ssh-notify\.sh/d' /etc/pam.d/sshd || true
  fi

  if [ "$INIT_SYS" = "systemd" ]; then
    if systemctl list-unit-files | grep -q '^sing-box\.service'; then
      info "检测到本机保留有原 sing-box.service（233boy），正在恢复启用..."
      systemctl enable --now sing-box 2>/dev/null || warn "恢复 sing-box.service 失败，请手动检查"
    fi
  elif [ -x /etc/init.d/sing-box ]; then
    info "检测到本机保留有原 sing-box OpenRC 服务（233boy），正在恢复启用..."
    rc-update add sing-box default 2>/dev/null || true
    rc-service sing-box start 2>/dev/null || warn "恢复 sing-box 服务失败，请手动检查"
  fi
  ok "ProxyGuard 已卸载（配置文件 /etc/proxy-guard 与数据目录 /var/lib/proxy-guard 已保留，可按需手动删除）"
  exit 0
}

[ "$UNINSTALL" -eq 1 ] && do_uninstall

case "$(uname -m)" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)             fatal "不支持的架构: $(uname -m)" ;;
esac

# v0.1 升级保护：检测到旧版 clash_api / singbox 字段时不静默覆盖
if [ -f "$CONFIG_PATH" ] && grep -qE '^(clash_api|singbox):' "$CONFIG_PATH"; then
  warn "检测到旧版 ProxyGuard v0.1 配置文件 ($CONFIG_PATH)！"
  warn "v0.2 改为独立内嵌 sing-box 架构，不会直接覆盖旧配置。"
  cp -f "$CONFIG_PATH" "${CONFIG_PATH}.v01.bak"
  info "已自动备份旧配置到 ${CONFIG_PATH}.v01.bak，安装完成后将引导 pg init 平滑导入。"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
STAGED_BIN="${TMP_DIR}/proxy-guard"
ASSET="proxy-guard-linux-${ARCH}"

download_file() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    fatal "未找到 curl 或 wget"
  fi
}

if [ -n "$LOCAL_BIN" ]; then
  [ -f "$LOCAL_BIN" ] || fatal "未找到本地二进制: $LOCAL_BIN"
  cp -f "$LOCAL_BIN" "$STAGED_BIN"
else
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    case "$VERSION" in
      v*) ;;
      *)  VERSION="v${VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  info "正在下载 ${ASSET} (${REPO} @ ${VERSION})..."
  download_file "${BASE_URL}/checksums.txt" "${TMP_DIR}/checksums.txt"
  download_file "${BASE_URL}/${ASSET}" "$STAGED_BIN"

  EXPECT="$(awk -v t="$ASSET" '{n=$NF; sub(/^\*/, "", n); if (n==t || n~("/"t"$")) {print tolower($1); exit}}' "${TMP_DIR}/checksums.txt")"
  ACTUAL="$(sha256sum "$STAGED_BIN" | awk '{print tolower($1)}')"
  [ -n "$EXPECT" ] && [ "$EXPECT" = "$ACTUAL" ] || fatal "SHA256 校验失败"
  ok "SHA256 校验通过"
fi

mkdir -p /usr/local/bin
install -m 0755 "$STAGED_BIN" /usr/local/bin/proxy-guard
ln -sfn /usr/local/bin/proxy-guard /usr/local/bin/pg
ok "已安装 /usr/local/bin/proxy-guard 并创建命令软链: pg"

# 初始化配置（若不存在或为旧版 v0.1 配置）
if [ ! -f "$CONFIG_PATH" ] || grep -qE '^(clash_api|singbox):' "$CONFIG_PATH"; then
  if [ -r /dev/tty ]; then
    /usr/local/bin/proxy-guard init -c "$CONFIG_PATH" < /dev/tty
  else
    warn "非交互终端，请稍后手动执行 pg init 生成配置"
  fi
fi

# 若本机已有 233boy sing-box 服务运行，停用释放端口（保留 /etc/sing-box 原文件）
if [ "$INIT_SYS" = "systemd" ]; then
  if systemctl is-active --quiet sing-box 2>/dev/null; then
    info "正在停用原 sing-box.service 以便 ProxyGuard 接管端口（原 /etc/sing-box 文件保留不动）..."
    systemctl stop sing-box
    systemctl disable sing-box 2>/dev/null || true
  fi
elif [ -x /etc/init.d/sing-box ] && rc-service sing-box status >/dev/null 2>&1; then
  info "正在停用原 sing-box OpenRC 服务以便 ProxyGuard 接管端口（原 /etc/sing-box 文件保留不动）..."
  rc-service sing-box stop
  rc-update del sing-box default 2>/dev/null || true
fi

if [ "$INIT_SYS" = "systemd" ]; then
  cat >/etc/systemd/system/proxy-guard.service <<'UNIT'
[Unit]
Description=ProxyGuard - Standalone Carpool Proxy & Guard Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/proxy-guard serve -c /etc/proxy-guard/config.yaml
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

  systemctl daemon-reload
  if [ -f "$CONFIG_PATH" ] && ! grep -qE '^(clash_api|singbox):' "$CONFIG_PATH"; then
    systemctl enable proxy-guard
    systemctl restart proxy-guard
    ok "ProxyGuard 服务已启动（输入 pg 打开交互菜单）"
  fi
else
  cat >/etc/init.d/proxy-guard <<'OPENRC'
#!/sbin/openrc-run

name="proxy-guard"
description="ProxyGuard - Standalone Carpool Proxy & Guard Service"
command="/usr/local/bin/proxy-guard"
command_args="serve -c /etc/proxy-guard/config.yaml"
supervisor="supervise-daemon"
respawn_delay=3
respawn_max=0
rc_ulimit="-n 65536"
output_log="/var/log/proxy-guard.log"
error_log="/var/log/proxy-guard.log"

depend() {
  need net
  after firewall
}
OPENRC
  chmod 0755 /etc/init.d/proxy-guard
  if [ -f "$CONFIG_PATH" ] && ! grep -qE '^(clash_api|singbox):' "$CONFIG_PATH"; then
    rc-update add proxy-guard default >/dev/null 2>&1 || true
    rc-service proxy-guard restart
    ok "ProxyGuard OpenRC 服务已启动（输入 pg 打开交互菜单）"
  fi
fi

if [ "$SETUP_SSH_ALERT" -eq 1 ]; then
  cat >/usr/local/bin/pg-ssh-notify.sh <<'PAMSH'
#!/bin/sh
[ "${PAM_TYPE:-}" = "open_session" ] || exit 0
CFG="/etc/proxy-guard/config.yaml"
TOKEN="$(awk '/bot_token:/{gsub(/["'\'' ]/,"",$2); print $2; exit}' "$CFG")"
CHAT_ID="$(awk '/admin_ids:/{getline; gsub(/[^0-9-]/,""); print; exit}' "$CFG")"
[ -n "$TOKEN" ] && [ -n "$CHAT_ID" ] || exit 0
MSG="SSH 登录提醒: 用户=${PAM_USER:-?} 来源IP=${PAM_RHOST:-?} 主机=$(hostname) 时间=$(date '+%F %T')"
curl -fsS --max-time 5 -X POST "https://api.telegram.org/bot${TOKEN}/sendMessage" \
  -d "chat_id=${CHAT_ID}" --data-urlencode "text=${MSG}" >/dev/null 2>&1 &
PAMSH
  chmod 0755 /usr/local/bin/pg-ssh-notify.sh
  if [ -f /etc/pam.d/sshd ] && ! grep -q 'pg-ssh-notify.sh' /etc/pam.d/sshd; then
    echo 'session optional pam_exec.so /usr/local/bin/pg-ssh-notify.sh' >> /etc/pam.d/sshd
  fi
  ok "已启用 pam_exec SSH 登录 Telegram 提醒"
fi

if [ "$SETUP_FAIL2BAN" -eq 1 ]; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache fail2ban >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q fail2ban
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q fail2ban
  fi
  if [ "$INIT_SYS" = "systemd" ]; then
    systemctl enable --now fail2ban 2>/dev/null || warn "fail2ban 启动失败，请手动检查"
  else
    rc-update add fail2ban default >/dev/null 2>&1 || true
    rc-service fail2ban start 2>/dev/null || warn "fail2ban 启动失败，请手动检查"
  fi
  ok "已安装并启用 fail2ban 防 SSH 爆破"
fi
