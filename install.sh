#!/usr/bin/env bash
set -euo pipefail

DEFAULT_REPO="${PG_REPO:-heylong7/ProxyGuard}"
REPO="$DEFAULT_REPO"
VERSION="latest"
LOCAL_BIN=""
ASSUME_YES=0
FORWARD_ARGS=()

RED='\033[31m'
GREEN='\033[32m'
YELLOW='\033[33m'
CYAN='\033[36m'
RESET='\033[0m'

info()  { printf "${CYAN}[INFO]${RESET} %s\n" "$*"; }
ok()    { printf "${GREEN}[OK]${RESET} %s\n" "$*"; }
warn()  { printf "${YELLOW}[WARN]${RESET} %s\n" "$*" >&2; }
fatal() { printf "${RED}[ERROR]${RESET} %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<EOF
ProxyGuard 一键部署脚本 (配合 233boy/sing-box 落地机使用)

用法:
  bash <(wget -qO- https://github.com/${DEFAULT_REPO}/raw/main/install.sh) [选项]
  curl -fsSL https://github.com/${DEFAULT_REPO}/raw/main/install.sh | bash -s -- [选项]

选项:
  -v, --version <tag>     安装指定 Release 版本 (默认: latest，例如 v0.1.0)
      --repo <owner/repo> 指定 GitHub 仓库坐标 (默认: ${DEFAULT_REPO}，亦支持 PG_REPO 环境变量)
      --local <path>      使用本地已编译的二进制文件安装 (跳过 GitHub 下载，方便本地验证)
  -y, --yes               非交互静默安装 (存量未命名凭据自动赋名 u1/u2，其余采用默认配置)
      --billing-mode <m>  指定流量计费方式 (in_plus_out | out_only | max(in,out)，默认: in_plus_out)
      --reset-day <1-31>  指定每月流量账期重置日 (1-31，默认: 1，不足该天数的月份按月底重置)
      --tg-token <token>  指定 Telegram Bot Token
      --tg-admin <ids>    指定 Telegram 管理员数字 ID (逗号分隔)
      --relay <spec>      指定中转映射 <名称>=<IP1,IP2>[:exclusive] (可多次传入)
      --relay-ufw         为 --relay 指定的中转 IP 同步添加代理端口 ufw allow 白名单
  -c <config.yaml>        自定义主配置文件路径 (默认: /etc/proxy-guard/config.yaml)
  -h, --help              显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version)
      [[ $# -ge 2 ]] || fatal "$1 需要指定版本号参数"
      VERSION="$2"
      shift 2
      ;;
    --repo)
      [[ $# -ge 2 ]] || fatal "--repo 需要指定 <owner/repo>"
      REPO="$2"
      shift 2
      ;;
    --local)
      [[ $# -ge 2 ]] || fatal "--local 需要指定本地二进制路径"
      LOCAL_BIN="$2"
      shift 2
      ;;
    -y|--yes)
      ASSUME_YES=1
      FORWARD_ARGS+=("-y")
      shift
      ;;
    --relay-ufw)
      FORWARD_ARGS+=("--relay-ufw")
      shift
      ;;
    --billing-mode|--reset-day|--tg-token|--tg-admin|--relay|-c|--data-dir|--log-file)
      [[ $# -ge 2 ]] || fatal "$1 需要参数值"
      FORWARD_ARGS+=("$1" "$2")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fatal "未知参数: $1 (使用 -h 查看帮助)"
      ;;
  esac
done

[[ "${EUID:-$(id -u)}" -eq 0 ]] || fatal "请使用 root 权限运行此安装脚本 (例如 sudo -i 后执行)"
[[ "$(uname -s)" == "Linux" ]] || fatal "ProxyGuard 仅支持 Linux 系统落地机部署"
command -v systemctl >/dev/null 2>&1 || fatal "未检测到 systemd (systemctl)，不支持当前系统环境"

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fatal "暂不支持的 CPU 架构: ${RAW_ARCH} (仅支持 amd64 / arm64)" ;;
esac

# 严格前置检查：必须已安装 sing-box 并存在入站配置 (未检测到直接退出，不产生垃圾包或残留文件)
if [[ ! -x "/etc/sing-box/bin/sing-box" ]] && ! command -v sing-box >/dev/null 2>&1; then
  fatal "未检测到已安装的 sing-box！请先安装 sing-box (如 233boy/sing-box) 并创建至少一个入站配置后再运行本脚本。"
fi
if [[ ! -f "/etc/sing-box/config.json" ]] || [[ ! -d "/etc/sing-box/conf" ]]; then
  fatal "未检测到 /etc/sing-box/config.json 或 /etc/sing-box/conf 目录！请先确认 sing-box 已初始化。"
fi
shopt -s nullglob
CONF_FILES=(/etc/sing-box/conf/*.json)
shopt -u nullglob
HAS_INBOUND_FILE=0
for f in "${CONF_FILES[@]}"; do
  if [[ "$(basename "$f")" != "00-pg-guard.json" ]]; then
    HAS_INBOUND_FILE=1
    break
  fi
done
if [[ "$HAS_INBOUND_FILE" -eq 0 ]] && ! grep -q '"inbounds"' /etc/sing-box/config.json 2>/dev/null; then
  fatal "未在 /etc/sing-box/conf 中检测到任何入站配置文件！请先创建入站 (例如执行 sb add) 后再运行本脚本。"
fi

# 按需安装缺失的系统依赖包 (绝不擅自执行 ufw enable，防止锁死自定义端口 SSH)
install_missing_packages() {
  local pkg_mgr=""
  local tc_pkg="iproute2"
  local ct_pkg="conntrack"
  if command -v apt-get >/dev/null 2>&1; then
    pkg_mgr="apt"
  elif command -v dnf >/dev/null 2>&1; then
    pkg_mgr="dnf"
    tc_pkg="iproute-tc"
    ct_pkg="conntrack-tools"
  elif command -v yum >/dev/null 2>&1; then
    pkg_mgr="yum"
    tc_pkg="iproute-tc"
    ct_pkg="conntrack-tools"
  fi

  local pkgs=()
  command -v ufw >/dev/null 2>&1        || pkgs+=("ufw")
  command -v conntrack >/dev/null 2>&1  || pkgs+=("$ct_pkg")
  command -v tc >/dev/null 2>&1         || pkgs+=("$tc_pkg")
  command -v sha256sum >/dev/null 2>&1  || pkgs+=("coreutils")
  if [[ -z "$LOCAL_BIN" ]] && ! command -v wget >/dev/null 2>&1 && ! command -v curl >/dev/null 2>&1; then
    pkgs+=("curl")
  fi
  if [[ ! -d "/etc/ssl/certs" ]]; then
    pkgs+=("ca-certificates")
  fi

  if [[ "${#pkgs[@]}" -eq 0 ]]; then
    return 0
  fi

  info "正在安装缺失的系统依赖包: ${pkgs[*]} (不会自动启用 ufw 防火墙)..."
  case "$pkg_mgr" in
    apt)
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
      ;;
    dnf)
      dnf install -y -q "${pkgs[@]}"
      ;;
    yum)
      yum install -y -q "${pkgs[@]}"
      ;;
    *)
      fatal "无法自动安装依赖 (${pkgs[*]})，请手动安装后重试。"
      ;;
  esac
}

download_file() {
  local url="$1"
  local dst="$2"
  if command -v wget >/dev/null 2>&1; then
    wget -qO "$dst" "$url"
  elif command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$dst" "$url"
  else
    fatal "未找到 wget 或 curl 下载工具"
  fi
}

install_missing_packages

TMP_DIR="$(mktemp -d)"
TARGET_TMP=""
SYM_TMP=""
cleanup() {
  rm -rf "$TMP_DIR"
  [[ -n "$TARGET_TMP" ]] && rm -f "$TARGET_TMP"
  [[ -n "$SYM_TMP" ]] && rm -f "$SYM_TMP"
}
trap cleanup EXIT

STAGED_BIN="${TMP_DIR}/proxy-guard"
ASSET_NAME="proxy-guard-linux-${ARCH}"

if [[ -n "$LOCAL_BIN" ]]; then
  [[ -f "$LOCAL_BIN" ]] || fatal "未找到指定的本地二进制文件: $LOCAL_BIN"
  info "使用本地二进制安装: $LOCAL_BIN"
  cp -f "$LOCAL_BIN" "$STAGED_BIN"
else
  if [[ "$VERSION" == "latest" ]]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    [[ "$VERSION" == v* ]] || VERSION="v${VERSION}"
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  info "正在从 GitHub Releases (${REPO} @ ${VERSION}) 下载 ${ASSET_NAME}..."
  download_file "${BASE_URL}/checksums.txt" "${TMP_DIR}/checksums.txt" \
    || fatal "下载 checksums.txt 失败，请检查仓库 ${REPO} 是否存在对应 Release (${VERSION})"
  download_file "${BASE_URL}/${ASSET_NAME}" "$STAGED_BIN" \
    || fatal "下载 ${ASSET_NAME} 失败"

  EXPECTED_SUM="$(awk -v target="$ASSET_NAME" '{
    name=$NF; sub(/^\*/, "", name);
    n=split(name, parts, "/");
    if (parts[n] == target) { print tolower($1); exit }
  }' "${TMP_DIR}/checksums.txt")"
  [[ -n "$EXPECTED_SUM" ]] || fatal "checksums.txt 中未找到 ${ASSET_NAME} 的 SHA256 校验记录"

  ACTUAL_SUM="$(sha256sum "$STAGED_BIN" | awk '{print tolower($1)}')"
  if [[ "$EXPECTED_SUM" != "$ACTUAL_SUM" ]]; then
    fatal "SHA256 校验失败！期望: ${EXPECTED_SUM}，实际: ${ACTUAL_SUM}"
  fi
  ok "SHA256 校验通过 (${ACTUAL_SUM:0:12}...)"
fi

mkdir -p /usr/local/bin
TARGET_TMP="$(mktemp /usr/local/bin/.proxy-guard.XXXXXX)"
install -m 0755 "$STAGED_BIN" "$TARGET_TMP"
mv -f "$TARGET_TMP" /usr/local/bin/proxy-guard
TARGET_TMP=""

SYM_TMP="/usr/local/bin/.pg.tmp.$$"
ln -sfn /usr/local/bin/proxy-guard "$SYM_TMP"
mv -Tf "$SYM_TMP" /usr/local/bin/pg
SYM_TMP=""
ok "已安装 /usr/local/bin/proxy-guard 并注册全局快捷命令: pg"

export PG_REPO="$REPO"
if [[ "$ASSUME_YES" -eq 0 ]] && [[ -r /dev/tty ]]; then
  /usr/local/bin/proxy-guard install "${FORWARD_ARGS[@]}" < /dev/tty
else
  /usr/local/bin/proxy-guard install "${FORWARD_ARGS[@]}"
fi
