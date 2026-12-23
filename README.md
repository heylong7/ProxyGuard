# ProxyGuard

[![Release](https://img.shields.io/github/v/release/heylong7/ProxyGuard?style=flat-square&color=blue)](https://github.com/heylong7/ProxyGuard/releases)
[![License](https://img.shields.io/license/heylong7/ProxyGuard?style=flat-square)](LICENSE)

**ProxyGuard** 是面向 **1c1g VPS 拼车场景**的独立单二进制多用户代理与管理工具。内嵌 `sing-box` 内核，纯 Go 无 CGO 静态编译，原生支持 **Debian / Ubuntu (systemd)** 与 **Alpine Linux (OpenRC)**，主打**单用户限速、到期与流量上限自动断流、标准订阅流量条接口、拼车异常告警、交互式 CLI 与 Telegram + AI 免登录 SSH 查案**。

## 核心能力

- **4 协议原生多用户（新增协议自动同步全员）**：`VLESS-Reality`、`Hysteria2`、`Shadowsocks-2022`、`Trojan`。
- **单用户限速（拼车防占满带宽）**：每用户共享令牌桶（`golang.org/x/time/rate`），多线程无法绕过，修改限速即时生效不重启内核。
- **流量与有效期管理**：
  - 支持云厂商三种计费口径（`in_plus_out` / `out_only` / `max`）与自定义重置日；
  - 个人超量或到期立即断流；机器月总流量达 85% 提醒、达 95% 支持自动停代理或仅提醒不停服（`stop_at_95: false`），次账期自动恢复；
  - 用户到期前 3 天与到期当天自动推送 Telegram 提醒，附带 **`[续 1 个月]` `[续 3 个月]`** 快捷按钮。
- **极简 HTTP 订阅接口（支持 Sub-Store / 客户端流量条）**：可选开启只读 `GET /sub/{uuid}`，输出标准 Base64 节点与实时 `Subscription-Userinfo` 响应头（流量进度条 + 到期时间），协议转换与规则全交给 Sub-Store 或客户端。
- **内置拦截与拼车异常告警**：
  - 静态拦截：BT、内网地址、SMTP 25 端口、Google 定位上报域名（防送中，命中即告警提醒关闭定位）、自定义黑名单域名（如 `ping0.cc`、`ipqualityscore.com`）。
  - 行为告警：多来源 IP（疑似多人共享/中转）、并发连接暴增、端口/地址扫描、非白名单高频单域名、长期跑满带宽、24 小时持续自动化活动。
- **平滑兼容 233boy / 旧版 v0.1**：`pg init` 可自动读取 `/etc/sing-box/conf/*.json` 与旧版配置一键导入接管；`install.sh --uninstall` 可恢复启用原 `sing-box` 服务。
- **交互菜单热配置 + Telegram 运维 + AI 免 SSH 查案**：菜单内可直接热修改协议、域名黑白名单、Telegram/LLM、订阅接口与基础账期配置（不中断代理连接）；支持 `age` 公钥流式加密备份与 OpenAI 兼容接口查案。

## 一键安装

支持 Debian / Ubuntu (systemd) 与 Alpine Linux (OpenRC)：

```sh
curl -fsSL https://github.com/heylong7/ProxyGuard/raw/main/install.sh | sh
```

可选参数（传参时使用 `sh -s -- <选项>`）：
- `-v, --version <tag>`：安装指定版本（如 `v0.2.0-beta.2`）
- `--ssh-alert`：配置 Linux `pam_exec`，SSH 登录成功即时推送 Telegram
- `--fail2ban`：自动安装并启用 `fail2ban` 防 SSH 爆破
- `--uninstall`：卸载 ProxyGuard（原有机子如装过 233boy，可恢复启用原 `sing-box` 服务）

## 常用命令（输入 `pg` 进交互主菜单）

| 命令 | 作用 |
| :--- | :--- |
| `pg` | 打开交互主菜单（1.基础配置 / 2.状态与列表 / 3.用户管理 / 4.协议管理 / 5.域名黑白名单） |
| `pg init` | 初始化生成 `config.yaml`（自动生成密钥，支持导入 233boy 配置） |
| `pg serve` | 启动后台服务（由 systemd / OpenRC 托管） |
| `pg status [user]` | 查看机器负载（CPU、内存、本月总流量）与全员状态表 |
| `pg add [user]` | 加人（`--traffic 100G --speed 30 --expire 30d --reset-day 0 --uuid <可选>`） |
| `pg set [user]` | 改人（`--traffic` / `--speed` / `--expire +30d` / `--reset-day` / `--enable` / `--disable` / `--reset-traffic`） |
| `pg del [user]` | 删人 |
| `pg url [user]` | 输出分享链接与订阅地址（加 `--qr` 打印终端二维码） |
| `pg block [add\|del\|list] [domain]` | 管理黑名单域名（如 `ping0.cc`、`ipqualityscore.com`） |
| `pg backup` | 生成 `age` 加密备份包（`--out` 可指定路径） |

## Telegram 指令（仅管理员私聊，启动自动同步 `/` 命令菜单）

- `/status`：机器负载与本月总流量
- `/users`：全员用量、限速、到期、在线情况
- `/renew <user> [+30d|YYYY-MM-DD|never]`：快捷续期（即时恢复放行，到期提醒消息下也带一键续期按钮）
- `/limit <user> <mbps>`、`/ban <user>`、`/unban <user>`：远程快操作（告警消息下方也带快捷按钮）
- `/backup`：即时打包加密并回传 `.tar.gz.age`
- `/clear`：清空上下文
- **直接发自然语言**：支持 OpenAI `Chat Completions` 与 `Responses API` 双协议，由模型调用只读工具查该用户近期 Top 域名、来源 IP、告警记录与 24 小时活跃情况（严格只读，不自动封人）。

## 源码编译

```sh
CGO_ENABLED=0 go build -tags "with_quic,with_utls" -trimpath -ldflags "-s -w" -o proxy-guard ./cmd/proxy-guard
```

## License

[MIT](LICENSE)
