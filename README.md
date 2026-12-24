# ProxyGuard

[![Release](https://img.shields.io/github/v/release/heylong7/ProxyGuard?include_prereleases&style=flat-square&color=blue)](https://github.com/heylong7/ProxyGuard/releases) [![Core](https://img.shields.io/static/v1?label=core&message=sing-box&color=6f42c1&style=flat-square)](https://github.com/SagerNet/sing-box) [![OS](https://img.shields.io/static/v1?label=OS&message=Debian%20%7C%20Ubuntu%20%7C%20Alpine&color=2ea44f&style=flat-square)](#一键安装) [![License](https://img.shields.io/github/license/heylong7/ProxyGuard?style=flat-square)](LICENSE)

面向 VPS 拼车场景的多用户代理与管理工具。内嵌 `sing-box` 内核，纯 Go 无 CGO 静态编译，支持 Debian / Ubuntu (systemd) 与 Alpine Linux (OpenRC)。

> [!IMPORTANT]
> **为什么做这个项目？**
> 
> 拼车场景下为了保护节点不被滥用，人为监控排查费时费力，往往需要靠车友的自觉性，但还是可能会有无意的情况发生，同时对于 CDT 这类计费方式需要严格控制流量阈值。

> [!TIP]
> **优势是什么？**
> - 一键脚本安装，兼容 [233boy/sing-box](https://github.com/233boy/sing-box)（`/etc/sing-box/conf/*.json`），输入 `pg` 即可在 CLI 交互，可设置单用户限速、到期与流量上限、拼车异常告警，可导出标准订阅接口，修改热生效不中断现有连接。
> - 连接 Telegram Bot 及时通知异常行为，同时在对话窗口可使用 LLM 进行日志排查。
> - 内嵌 `sing-box` 内核，纯 Go 无 CGO 静态编译（`amd64` ~51 MB / `arm64` ~48 MB）；实测 1 vCPU Debian 12 下 4 用户连续运行 24h+，常驻内存约 **106 MB**（峰值 **109 MB**）、平均 CPU **1.1%**。

## 核心能力

- **当前支持协议**：`VLESS-Reality`、`Hysteria2`、`Shadowsocks-2022`、`Trojan`。
- **单用户限速**：每用户共享令牌桶（`golang.org/x/time/rate`），多线程无法绕过，修改限速即时生效不重启内核。
- **流量与有效期管理**：
  - 支持 `in_plus_out` / `out_only` / `max` 与自定义重置日；
  - 个人超量或到期立即断流；机器月总流量达 85% 提醒、达 95% 支持自动停代理或仅提醒不停服（`stop_at_95: false`），次账期自动恢复；
  - 用户到期前 3 天与到期当天自动推送 Telegram 提醒，附带 `[续 1 个月]` `[续 3 个月]` 快捷按钮。
- **HTTP 订阅接口**：可选开启只读 `GET /sub/{uuid}`，输出标准 Base64 节点与实时 `Subscription-Userinfo` 响应头。
- **内置拦截与拼车异常告警**：
  - 静态拦截：BT、内网地址、SMTP 25 端口、Google 定位上报域名（防送中，命中即告警提醒关闭定位）、自定义黑名单域名（如 `ping0.cc`、`ipqualityscore.com`）。
  - 行为告警：多来源 IP（疑似多人共享/中转）、并发连接暴增、端口/地址扫描、非白名单高频单域名、长期跑满带宽等。

## 一键安装

```sh
curl -fsSL https://github.com/heylong7/ProxyGuard/raw/main/install.sh | sh
```

可选参数（传参时使用 `sh -s -- <选项>`）：
- `-v, --version <tag>`：安装指定版本（如 `v0.2.0`）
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

## Telegram 指令

- `/status`：机器负载与本月总流量
- `/users`：全员用量、限速、到期、在线情况
- `/renew <user> [+30d|YYYY-MM-DD|never]`：快捷续期（即时恢复放行，到期提醒消息下也带一键续期按钮）
- `/limit <user> <mbps>`、`/ban <user>`、`/unban <user>`：远程快操作（告警消息下方也带快捷按钮）
- `/backup`：即时打包加密并回传 `.tar.gz.age`
- `/clear`：清空上下文

## LLM

支持 OpenAI `Chat Completions` 与 `Responses API` 双协议，由模型调用只读工具查该用户近期 Top 域名、来源 IP、告警记录与 24 小时活跃情况（严格只读）。

**默认在内存中保留最近 6 轮问答（工具调用结果不进入跨轮上下文），可通过 `/clear` 随时清空。**

> [!NOTE]
> LLM 查询采用异步执行（45s 超时），不阻塞命令响应与告警推送。工具侧仅开放 4 个固定只读查询接口（用户活跃统计、近期告警、用户概览、机器状态），无 Shell 权限且不接触敏感配置；AI 只负责分析并给出建议，限速、封禁或续期必须由管理员手动执行指令或点击通知按钮。

## 源码编译

```sh
CGO_ENABLED=0 go build -tags "with_quic,with_utls" -trimpath -ldflags "-s -w" -o proxy-guard ./cmd/proxy-guard
```

## Link

[Linux Do](https://linux.do/)

## License

[MIT](LICENSE)
