# ProxyGuard

[![Release](https://img.shields.io/github/v/release/heylong7/ProxyGuard?style=flat-square&color=blue)](https://github.com/heylong7/ProxyGuard/releases)
[![License](https://img.shields.io/github/license/heylong7/ProxyGuard?style=flat-square)](LICENSE)

**ProxyGuard** 是基于 **sing-box** 的轻量级独立多用户管理与 VPS 监控 Agent。**实测平均单核 CPU 占用 0.1%，内存占用 28 MB，1c1g 小鸡轻松运行**。无需依赖面板或登记上游中转机，直接管理本机 sing-box 用户凭证、账号有效期、月度流量配额与总额熔断，并通过 Telegram Bot 和可选 LLM 提供告警与排障能力。

> 当前支持协议包括 `vless`、`vmess`、`hysteria2`、`trojan`、`tuic`、`shadowsocks`（SS-2022 多用户仅支持 `2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`）。

## 工作原理

ProxyGuard 会根据 `config.yaml` 生成一份 sing-box 附加配置文件（默认 `/etc/sing-box/conf/00-pg-guard.json`，**00-** 命名使其成为最先匹配的前置路由），主要包括：
- 拦截内网访问（drop）、阻断 TCP/25、阻断 BitTorrent 流量
- 为每个纳管用户生成独立 `sel-<user>` selector 与全局 `pg-total-guard` 熔断 selector，实现精准账号停用与总额 95% 全代理熔断
- 保证 Clash API 仅监听本机回环地址并强制随机密钥校验

连接和告警元数据基于 `(inbound_tag, protocol, user)` 归因，结合 sing-box 日志、Clash API、外网网卡计数和 sshd 日志综合判定，本地使用 SQLite 存储。以下行为会产生告警：

<details>
<summary>完整告警规则与默认阈值</summary>

| 分类 | 告警场景 | 默认阈值 / 行为 |
| :--- | :--- | :--- |
| **代理滥用** | TCP/25 邮件外发/探测 | 近 1 分钟尝试连接 `>= 5` 次 |
| **代理滥用** | 邮件提交端口高频连接 | 近 1 分钟连接 `465/587/2525` 端口 `> 30` 次 |
| **代理滥用** | BitTorrent 特征命中 | 命中即触发 |
| **代理滥用** | 私网/回环/链路本地地址扫描 | 近 1 分钟连接私网地址 `> 100` 次 |
| **代理滥用** | 单主域名高频新建连接 | 连续 `2` 分钟每分钟新建连接均 `> 180` 次 |
| **异常负载** | 活跃并发连接数过高 | 活跃连接 `> 300`（`warn`）/ `> 800`（`high`） |
| **异常负载** | 15 分钟短时流量突增 | 近 15 分钟流量 `> 15 GB`（`warn`）/ `> 40 GB`（`high`） |
| **账号有效期** | `expire_at` 到期 / 续期 | 指定日当地 `00:00` 自动停用，续期且无其他原因时自动恢复 |
| **配额与熔断** | 月度流量配额（`total`/`inbound`/`user`） | 85% / 95% / 100% 分档提醒；`user` 启用 `auto_ban` 达 100% 停用本人；`total` 启用 `auto_ban` 达 **95%** 熔断全部代理入站（保留 SSH/TG/PG），次账期自动恢复 |
| **主机安全** | SSH 登录监控 | 登录成功立即推送；失败/无效用户按 5 分钟聚合 |
| **配置与对账** | 配置漂移或策略执行异常 | 每 10 分钟比对入站用户；Guard 写入 / Clash API / 断连异常自动重试并告警 |
| **健康自检** | Clash API 不可达 | 连续轮询失败 `>= 30 秒` |
| **健康自检** | sing-box 日志断流/静默 | 日志超过 `5 分钟` 无新行，且期间新建连接 `>= 3` 并仍有活跃连接 |
| **生命周期** | `proxy-guard` 进程启动通知 | 每次启动触发（标明上次退出原因） |
</details>

<br>

> 以上**代理滥用**和**异常负载行为**（识别到已纳管用户时）可通过 Telegram Bot 快捷停用账号（默认 1h）。

**上述默认阈值可在 `config.yaml` 的 `thresholds` 段自定义**。

## 一键安装

> **前置条件**：Linux 主机（Ubuntu / Debian / RHEL 系，`systemd`，`amd64` 或 `arm64`，部署在中转机或落地机均可）已安装好 `sing-box` 并**已创建至少一个代理入站配置**。

使用 root 用户一键脚本：

```bash
bash <(wget -qO- https://github.com/heylong7/ProxyGuard/raw/main/install.sh)
```

或使用：

```bash
curl -fsSL https://github.com/heylong7/ProxyGuard/raw/main/install.sh | bash
```

**首次安装**自动识别 `sing-box` 内核与版本、默认外网网卡、当前 SSH 端口、代理入站端口（自动剔除 SSH 端口）、系统时区，并自动生成 32 字节随机 Clash API 密钥，同时备份原 `/etc/sing-box` 配置（默认端口 9090）。

> 安装向导只需 3 步：确认/命名用户、选择计费口径与每月重置日、配置 Telegram Bot（可选）。

## 快捷命令

安装完成后，在终端直接输入 `pg`（或 `proxy-guard`）。每个操作仅保留唯一规范命令名：

### 用户与有效期管理

```bash
pg                                                    # 打开交互管理菜单
pg add alice                                          # 在已纳管入站添加新用户并输出分享链接
pg add alice --quota 100G --expire 2027-01-18         # 添加用户并设置 100 GiB 月配额(默认满额自动封禁)与到期日
pg add alice --inbound Shadowsocks-25541.json         # 为已有用户增量追加到新入站（支持 tag 或唯一文件名）
pg add alice bob --inbound ss-in,vless-in             # 批量增量追加到指定入站
pg add alice --uuid <UUID> --password <PWD>           # 指定自定义 UUID / 密码添加用户
pg del bob                                            # 删除指定用户
pg expire alice +30d                                  # 续期 30 天（未过期从原有效期顺延，已过期或永久从今天算）
pg expire alice 2027-03-01                            # 设置精确到期日（当地 00:00 停用）
pg expire alice never                                 # 清除到期限制（设为永久）
pg url                                                # 按协议分组查看全部用户的分享链接 URI
pg url alice --protocol shadowsocks                   # 按用户与协议筛选分享链接
pg url --protocol vless --json                        # 导出指定协议的 sing-box 标准 outbound JSON 片段
pg info                                               # 查看服务状态、总额配额/熔断状态、用户有效期与封禁详情
pg info alice                                         # 查看单个用户的完整账户状态、封禁/恢复条件与分享链接
```

### 配置与 Telegram 管理

```bash
pg tg                                                 # 交互式管理 Telegram Bot Token 与管理员 ID 名单
pg tg list                                            # 查看当前 Telegram 配置与管理员名单
pg tg add <ID...>                                     # 添加管理员数字 ID
pg tg del <ID...>                                     # 删除管理员数字 ID
pg tg clear                                           # 清空并禁用 Telegram 推送
pg edit                                               # 调起编辑器修改完整 config.yaml（保存后自动强校验生效）
```

### 服务维护

```bash
pg status                                             # 查看 sing-box 与 proxy-guard 运行状态
pg log                                                # 查看近期运行日志（加 -n 200 或 -f 实时跟随）
pg restart                                            # 仅重启 proxy-guard（加 --all 同时重启 sing-box）
pg fix                                                # 重新扫描入站/端口/版本、校验多用户协议兼容、提示补齐缺失用户并执行预检修复
pg backup                                             # 立即生成一致性 SQLite 快照 + sing-box 配置的 age 加密备份包
pg update                                             # 从 GitHub Releases 校验 SHA256 在线升级版本
pg uninstall                                          # 一键彻底卸载：原样保留入站多用户与既有防火墙白名单，清除 PG 文件
```

## 消息推送

Telegram Bot 仅响应 `telegram.admin_ids` 白名单中的管理员**私聊**消息，内置的 slash command 包括：

<details>
<summary>完整 slash command</summary>

| 指令 | 说明 |
| :--- | :--- |
| `/status` | 主机 CPU / 内存 / 磁盘 / Load1、Clash API 状态、活跃连接数与日志健康 |
| `/traffic` | 当前计费周期 WAN 网卡水位、按用户汇总、按入站协议汇总与未归因量 |
| `/users` | 各用户流量明细（按协议拆分）、活跃连接数、有效期、配额进度与停用原因 |
| `/alerts` | 最近 10 条历史告警记录 |
| `/bans` | 当前生效的账号封禁（含手动/到期/个人配额/总额熔断）及手动解封按钮 |
| `/limits` | 总额配额与 95% 熔断状态、个人月度配额进度与 `tc` 带宽限速状态 |
| `/backup` | 生成 SQLite + sing-box 配置的 `age` 公钥加密归档（`.tar.gz.age`）并回传 |
| `/clear` | 清空模型上下文，并取消正在执行的日志检索 |
| `/help` | 查看指令说明 |

</details>

### LLM（可选）

LLM 须通过 `pg edit` 在 `config.yaml` 配置，管理员可直接发送自然语言问题（或直接回复某条告警消息追问）。例如：

```yaml
llm:
  base_url: "https://api.openai.com/v1"
  api_key: "sk-..."
  model: "gpt-6-luna"
  # 可选: reasoning_effort (如 "none")、allow_domains (默认 true)
```

**默认上下文窗口 10 轮，超过阈值 128 KB 后保留 user message 和 assistant message，将旧工具调用压缩为骨架，TTL 20 分钟**。

> [!WARNING]
> LLM 采用异步实现，不影响 slash command 处理和告警推送。采用白名单 Tool Registry，均为只读，无 Shell 权限，仅允许读取白名单脱敏日志，同时返回结果用 `<untrusted_data>` 包裹。对于封禁或配额调整等操作需管理员点击确认。

## License

[MIT](LICENSE)

## 友链

[Linux Do](https://linux.do/)
