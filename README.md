# ProxyGuard

[![Release](https://img.shields.io/github/v/release/heylong7/ProxyGuard?style=flat-square&color=blue)](https://github.com/heylong7/ProxyGuard/releases)
[![License](https://img.shields.io/github/license/heylong7/ProxyGuard?style=flat-square)](LICENSE)

**ProxyGuard** 是基于 **sing-box** 的轻量级 VPS 监控 Agent。**实测平均单核 CPU 占用 0.1%，内存占用 28 MB， 1c1g 小鸡轻松运行**。消息通知通过 tg bot 和 LLM 接入。支持多中转机接入与单中转机多用户识别，中转机零探针。


> 当前支持协议包括 vless、vmess、hy2、trojan、tuic、ss。

## 工作原理

ProxyGuard 会根据 `config.yaml` 生成一份 sing-box 附加配置文件（默认 `/etc/sing-box/conf/00-pg-guard.json`, **00-** 命名是为了让文件成为最先匹配的前置路由），主要包括：
   - 拦截内网访问，阻断 TCP/25，阻断 BT 流量
   - 实现用户封禁
   - 保证 Clash API 安全访问

连接和告警元数据为 `(source, inbound_tag, protocol, user)`，数据分析通过 sing-box 日志，Clash API，网卡计数和 sshd 日志组合判定，数据采用 SQlite 表储存。以下行为会产生告警

<details>
<summary>完整告警规则与默认阈值</summary>

| 分类 | 告警场景 | 默认阈值 |
| :--- | :--- | :--- |
| **代理滥用** | TCP/25 邮件外发/探测 | 近 1 分钟尝试连接 `>= 5` 次 |
| **代理滥用** | 邮件提交端口高频连接 | 近 1 分钟连接 `465/587/2525` 端口 `> 30` 次 |
| **代理滥用** | BitTorrent 特征命中| 命中即触发 |
| **代理滥用** | 私网/回环/链路本地地址扫描 | 近 1 分钟连接私网地址 `> 100` 次 |
| **代理滥用** | 单主域名高频新建连接 | 连续 `2` 分钟每分钟新建连接均 `> 180` 次 |
| **异常负载** | 活跃并发连接数过高 | 活跃连接 `> 300`（`warn`）/ `> 800`（`high`） |
| **异常负载** | 15 分钟短时流量突增 | 近 15 分钟流量 `> 15 GB`（`warn`）/ `> 40 GB`（`high`） |
| **配额管理** | 月度流量配额到达水位（`total`/`inbound`/`user`） | 账期用量达 **85% / 95% / 100%**|
| **主机安全** | SSH 登录监控 | 登录成功立即推送；失败/无效用户按 5 分钟聚合 |
| **配置与对账** | 配置漂移或策略自动纠偏 | 每 10 分钟比对入站用户列表；或非独占中转 IP 封禁自动撤销 |
| **健康自检** | Clash API 不可达 | 连续轮询失败 `>= 30 秒` |
| **健康自检** | sing-box 日志断流/静默 | 日志超过 `5 分钟` 无新行，且期间新建连接 `>= 3` 并仍有活跃连接 |
| **生命周期** | `proxy-guard` 进程启动通知 | 每次启动触发（标明上次退出原因） |
</details>

<br>

> 以上**代理滥用** 和 **异常负载行为** 可以通过 tg bot 实现快捷封禁（默认 1h 封禁）

**上述默认阈值可在 `config.yaml` 的 `thresholds` 段自定义**。


## 一键安装

> **前置条件**：落地机（Ubuntu / Debian / RHEL 系 Linux，`systemd`，`amd64` 或 `arm64`）已安装好 `sing-box`并**已创建至少一个代理入站配置**。

使用 root 用户一键脚本：

```bash
bash <(wget -qO- https://github.com/heylong7/ProxyGuard/raw/main/install.sh)
```

或使用

```bash
curl -fsSL https://github.com/heylong7/ProxyGuard/raw/main/install.sh | bash
```

**首次安装**自动识别 `/etc/sing-box/bin/sing-box` 内核与版本、默认外网网卡、当前 SSH 端口、代理入站端口（自动剔除 SSH 端口）、系统时区，并自动生成 32 字节随机 Clash API 密钥。同时备份原 `/etc/sing-box` 配置。默认端口 9090。

> 安装向导配置用户，中转（无中转直接回车跳过），tg bot，流量计费方式和每月重置日。

## 快捷命令

安装完成后，在终端直接输入 `pg`（或 `proxy-guard`）：

### 用户管理
```bash
pg                          # 打开交互管理菜单
pg add alice                # (缩写pg a) 在已纳管入站添加用户 alice 并输出分享链接
pg a alice bob              # 批量添加多个用户 
pg a alice --uuid <UUID> / --password <PWD>   # 使用指定 UUID / PWD 添加用户 (多入站可加 --inbound <tag>)
pg del bob                  # (缩写pg d) 删除指定用户
pg url                      # 查看全部用户的标准分享链接 URI
pg url alice                # 查看单个用户的分享链接
pg url alice --json         # 导出可直接粘贴进 sing-box 配置的标准 outbound JSON 片段
pg info                     # (缩写pg i) 查看服务状态、端口、中转与用户完整概览
```

### 中转配置

```bash
pg relay                    # (缩写pg r) 查看当前中转机列表
pg r add Relay-1 198.51.100.10 # 添加中转
pg r del Relay-1        # 删除中转
pg tg                       # 交互式管理 Telegram Bot Token 与管理员 ID 名单 (亦支持 pg tg add/del <ID>)
pg edit                     # (缩写:pg e) 调起编辑器修改完整 config.yaml 
```

### 服务维护
```bash
pg status                   # (缩写pg s) 查看 sing-box 与 proxy-guard 运行状态
pg log                      # 查看近期运行日志 (加 -f 实时跟随输出)
pg restart                  # 仅重启 proxy-guard (加 --all 同时重启 sing-box)
pg fix                      # 新增 sing-box 入站或升级核心后，一键重新同步端口/修复兼容并执行预检
pg backup                   # 立即生成一致性 SQLite 快照 + sing-box 配置的 age 加密备份包
pg update                   # (缩写pg u) 从 GitHub Releases 校验 SHA256 在线升级版本
pg uninstall                       # (缩写pg un) 一键彻底卸载：原样保留入站多用户不断流，清除所有 PG 文件与规则
```
## 消息推送

Tg bot 仅响应 `telegram.admin_ids` 白名单中的管理员**私聊**消息，内置的 slash command 包括

<details>
<summary>完整 slash command</summary>

| 指令 | 说明 |
| :--- | :--- |
| `/status` | 主机 CPU / 内存 / 磁盘 / Load1、Clash API 状态、活跃连接数与日志健康 |
| `/traffic` | 当前计费周期 WAN 网卡水位、按中转与协议流量汇总 |
| `/users` | 各用户流量明细（按协议拆分）、活跃连接数与月度配额进度 |
| `/alerts` | 最近 10 条历史告警记录 |
| `/bans` | 当前生效的用户/IP 封禁列表（附一键解封按钮） |
| `/limits` | 月度配额进度与 `tc` 来源 IP 带宽限速状态 |
| `/backup` | 生成 SQLite + sing-box 配置的 `age` 公钥加密归档（`.tar.gz.age`）并回传 |
| `/clear` | 清空模型上下文，并取消正在执行的日志检索 |
| `/help` | 查看指令说明 |

</details>

### LLM（可选）

LLM 须通过 `pg edit` 在 `config.yaml` 配置 管理员可直接发送自然语言问题（或直接回复某条告警消息追问）。例如

```yaml
llm:
  base_url: "https://api.openai.com/v1"
  api_key: "sk-..."
  model: "gpt-6-luna"
  # 可选: reasoning_effort (如 "none")、allow_domains (默认 true)
```

**默认上下文窗口 10 轮，超过阈值 128 kb 后保留 user message 和 assistant message，将旧工具调用压缩为骨架，ttl 20 分钟**。这些阈值未暴露在 config。

> [!warning] 
LLM 采用异步实现，不影响 slash command 处理和告警推送。采用白名单 Tool registry，均为只读，无 Shell 权限，仅允许读取白名单脱敏日志，同时返回结果用 `<untrusted_data>` 包裹。对于封禁等操作需人工确认。

## License

[MIT](LICENSE)

## 友链

[Linux Do](https://linux.do/)
