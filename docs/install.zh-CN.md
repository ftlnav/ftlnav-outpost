# Linux 安装与原生初始化

## 已核验归档安装与回退

从干净源码提交打包需要 Rust 1.100.1 x86_64 GNU/Linux、C 编译器、GNU 链接器、GNU tar、gzip 和 Python 3.11 或更新版本。运行 `bash packaging/package.sh OUTPUT_DIRECTORY`。包内 BUILD-INFO 记录源码、依赖锁摘要、工具链和 CI run/attempt。

公开下载渠道尚未开放。先从受信渠道取得精确归档、完整 SHA-256 和字节数。归档内提供 `install.py`，公共源码的 `packaging/install.py` 也可使用。需要 Python 3、GNU/Linux x86_64 和普通用户账户。安装器检查结构、摘要、大小、BUILD-INFO、程序版本及许可。已有二进制须显式传入 `--replace`，上一版保留在 `~/.local/bin/.ftlnav-outpost.previous`。安装器不初始化实例、不启动服务。

```sh
python3 packaging/install.py --version 0.1.0-rc.6 \
  --archive /path/to/ftlnav-outpost-linux-x86_64-COMMIT.tar.gz \
  --sha256 完整64位摘要 --bytes 归档字节数
```

隔离测试可用 `--feed-file /path/to/feed.json` 提供本地清单及绝对归档路径。公开发行后才可使用实际 HTTPS feed。当前门户没有可用的公开归档。`update --rollback` 只退回二进制，保留最新授权及撤销记录。受保护的配置备份和 `backup restore` 会生成新实例身份，必须重新配对。旧数据库可能包含已撤销授权，不可覆盖现行状态。完整灾难恢复需独立验证。回退后分别用有效及已撤销凭据发起新连接核查。

选择实例名、证书方式、本机监听地址和客户端使用的公网地址。默认端口使用回环监听，对外部署时应选择合适的绑定地址和端口准入范围。确认预览后才准备所选组件。重新运行 init 并选择已存在的实例，可以查看服务与证书状态和执行维护。

首次交互运行时选择简体中文或英文。两款产品共用 `$XDG_CONFIG_HOME/ftlnav/preferences.toml` 中的语言偏好，通常位于 `~/.config/ftlnav/preferences.toml`。用 `ftlnav-outpost language zh-CN` 修改已保存偏好，用 `--lang en-US` 覆盖单次运行。`FTLNAV_LANG` 也可覆盖偏好。慢速 SSH 可传 `--no-animation`，重定向输出或使用 `--json` 时采用静态输出。

用 `ftlnav-outpost --instance NAME config inspect` 只读查看配置和字段来源，添加 `--json` 获取机器可读结果。程序先读共享默认配置。指定 `--profile FILE` 时，它替换按实例名自动选择的配置文件。CLI 参数优先，向导允许在应用前编辑预填值。chezmoi 可选模块写入相同的配置文件，授权仍在向导中确认。

- Cloudflare DNS-01 需要仅限对应区域的 Zone Read 和 DNS Edit Token。向导隐藏输入，检查区域和 DNS 读取权限，实际写入权限在获准挑战时验证。使用 cert rotate-credential 更新受保护凭据。确认其他实例不再使用旧 Token 后再吊销。
  每个输入字符以星号显示，配置摘要使用固定掩码。DNS-01 期间取消时，向导会在后端的既有时限内等待挑战清理，随后退出，不激活证书。
- RFC2136 使用受保护的 DNSUPDATE_NAMESERVER、DNSUPDATE_TSIG_KEY 和 DNSUPDATE_TSIG_SECRET 文件。默认使用 HMAC-SHA256，支持 SHA384 和 SHA512。适配器只添加和清除本次挑战的 TXT 值。挑战名称应直接指向授权区域，避免使用 CNAME。
- HTTP-01 需要域名指向本机，且公网 TCP 80 已准入。受限网络可改用 DNS-01。也可以导入外部签发的完整 PEM 证书链和匹配私钥。
- 阅读向导显示的 CA 条款再同意。预演证书与当前服务分开保存。外部 PEM 仍由原签发方续期，续期后使用 cert import 更新。
- 确认启用命名 systemd 用户服务后，可为受管生产 ACME 证书启用对应的续期定时器。用 service status、cert status 和 doctor 查看。重启后的运行取决于主机的用户管理器和 linger 策略。

请选择 Hysteria2 UDP、VLESS + REALITY TCP 或两者。向导自动下载并核对所选核心的固定摘要。REALITY 目标必须独立且已获授权，服务端名称须与目标证书匹配。取得 Hub 发出的受保护邀请后，使用 hub join 加入并授权相应端点。

### 实例目录与升级

状态默认写到 `~/.local/state/ftlnav-outpost/<instance>`。未指定名称时使用 `default`。共享设置为 `~/.config/ftlnav/setup.toml`，命名配置为 `~/.config/ftlnav/profiles/<instance>.toml`，缓存位于 `~/.cache/ftlnav/`。可用绝对路径设置 `XDG_STATE_HOME`、`XDG_CONFIG_HOME` 和 `XDG_CACHE_HOME`。相对值会回落到默认目录。请让用户服务与终端使用相同环境。

先运行 `ftlnav-outpost instances --json` 核对目录。旧默认实例可能直接位于状态根目录的 `ftlnav-outpost/`，旧具名实例可能在 `~/.local/share/ftlnav-outpost/<instance>`。若多处都有同名实例，程序拒绝自动选择。核实身份后，显式传入 `--instance NAME --data-dir /absolute/path`。不要合并、搬迁或重新初始化旧目录。RFC2136 清理中断时，请保留待清理记录，用原服务器和挑战名称重试，勿删除整个 TXT 记录集。

Profile 和 Dotfiles 是可选项。CLI 参数优先，默认配置和状态使用 XDG 路径并区分产品和实例。升级前保留经过校验的旧归档及配置备份。受管二进制可用 update --rollback 回退，回退前检查状态格式。无法确认状态新旧时，用新实例重新配对。命令和手动配置示例见[完整安装指南](install.md)。

## 本机管理 v1

可选 Console 以同一系统用户身份连接 Outpost 的本机 `admin.sock`，使用 `operation=local_snapshot`、`version=1`、`product=outpost`、从 `status --json` 读出的实例 ID，以及受限的分页参数读取端点、核心、Beacon、证书、配对和 Grant 状态。公网代理入口没有管理接口。Console 不接收代理凭据、订阅 URL、Token、私钥或任意管理员命令。原有 CLI JSON 字段和类型保持兼容。进程或证书观测不可用时，面板会显示实际不可用状态，不据此推断代理认证转发成功。

## REALITY 外部与受管目标

外部目标模式可显式指定 `--reality-mode external --reality-target HOST:PORT --reality-server-name SNI`，私有 CA 用 `--reality-ca PATH`。已有外部实例保持原目标，升级不自动迁移。受管模式使用 `--reality-mode managed --beacon-host DNS_HOST` 和可选 `--beacon-port PORT`，默认仅在回环地址监听。受管目标的证书和私钥分别由 `--beacon-cert`、`--beacon-key` 提供，必要时附带 `--beacon-ca`；也可在 `[outpost.beacon]` 配置经明确授权的独立 ACME 签发。主机名与 REALITY SNI 必须一致，受管模式拒绝同时指定 `--reality-target`。Hysteria2 继续使用独立的 TLS 材料。初始化前核对证书来源、CA 条款、配置预览和服务权限。验收须先核对 TLS 1.3、h2，再用真实兼容客户端验证 REALITY 认证转发，普通 TLS 握手不能证明代理业务。

## 定向维护单个端点

从 `endpoint list` 取得端点 ID。下例先预览 TCP 监听变更，再把返回的 `plan.config_digest` 作为 `$digest` 传给编辑命令。配置已改变时会拒绝旧摘要。预览检查本机端口冲突，不预留端口。运行中的服务在停止目标核心前再次检查。

```sh
ftlnav-outpost --instance edge --json endpoint plan "$id" --bind 127.0.0.1:28446
ftlnav-outpost --instance edge endpoint edit "$id" --bind 127.0.0.1:28446 --if-digest "$digest"
ftlnav-outpost --instance edge core use reality --archive "$archive" --plan
ftlnav-outpost --instance edge core use reality --archive "$archive"
ftlnav-outpost --instance edge core rollback reality --plan
ftlnav-outpost --instance edge core rollback reality
```

示例使用回环地址，仅供本机测试。部署时选用客户端可到达的监听地址。发布地址变化时另行设置 `--advertise-host` 和 `--advertise-port`。仅改名称或发布地址会保留两个核心进程。等 Hub 目录同步后刷新客户端订阅，并用新连接实际认证转发。核心预览可写入已校验的下载缓存。核心切换和回退也支持 `--if-digest`。非交互环境直接执行明确指定的编辑或切换命令时会立即应用，预览除外。

更换监听地址或可执行文件可能中断目标端点连接。失败时 Outpost 尝试依据当前有效授权恢复该端点。若仍待恢复，查看 `status --json` 和服务日志，修复核心文件或监听冲突后重启受影响实例，以事务记录恢复配置。保留私有事务记录和当前授权数据库，禁止换回旧库。复查目标、邻居、Hub 目录和实际客户端请求。本机进程状态无法证明公网可达。

## 分别维护两套 TLS 材料

受管 Beacon 与 Outpost 在同一进程内运行，默认监听 127.0.0.1 的 28445 端口。Hysteria2 和 Beacon 需要不同的私钥。初始化时指定本地 Beacon 文件会导入私有副本。外部签发方换证后，按原主机名重新导入。仅在明确信任私有 CA 时附带 `--trust-ca`。采用受管 ACME 签发时，安装用户服务后再执行专用续签和定时器命令。

```sh
ftlnav-outpost --instance edge beacon status
ftlnav-outpost --instance edge beacon import --certificate "$chain" --key "$key"
# 以下两条仅用于 ACME 受管证书
ftlnav-outpost --instance edge beacon renew
ftlnav-outpost --instance edge beacon schedule
```

Hysteria2 主证书由 `cert` 管理，启用新证书时可能单独重启 Hysteria2。通过 `--tls-cert` 和 `--tls-key` 直接配置的文件由外部管理。Beacon 在内存中加载已验证的新证书。其监听启动失败时，REALITY 保持不可用。检查主机名、证书链、文件权限和回环端口，修复后重试换证或重新启动服务。分别验证 TLS 和实际认证转发，无需新增公网 TLS 监听或修改系统信任。
