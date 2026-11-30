# HY — HY2 / VLESS 中文一键部署

面向单服务器的中文部署工具：支持已有域名证书，也支持无域名、无现成证书的纯 IP 安装。安装官方 Hysteria2 内核，生成节点和客户端配置，用 `hy` 管理。

**支持 Ubuntu 22.04 / 24.04、Debian 12 / 13、Amazon Linux 2023，amd64 / arm64，要求 systemd。** 纯 IP 模式自动生成自签证书；域名模式复用已有可信证书。云安全组需要另外放行所选 UDP 端口。Amazon Linux 2 暂不支持。

## 安装

以 root 执行一键安装入口（入口内部固定发布版本并校验管理器 SHA-256）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/demonyxp/hy/main/install.sh)
```

默认选择 **快速安装**：自动识别公网 IP、选择空闲 UDP 端口、生成密码和自签证书。选择自动或手动放行本机防火墙，核对摘要并输入 `y` 后部署。确认前可取消，改选高级安装填写其他连接地址。

公网 IP 识别通过 HTTPS 查询 ipify / ifconfig.co，IPv4 优先，失败尝试 IPv6；总查询时间最多约 20 秒。失败后手动输入。默认端口为 `24443`，冲突时检查至 `24453`，均占用则手动指定。自动识别结果是公网出口地址；NAT、多 IP 服务器应核对地址和 UDP 转发。

需要固定版本时，把命令中的 `main` 换成 `v0.7.0`。首次安装和交互菜单需要终端；SSH 远程执行请使用 `ssh -t`。不会把管道输入或无人值守环境当作确认。

## 可选可视化面板（v0.6.0）

**默认不下载、不安装、不启动网页面板。** 使用命令行的用户不增加后台服务或开放端口。需要时先升级管理器，再执行：

```bash
hy web-install --web-root /www/wwwroot/panel.example.com --web-origin https://panel.example.com
```

也可以在 `hy` 主菜单选择「可视化面板」，交互填写已有网站根目录和 HTTPS 地址。面板部署在指定根目录的 `hy/` 子目录，访问地址为 `https://panel.example.com/hy/`；不会覆盖根路径原有网站。没有已有 HTTPS 网站时，继续使用 CLI 即可；此功能不申请证书、不修改云安全组。

安装器验证面板代码、页面的发布版本和 SHA-256，并生成独立管理员密码。用户名为 `admin`；初始密码只在安装终端显示，请保存。凭据以带盐 scrypt 哈希存储在 `/etc/hy-web/config.json`，不写入网站目录。

将以下一行加在该网站 Nginx 的 **server 块内**（不要放在 location 内），检查配置后重载 Nginx：

```nginx
include /etc/hy-web/nginx.conf;
```

宝塔示例：

```bash
/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload
```

后端 `hy-web.service` 只监听 `127.0.0.1:31244`，仅通过网站 HTTPS 反代访问；端口冲突可安装时指定 `--web-port`。请勿将后端暴露到公网。面板不开放注册，登录有频率限制，写操作验证 Origin、会话和 CSRF。会话最多 8 小时，服务重启或修改密码后失效。

面板提供：

- 节点、服务、系统资源状态；最近三分钟已安装协议的合计流量曲线。
- 客户端公网 IP 流量、累计值、上下行限速；复用已有 nftables 实现。未开启统计时明确显示，并提供「启用流量监控」。浏览页面本身不会重建规则。
- 启动、停止、重启以及独立的开机启动开关。停止/重启会中断 VPN；如果通过该 VPN 访问面板，操作后也可能暂时无法访问页面。
- HY2 链接、Hiddify、v2rayN、Clash/Mihomo、FlClash、sing-box 导出；已有订阅地址可复制。导出包含节点凭据，请勿公开。

「最近有流量」只代表采样期间看到数据包，不能证明客户端已认证在线。统计包含 HY2 UDP 与已安装 VLESS TCP 的协议开销，不包含网站、SSH 和其他服务；相同公网 IP 的所有已安装协议共用限速。累计计数重建会清零，单方向空闲 24 小时会过期。页面每三秒采样，仅显示流量最高的前 200 个 IP。限速是令牌桶丢包机制，实际速度可能低于设置值。

```bash
hy web-status       # 查看面板服务
hy web-password     # 在 SSH 交互修改登录密码
hy web-install      # 更新面板，保留原网站地址和密码
hy web-uninstall    # 只卸载面板，保留 VPN
```

`hy self-update` 仍只更新管理器；已安装面板时，随后再执行 `hy web-install` 更新面板文件。面板安装失败会恢复原配置、页面和服务状态。卸载仅移除本工具的页面与凭据，用户额外放进 hy/ 的文件保留；Nginx include 片段保留为空文件，避免网站重载失败，可以手动移除该 include。整体 `hy uninstall` 会先清理面板。

## 可选 TCP 备用：VLESS / REALITY（v0.7.0）

默认仍只部署 HY2。已有用户先升级管理器，再选装：

```bash
hy self-update
hy vless-install
# 已安装可视化面板时，同时更新面板
hy web-install
```

向导默认从 TCP 24445～24454 中选择空闲端口，生成 UUID、X25519 密钥和 Short ID，检查目标站点 TLS 1.3、HTTP/2 和证书，再一次确认安装。下载并校验固定的 SagerNet/sing-box 官方稳定版本 `v1.14.4`；新服务为 `hy-vless.service`，配置为 `/etc/hy/vless.json`，以 `hyproxy` 用户运行。HY2 进程、密码和证书保持不变。不会抢占 Nginx 的 443 端口或停止其他程序。

`hy vless-update` 使用管理器固定并通过客户端实测的 sing-box 稳定版本，校验官方 SHA-256 后更新，失败保留旧核心。VLESS 使用独立的 `sing-box-vless` 二进制，不接管已有 sing-box 服务。

REALITY 不要求你购买域名或申请证书；客户端可连接服务器 IP。目标与 SNI 必须指向可用的公网 TLS 站点，它们不同于客户端连接地址。默认检查 `www.microsoft.com:443`，目标不可用时可另选。完整自定义示例：

```bash
hy vless-install --vless-server 203.0.113.10 --vless-port 24445 \
  --reality-target www.microsoft.com:443 --reality-sni www.microsoft.com
```

没有终端的自动化调用需要显式增加 `--yes`，不会默认同意。TCP 与 UDP 相同端口号可以共存，例如没有其他 TCP 服务时也可指定 TCP 24443；IP 订阅的 TCP 端口不能与 VLESS 共用。安装器沿用原有自动/手动防火墙模式，**云安全组仍需放行实际选择的 TCP 端口**。服务运行或端口监听成功不能证明外网可连接。

安装完成后刷新原订阅地址即可获得两个节点；原 HY2 URI、凭据和订阅 token 保留。Hiddify/v2rayN Base64 订阅包含两条 URI；Mihomo/FlClash 配置包含两个可切换节点；sing-box 配置使用 selector，默认仍选择 HY2。`hy export` 同时导出 `hy2.txt` 与 `vless.txt` 单协议链接；`native.json` 仍仅供官方 Hysteria 客户端使用。

面板「服务管理」可选择 HY2 或 VLESS，分别启停和设置开机启动。新增协议必须在 SSH 中安装，面板不提供任意安装脚本执行入口。

```bash
hy vless-status
hy vless-start
hy vless-stop          # 只停止 VLESS，HY2 不受影响
hy vless-restart
hy vless-enable
hy vless-disable
hy vless-configure     # 修改端口、连接地址、目标；保留 UUID 和密钥
hy vless-update        # 更新到管理器验证的 sing-box 兼容版，失败回滚
hy vless-logs
hy vless-remove        # 只移除 VLESS，并刷新原订阅
```

已有 `hy start/stop/restart/update` 仍针对 HY2；整体 `hy uninstall` 会停用并清理两个协议。修改/更新 VLESS 保留原服务运行和开机启动状态，首次安装则启动并开启开机启动。

**监控与限速口径：** 启用 VLESS 后，HY2 UDP 与 VLESS TCP 的端口流量按公网 IP 合并，已有上下行限速对合计流量生效；不会清空原 nft 计数集合。包含重传、协议开销及到监听端口的未认证请求，不等于实际用户在线或净业务流量；REALITY 未认证请求可能转发至目标站点。移除 VLESS 后仅继续统计 HY2，历史累计值仍保留至计数过期或重建。网页会显示当前统计范围。

参考：[sing-box REALITY](https://sing-box.sagernet.org/configuration/shared/tls/)、[Mihomo VLESS](https://wiki.metacubex.one/config/proxies/vless/)、[sing-box VLESS](https://sing-box.sagernet.org/configuration/outbound/vless/)。

Amazon Linux 2023 的 `ec2-user` 用户先单独执行 `sudo -i`，看到 root 提示符后再运行安装命令。安装器自动使用 DNF 补齐依赖，不升级整个系统；沿用系统 Python 3.9 和已经可用的 curl/curl-minimal。域名证书使用 OpenSSL 的系统默认 CA 信任库验证。与 sing-box 共存时使用不同的监听端口，安装器不会停止或覆盖 sing-box；在 AWS 安全组另行放行选定的 UDP 端口。

**高级安装**保留以下两种模式，可修改端口、密码、名称和混淆；输入错误会在当前步骤重试：

### 模式 2：只有 IP，没有域名和证书

高级安装内输入 `2`，填写服务器公网 IPv4 或 IPv6，其他选项按需要填写或回车使用默认值。快速安装直接采用此模式。无需宝塔、网站、DNS 解析，也无需填写证书路径。

工具自动生成有效期 10 年的独立自签证书，私钥保存在 `/etc/hy/selfsigned/`。客户端连接到输入的 IP；`hy.invalid` 只是自动填充的 TLS 校验名称，不需要购买或解析这个域名。

安装结束后复制 `hysteria2://` 链接导入 Hiddify / v2rayN，或导入对应客户端配置文件。没有 HTTPS 网站时直接使用这些链接/文件，不会要求发布订阅或额外开放订阅端口。

自签模式的导出方式：

- HY2 URI、Hiddify / v2rayN Base64 订阅：携带 `insecure=1` 和 `pinSHA256`，跳过公共 CA 验证并提供证书指纹；实际指纹校验取决于客户端是否保留和实现这个字段。
- Clash / Mihomo / FlClash：携带 `skip-cert-verify` 和 `fingerprint`，由内核固定证书指纹。
- sing-box：内嵌信任证书，保持 `insecure=false`。
- 官方 Hysteria2：固定 `pinSHA256`。

Mihomo、sing-box 和官方内核已测试错误证书/指纹会拒绝连接。第三方图形客户端的 URI 导入未逐个验证，导入后请确认保留了指纹；需要明确的证书校验时使用完整 Mihomo 或 sing-box 配置。

修改密码、混淆和 IP 时保留原证书，避免已有客户端指纹失效。自签证书不会自动轮换；遗失时应恢复 `/var/lib/hy/backups/` 中的备份。到期前重新部署并重新导入新配置，不要直接替换证书文件。

### 模式 1：已有域名和可信证书

先通过宝塔或其他 ACME 工具申请证书；域名应直接解析到服务器，节点域名不要开启普通 CDN 代理。在高级安装内选择 `1`，按提示输入：

1. **证书域名**：例如 `vpn.example.com`。
2. **连接地址**：默认与域名相同，也可以填写服务器公网 IP；SNI 仍使用证书域名。
3. **证书和私钥路径**：默认识别宝塔路径 `/www/server/panel/vhost/cert/域名/`，也可指定其他路径。
4. **UDP 端口**：默认 `24443`。
5. **节点密码**：回车自动生成；修改配置时回车保留原密码。
6. **混淆**：默认关闭；需要时开启 Salamander，导出配置会自动带上混淆密码。

域名模式检查证书链、域名、有效期和私钥匹配。两种模式均检查 UDP 端口占用，下载官方稳定版并校验 GitHub 提供的 SHA-256。它使用独立的 `hy-server.service` 和 `/etc/hy`，不覆盖 s-hy2 的 `/etc/hysteria` 或 3x-ui。

### 旧版升级

v0.1 / v0.2 / v0.3 / v0.4.x 用户重复执行上述一键安装命令即可升级管理器，保留密码、端口、证书指纹、订阅、限速以及服务运行和开机启动状态。不会重新安装节点或自动更新内核。

v0.5.0 已移除管理操作锁。即使旧版进程因 Ctrl+Z 暂停而占锁，直接运行安装入口也可升级，无需删除锁文件。升级完成后退出旧菜单，重新运行 `hy`。不再阻止多个终端操作，但请避免同时修改同一配置，以免后一次保存覆盖前一次更改。

从 v0.4 起也可执行：

```bash
hy self-update  # 更新管理脚本，校验版本与 SHA-256，不重启 VPN
hy update       # 单独更新官方内核；正在运行的 VPN 会短暂重启
```

管理器更新校验失败保留旧版本，成功替换前保存旧脚本和配置备份；更新后重新运行 `hy`。发布信息和校验摘要通过 GitHub HTTPS 获取，用于检测内容错误，不是独立签名。需要切换部署模式时运行 `hy configure`；切换后重新导入配置或更新订阅。

### 端口放行

安装时提供自动和手动两种选项，之后可通过 `hy firewall` 调整：

- 自动：只处理唯一已启用的 UFW 或 firewalld。firewalld 需只有一个活跃区域，同时处理运行和永久规则，不全量 reload；其他情形给出手动提示。
- 手动：自行在本机防火墙和云安全组放行 UDP。不会自动安装或启用 UFW/firewalld，也不会尝试接管未知 nftables/宝塔规则。
- 已有放行规则会复用；新增规则记录在 `/var/lib/hy/firewall.json`。修改端口成功后清理旧端口自建规则，失败时回滚新增规则，卸载只清理有记录的自建规则。清理失败会保留记录供重试；不要手动删除该文件。
- 云厂商安全组始终需要自行放行；自动模式成功也不证明公网可达。UFW 的自建规则带唯一注释；firewalld 按区域、端口及运行/永久状态跟踪，避免同时用其他工具接管这些规则。

在云安全组、宝塔防火墙放行 **UDP 24443**（或你选择的端口）。如果系统用 UFW：

```bash
ufw allow 24443/udp
```

TCP 和 UDP 端口互相独立：Nginx 使用 TCP 443，不代表 UDP 443 被占用；启用 HTTP/3 的 Nginx 可能同时占用 UDP 443。本工具默认选择 UDP 24443，并会检查实际占用。

## 客户端

安装结束会直接打印 `hysteria2://` 链接，Hiddify 可从剪贴板导入。也可以随时执行：

```bash
hy export
```

导出位置：

| 文件 | 用途 |
| --- | --- |
| `/var/lib/hy/export/node.txt` | 单节点链接 |
| `/var/lib/hy/export/hiddify.txt` | Base64 节点列表订阅 |
| `/var/lib/hy/export/v2rayn.txt` | v2rayN 的 Base64 节点订阅；也可直接导入 `node.txt` |
| `/var/lib/hy/export/clash.yaml` | Clash Verge Rev / Mihomo 完整配置 |
| `/var/lib/hy/export/flclash.yaml` | FlClash / Mihomo 完整配置，本地导入 |
| `/var/lib/hy/export/sing-box.json` | sing-box 1.12+ 完整配置，本地 HTTP/SOCKS5 为 `127.0.0.1:7890` |
| `/var/lib/hy/export/native.json` | Hysteria2 官方客户端配置，本地 SOCKS5 为 `127.0.0.1:1080` |

`.yaml` 使用 JSON 格式排版：JSON 是 YAML 的子集，Mihomo 可以读取；这样密码中的引号、冒号、中文不会破坏配置。默认规则为局域网直连、GEOIP 中国直连、其余代理。FlClash 需要有效的 GeoIP 数据库；不同客户端自带的分流规则可能不同。

域名模式开启公共 CA 证书验证；纯 IP 模式按上面的方式携带证书身份。不需要 REALITY 的指纹、Short ID、Vision 或 ML-KEM 配置。没有预设虚高带宽值，使用 Hysteria2 默认拥塞控制；网速取决于线路和 UDP 通信质量。

**这些是同一组已安装节点的不同客户端格式。** Clash 需使用支持 Hysteria2 的 Mihomo 内核，旧版原版 Clash 不支持。Hiddify、v2rayN 请使用带 HY2 支持的新版。VLESS 是另一种协议，不是客户端名称；v0.7.0 起可通过 `hy vless-install` 选装 VLESS/REALITY，安装后订阅同时包含 HY2 和 VLESS 节点。

sing-box 配置使用系统 DNS，局域网直连、其余代理，不依赖外部规则数据库；它提供本地代理端口，不自动启用 TUN。Hiddify 优先使用 `hiddify.txt` 订阅，让应用管理 TUN 和分流。

## 在线订阅：IP 直连或已有 HTTPS 网站

运行下面命令，或在菜单选择“连接与订阅 → 发布 / 刷新 IP 或 HTTPS 订阅”：

```bash
hy publish
```

### 方式 1：直接使用 IP，不需要域名或证书

选择 `1`，确认服务器 IP 和订阅 TCP 端口（默认 `24444`），会自动启动独立的 `hy-subscription.service` 并生成链接，例如：

```text
http://203.0.113.10:24444/hy-sub-<随机令牌>/hiddify.txt
http://203.0.113.10:24444/hy-sub-<随机令牌>/v2rayn.txt
http://203.0.113.10:24444/hy-sub-<随机令牌>/clash.yaml
http://203.0.113.10:24444/hy-sub-<随机令牌>/flclash.yaml
http://203.0.113.10:24444/hy-sub-<随机令牌>/sing-box.json
```

IPv6 地址自动加方括号。该服务只返回随机路径下的这些订阅文件，不开放目录浏览或其他配置文件，使用低权限账户、连接超时和并发上限，不记录含密钥的访问路径。它是供个人使用的轻量订阅端点，不承担通用网站托管。

**HTTP 订阅内容包含节点密码，传输不加密；随机链接本身就是访问凭据，请勿分享。** 这只影响订阅获取方式，HY2 数据连接仍使用原来的 TLS/证书配置。若客户端要求 HTTPS，请选择方式 2；不同客户端的 HTTP 导入限制以实际版本为准。

在云安全组放行 **TCP 24444**（或选择的端口）；VPN 本身仍需要 **UDP 24443**（或原节点端口）。如果安装时选择自动放行，订阅也会尝试处理已启用的 UFW/firewalld；手动模式自行放行。TCP 规则独立记录，撤销订阅只清理脚本自建的订阅 TCP 规则，不清理 VPN 的 UDP 规则。

```bash
systemctl status hy-subscription --no-pager
journalctl --namespace=+demonyxp-hy -u hy-subscription -n 30 --no-pager
```

修改节点配置后会刷新订阅内容，链接保持不变。升级管理脚本后可运行 `hy publish` 重新加载已发布的 IP 订阅服务。`hy stop` 只停止 VPN；要关闭 IP 订阅使用 `hy unpublish`。

### 方式 2：使用已有 HTTPS 网站

选择 `2`，输入已有站点根目录，例如 `/www/wwwroot/vpn.example.com`，以及 `https://vpn.example.com`。工具只在站点内创建一个随机目录：

```text
https://vpn.example.com/hy-sub-<随机令牌>/hiddify.txt
https://vpn.example.com/hy-sub-<随机令牌>/v2rayn.txt
https://vpn.example.com/hy-sub-<随机令牌>/clash.yaml
https://vpn.example.com/hy-sub-<随机令牌>/flclash.yaml
https://vpn.example.com/hy-sub-<随机令牌>/sing-box.json
```

复制对应订阅到客户端即可。**此方式没有额外的订阅端口或订阅进程，不修改 Nginx 配置、网站根目录或 SSL 配置。** 站点必须允许访问这些静态文件；如果网站把所有路径反代到应用，需自行配置静态访问。工具会尝试通过 HTTPS 下载并逐字核对内容，失败时明确显示未验证，不会把“文件已生成”当成“订阅已可用”。本机通过也不保证所有外网线路均可达。

订阅链接含访问凭据，随机路径相当于密码，请勿公开。不要把节点文件或配置备份提交到 GitHub；发布前确认站点不会对这些文件做公开缓存。重新执行 `hy publish` 会刷新原有链接。

撤销发布：

```bash
hy unpublish
```

撤销订阅不等于撤销已经导入的节点。需要撤销节点访问时，执行 `hy configure` 修改密码，再重新导入配置。

已有订阅默认刷新原方式和原链接。切换 HTTP/HTTPS、修改订阅地址或端口时，先 `hy unpublish` 再 `hy publish`，会生成新的随机链接。

## 中文菜单与命令

直接运行 `hy` 打开中文分组菜单，顶部显示版本、服务状态、开机启动状态、部署模式和连接地址。选择“连接与订阅 → 按客户端导入”获取对应链接或文件。

| 命令 | 功能 |
| --- | --- |
| `hy install` | 首次安装；已安装时只刷新管理脚本 |
| `hy configure` | 修改域名、连接地址、端口、密码、证书、混淆；自动备份，启动失败恢复旧配置 |
| `hy update` | 更新官方内核，校验 SHA-256；运行中的服务更新失败则恢复旧内核 |
| `hy self-update` | 更新管理脚本，保留节点配置及服务状态 |
| `hy status` | 查看运行状态和连接信息，不显示密码 |
| `hy firewall` | 自动 / 手动放行选项，清理过期自建规则 |
| `hy export` | 显示节点并重新生成本地客户端文件 |
| `hy publish` / `hy unpublish` | 发布、刷新或撤销 IP HTTP / 已有网站 HTTPS 订阅 |
| `hy doctor` | 只读逐项检查服务、UDP 监听、DNS、证书、同步定时器与本机防火墙；失败继续检查 |
| `hy logs` | 查看最近 60 行服务日志 |
| `hy start` / `hy stop` / `hy restart` | 启动并开启开机启动 / 停止 / 重启；停止不改变开机启动 |
| `hy enable` / `hy disable` | 开启 / 关闭 VPN 开机启动，不改变当前运行状态 |
| `hy sync-cert` | 立即同步源证书 |
| `hy backup` | 备份配置、证书和发布信息 |
| `hy uninstall` | 确认后卸载本工具，保留备份 |

## 客户端 IP 监控与限速

此功能只针对本工具配置的 **HY2 UDP 端口**，不会按 IP 限制整个服务器。IPv4 / IPv6 都支持，不新增网页面板或外部监听端口。安装器会安装 nftables 命令，但只有执行 `hy monitor` 或 `hy limit` 才启用规则。

```bash
# 实时显示各客户端公网 IP 的上传/下载 Mbps、MB/s、累计 MiB 和限速配置
hy monitor

# 采样 2 秒，打印一次后退出
hy monitor --once

# 为客户端公网 IP 设置上传 10 Mbps、下载 30 Mbps
hy limit 203.0.113.7 --upload 10 --download 30

# 只修改下载上限，保留原上传上限
hy limit 203.0.113.7 --download 5

# IPv6 示例；0 表示不限速
hy limit 2001:db8::7 --upload 0 --download 10

# 查看、取消限速
hy limits
hy unlimit 203.0.113.7

# 关闭整个监控和限速功能
hy monitor-off
```

也可以在中文菜单选择“客户端 IP 实时流量”或“设置 IP 上下行限速”。不带参数的 `hy limit` 会交互询问 IP 和上下行上限。

- **方向以客户端为准**：上传是客户端 → 服务器，下载是服务器 → 客户端。单位 Mbps 是兆比特/秒，8 Mbps 约等于 1 MB/s。
- 监控统计通过专用规则的 IP 层字节，包含加密及协议开销，不包含本限速规则丢弃的包。它反映访问 HY2 UDP 与已安装 VLESS TCP 端口的 IP，不能单独证明该 IP 已通过密码认证；不是全服务器网卡统计。
- 同一公网 IP 下的设备共用一个统计项和限速额度；IP 变化后需要重新设置对应规则。只支持单个 IP，不接受网段或域名。
- 通过 nftables 令牌桶丢弃超额包，允许短时突发，不是平滑排队整形。HY2 会受到丢包和拥塞控制影响，实际下载速度可能低于所设上限；入站包已经抵达服务器，所以不能靠这个功能减少云厂商收到的入站流量计费。
- 配置保存在 `/etc/hy/state.json`，由 `hy-traffic.service` 开机恢复。修改 HY2 端口时同步调整规则，失败时回滚。这里只操作带归属标记的 `inet hy_traffic` 表，不清空已有防火墙，不自动放行端口，不改 SSH/Nginx 或全局网卡队列。
- **Ctrl+C 只退出显示**，后台计数和限速继续；`hy stop` 只停止 VPN 服务。`hy monitor-off` 删除专用规则并禁用其开机恢复，保留限速配置；再次运行 `hy monitor` 会恢复这些限速。需要永久取消某个 IP 的限速请用 `hy unlimit`。
- 累计数据保存在内核，不是历史账单：服务器重启、关闭监控或外部工具清空规则后会重置；每个 IP 的单方向计数在该方向空闲 24 小时后过期，每个方向/地址族最多 65536 项。调整限速保留现有流量计数。
- 外部防火墙工具若清空 nftables 规则，监控/限速会失效；`hy limits` 会显示规则缺失，重新运行 `hy monitor` 可恢复。内核不支持 nftables 或无 NET_ADMIN 权限时命令会报错，不会声称已限速。

## 证书续期

域名模式的证书仍由宝塔或你原有的 ACME 工具续期。`hy-cert-sync.timer` 每小时读取一次源证书，验证后同步到本工具专用目录；自签模式只校验和同步原证书，不自动更换指纹。使用独立低权限账户运行 Hysteria2，不修改宝塔私钥文件权限。整对证书通过符号链接原子切换；新握手会读取更新后的证书。

```bash
systemctl status hy-server hy-cert-sync.timer --no-pager
journalctl --namespace=+demonyxp-hy -u hy-cert-sync.service -n 30 --no-pager
```

## 日志容量限制（v0.7.1）

新安装默认启用独立 HY 日志：HY2、VLESS、订阅、监控、证书同步和可选面板**共用 50 MiB 容量目标**，日志文件按 5 MiB 目标轮转，自动清理旧归档，最多保留 7 天。由 systemd journald 持续管理，无需定时运行清理命令。磁盘不可写时临时内存日志最多按 5 MiB 管理；活动文件、元数据和轮转粒度可能带来少量短时超额，这不是文件系统硬配额。

旧服务器执行：

```bash
hy self-update
hy logs-setup
```

`self-update` 仍只更新管理器；`logs-setup` 才迁移现有服务的日志输出，运行中的 HY2/VLESS/订阅/面板会短暂重启，请在方便重连时执行。已停止的节点保持停止，开机启动状态和节点凭据不变。重复执行不会再次重启已迁移的服务。

```bash
hy logs
hy vless-logs
journalctl --namespace=demonyxp-hy --disk-usage
journalctl --namespace=+demonyxp-hy -u hy-subscription -n 30 --no-pager
```

配置在 `/etc/systemd/journald@demonyxp-hy.conf.d/60-hy.conf`，每个已安装的 HY 服务使用独立日志 drop-in。不会修改全局 journald 配置，也不会清理其他服务的日志。升级前已写入公共 journal 的旧日志仍由系统原策略管理，`hy logs` 会合并查看新旧日志。卸载时移除本工具的服务 drop-in，保留限额配置及已有有限日志供排障。50 MiB 限制不包含配置备份、Nginx 或其他应用日志。

## 失败处理与备份

- 安装下载或证书校验失败会停止；不会关闭防火墙、改内核、全局 sysctl 或 Nginx。
- 首次服务启动失败：保留文件供排查，运行 `hy logs` / `hy doctor`，修正后 `hy start`。
- `hy configure` 保存前备份；新配置无法持续运行时恢复旧配置与证书权限。
- `hy update` 替换前备份旧内核；重启失败则恢复。
- 备份位于 `/var/lib/hy/backups/`，包含密码和私钥，仅 root 可访问；按需要自行清理旧备份。
- 卸载只清理本工具专用路径与带归属标记的订阅文件，保留备份、专用系统账户和运行目录；可再次安装复用。
- 管理操作不加互斥锁；暂停的菜单不会阻止其他管理命令。配置文件仍原子写入，但不要同时在多个终端修改同一配置。

**服务运行、TCP 可达、服务器下载快都不能证明客户端 HY2 可用。** 最后必须用导出的客户端配置测试真实 UDP 握手、访问网站和出口 IP。若超时，先检查 UDP 安全组、系统防火墙、CDN、DNS 和运营商线路。

## 项目范围与测试

这是单服务器部署工具，提供可选网页管理面板，不提供多用户计费、流量套餐、自动申请域名证书、自动卸载其他 VPN 或自动接管宝塔。端口自动放行仅针对上文列出的防火墙；客户端 IP 监控/限速仅在主动启用时写入自己的 nftables 表。

```bash
python3 -m unittest discover -s tests -v
bash -n install.sh
shellcheck install.sh
```

`tests/Dockerfile` 用于一次性 Ubuntu 24.04 测试环境。真实服务集成测试只能在可丢弃的 root/systemd 环境运行，不能在生产服务器运行测试脚本。

```bash
docker build -f tests/Dockerfile -t hy-test .
docker run -d --name hy-test --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -e HY_DISPOSABLE_TEST=1 hy-test
docker exec hy-test systemctl disable --now firewalld
docker exec hy-test python3 -u tests/live_systemd.py
docker exec hy-test python3 -u tests/live_traffic.py
docker exec hy-test python3 -u tests/live_cli.py
docker exec hy-test python3 -u tests/live_bootstrap.py
docker exec hy-test python3 -u tests/live_subscription.py
docker exec hy-test python3 -u tests/live_firewall.py
docker rm -f hy-test
```

集成测试覆盖实际安装、低权限服务、HY2 握手、Salamander、错误配置回滚、失败升级回滚、订阅发布/撤销、卸载和重装。可将官方 Linux 客户端二进制放入容器的 `/opt/test-clients/sing-box` 与 `/opt/test-clients/mihomo`，额外验证完整导出配置并进行真实代理请求；未提供时明确跳过。测试 HTTP 目标在容器内，因此握手测试会单独移除客户端的局域网直连规则，避免误测成直连。

测试镜像包含 UFW/firewalld；运行连接测试前在容器中执行 `systemctl disable --now firewalld`，避免发行版默认区域影响测试。`live_firewall.py` 会在可丢弃容器中启停防火墙并创建测试规则，严禁在生产运行。

要复现历史版本升级测试，先从本仓库 `v0.1.0`、`v0.2.0`、`v0.3.0` 标签分别提取 `hy.py`，放到容器的 `/opt/test-legacy/v0.1.0.py`、`v0.2.0.py`、`v0.3.0.py`，再运行 `live_systemd.py`。未提供这些文件时明确跳过此部分。

Amazon Linux 2023 使用 `tests/Dockerfile.amazonlinux` 构建镜像，以相同的 systemd 容器参数启动。先运行 `tests/live_bootstrap.py` 验证 DNF 实际补齐缺失依赖及入口校验，再运行单元测试、`live_systemd.py`、`live_cli.py` 和 `live_traffic.py`。测试会向容器的系统信任库安装一次性测试 CA，不可在生产运行。

v0.1.0 已在 Ubuntu 24.04 amd64 / Hysteria2 2.13.0 验证，客户端内核验证为 Mihomo 1.19.32 和 sing-box 1.14.3，包含开启/关闭混淆的真实代理请求。未对每个图形客户端逐一执行界面导入测试；其他支持平台仍需在实际服务器验证。

v0.2.0 在上述环境补充通过纯 IP 自动自签安装、三种客户端内核连接、混淆开关、错误指纹/证书拒绝、证书保持不变和切回原有证书模式测试。10 项单元测试在 Linux 全部通过。

v0.3.0 的 15 项 Linux 单元测试通过，真实内核测试覆盖 HY2 计数、IPv4/IPv6 上下行限速、取消限速、端口迁移、规则原子更新失败、开机配置恢复、监控与修改并发、卸载清理，以及其他 IP/端口/TCP/防火墙表不受影响。

v0.4.0 在 Ubuntu 24.04 amd64 隔离容器通过 30 项单元测试、ShellCheck，以及快速自签安装、官方/Mihomo/sing-box 真实连接、错误证书拒绝、终端菜单、非交互输入保护、安装入口 SHA-256/版本/语法检查、真实 UFW/firewalld 规则生命周期测试。实际安装 v0.1/v0.2/v0.3 后升级，验证配置、证书身份、订阅文件、服务 PID 和开机启动状态不变；保留原有 IPv4/IPv6 流量限速回归。其他架构和发行版尚未逐一实机验证。

v0.4.1 增加 Amazon Linux 2023 支持：适配 DNF 包名、系统默认 CA 信任库和 nftables 1.0.4 不输出 JSON 表注释的行为；仍严格验证表级归属，不接管其他防火墙表。CI 同时检查 Python 3.9 和 3.12。

该版本在 Amazon Linux 2023 amd64 / Python 3.9 / nftables 1.0.4 隔离容器验证 DNF 依赖安装、31 项单元测试、域名和纯 IP 安装、官方/Mihomo/sing-box 真实连接、IPv4/IPv6 监控限速、CLI 和重复安装校验；已有 sing-box 服务的 PID、服务文件和配置保持不变。Ubuntu 24.04 回归通过单元测试、ShellCheck 和真实 HY2 安装连接；未直接操作或验证用户的 EC2 实例。

v0.5.0 移除管理锁，并增加 IP HTTP 订阅。在 Ubuntu 24.04 与 Amazon Linux 2023 隔离环境通过 40 项单元测试及实际 systemd 订阅服务测试：覆盖旧版暂停进程持锁时的升级/管理操作、五种订阅格式、IPv6 HTTP、错误令牌和目录访问拒绝、动态刷新、失败回滚、撤销及卸载。UFW/firewalld 实测验证 TCP 订阅规则清理不会影响 UDP 节点规则。未逐一验证各图形客户端的 HTTP URL 导入界面。

参考：[Hysteria2 官方](https://github.com/HyNetworks/hysteria)、[服务端配置](https://v2.hysteria.network/zh/docs/advanced/Full-Server-Config/)、[节点 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/)、[Mihomo Hysteria2 配置](https://wiki.metacubex.one/config/proxies/hysteria2/)、[sing-box Hysteria2 配置](https://sing-box.sagernet.org/configuration/outbound/hysteria2/)。


v0.7.0 增加可选 VLESS/REALITY。`tests/live_vless.py` 在 Ubuntu 24.04 和 Amazon Linux 2023 中验证实际 REALITY 握手、Mihomo/sing-box 代理请求、错误 UUID 拒绝、IPv4/IPv6、合并计数、失败内核回滚、独立启停和订阅地址保持不变。运行前需完成 `live_systemd.py`，并将官方 Linux sing-box v1.14.4、Mihomo v1.19.33 二进制分别放入 `/opt/test-clients/sing-box`、`/opt/test-clients/mihomo`；前者同时作为测试服务端。`tests/live_web.py` 验证面板双协议服务操作隔离。均仅允许在一次性测试容器运行。


v0.7.1 的 `tests/live_logs.py` 在一次性 Ubuntu / Amazon Linux systemd 容器中验证默认日志隔离、旧服务迁移、停止与开机状态保持、重复执行，以及写入超过 140 MiB 测试消息后旧日志自动轮转并保持约 50 MiB。全局 journal 和其他服务日志保持不变。
