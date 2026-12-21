> 现场记录，含设备与网络标识，请勿公开。仅对应首次调查及深度抓包，后续逐站结果、学校关联和补充结论见[主报告](../README.md)。以下复核命令均从项目根目录执行。

# 赛尔学术资源服务 Open Browser 实机调查

2026-12-20，macOS 27.2.1，Apple Silicon。对象为 `/Applications/Open Browser.app`，`net.open.browser`，应用 1.1.1057.0，安装包 1.1.1057.64。文中时间为本机 UTC−08:00，服务端 UTC 时间已跨到 12 月 21 日。结论限于这台 Mac、这个版本与本次网络环境。

**建议只在其中查阅公开资料。** 实测访问 Google Scholar 和英文维基百科时，浏览器接受了由内置私有根签发的替代证书。该链路的 TLS 终点可以读取请求和响应，包括经它传输的搜索词、表单和会话信息。另外，浏览器会向 360 发送所访问站点的信息，错误页还可能传出完整网址。这些观察无法说明服务端保存了哪些内容、保存多久或由谁调阅。

| 问题 | 实测结论 | 关键证据 |
|---|---|---|
| 是否安装了系统级根证书 | 在已检查的钥匙串及信任设置里未发现 Scholar 根。应用框架内包含完整的 `Scholar Root CA v1`，系统默认验证拒绝同一证书链 | [系统验证](./root-check.txt) · [握手与应用比对](./validation.txt) |
| 安装脚本做了什么 | 用 SQL 尝试改写相机、麦克风权限记录，两次打开数据库均失败。首次运行另触发完全磁盘访问检查，系统拒绝 | [脚本](./postinstall.txt) · [安装日志](./install.log) · [TCC 日志](./tcc-window.txt) |
| 是否留下监听或常驻工具 | 可见范围内未发现归属于该包的独立监听、守护进程、网络扩展或登录项。运行期间有外连和本地进程通信 | [初始端口](./listen-initial.txt) · [结束复查](./end-check.txt) · [持久化检查](./persistence.txt) |
| 上报了什么 | 前 5 轮 34 次、补抓 2 轮 10 次，共 44 次导航相关请求带相同标识和站点来源。失败导航使完整测试 URL 出现在最多 5 个主机的出站请求中，已定位到内置错误页代码 | [首批记录](./beacons.csv) · [补抓记录](./deep/beacons.jsonl) · [错误页代码](./deep/neterror.js.txt) |
| 抓包能独立确认什么 | 授权后实抓 4,785 帧。两条 Scholar 握手均含私有证书链。开启专用 DoH 时仍有明文 DNS 查询，新标签页通过 HTTP 查询站点信息 | [主进程包](./deep/browser.pcapng) · [按 PID 补抓](./deep/target.pcapng) · [逐项复核](./deep/validation.txt) |
| 学术出口与可用性 | Google 与 Wikimedia 的响应均显示 `202.112.212.32`，AS4538，中国教育和科研计算机网。两站均实测触发 HTTP 429 | [Google](./429-extract.txt) · [Wikimedia](./wiki-extract.txt) · [IP 查询](./reputation.jsonl) |

## 1. 安装包和实际系统变更

### 样本来源与完整性

`~/Downloads/OpenBrowser-1.1.1057.64.pkg` 与从[学术服务下载站](https://download.scholar.edu.cn/openbrowser/mac/OpenBrowser-1.1.1057.64.pkg)重新下载的 [证据副本](./OpenBrowser-1.1.1057.64.pkg) 大小均为 288,180,968 字节。[两份 SHA-256](./pkg-comparison.txt) 一致，均为 `375e48b021cbc8635031fbd0f86a8b6661b32a97aceb069715e6d1755f02a887`。包内 Bom 与系统收据的 [BOM 哈希](./bom-compare.txt) 也一致。仅展开检查，未重新执行安装器或脚本。

安装包和应用的签名主体均为 **Beijing Qihoo Technology Co Ltd**，Team ID `WS299J65H4`。安装包签名时间为 2025-10-23 03:48:47 UTC，Apple 公证状态为可信。[安装包签名](./pkg-signature.txt)和[应用签名与权限声明](./signature.txt)可以确认签名主体，不能据此确定各服务器的运营或数据处理关系。

### 安装时间线

| 本机时间 | 核验结果 |
|---|---|
| 16:51:36–44 | Installer 从下载目录打开该包。[Distribution](./Distribution.txt) 检查系统和 CPU，要求关闭同 ID 应用。[PackageInfo](./PackageInfo.txt) 指定 root 安装至 `/Applications`，只注册一个 `postinstall`。 |
| 16:51:46 | `package_script_service[25327]` 执行 `postinstall`。检测系统版本、解析包名，执行两条 `INSERT or REPLACE`，目标为用户 `TCC.db` 中 `net.open.browser` 的 `kTCCServiceCamera` 与 `kTCCServiceMicrophone`。日志连续两次 `unable to open database file`，随后仍继续安装并调用 `open` 启动应用。 |
| 16:51:46 之后 | 低于 11 的旧版 SQL 分支被前置版本检查挡住。本机走新版分支，按常见新版 TCC 列顺序，`auth_value` 位置为 `0`，通常表示拒绝。脚本没有指定列名，不能把这些语句解读为成功静默授权。本机也未进入低于 12.3 才调用的 [modify_ent.py](./modify_ent.py.txt) 分支，该脚本主要做版本比较。 |
| 16:52:17.336–358 | `sandboxd` 代表进程 25362 触发 `kTCCServiceSystemPolicyAllFiles` 检查。按 `msgID=31996.5462` 关联，系统记载 `recording denied`、`authValue=0`。随后创建的是权限记录，不能把 `Create` 当成授权。日志未定位具体文件或操作意图。 |
| 16:52:48 | 应用框架下出现 `khtn.dat`，16:56:53 再次修改。文件来源已在测试副本复现，见下文。 |

直接读取用户和系统 TCC 数据库均受限，无法核实当前所有授权。应用声明了相机、音频输入、网络客户端及服务器等能力，另有放宽动态库验证、可执行内存等运行时限制的声明。声明本身不表示设备已启用。未见本次录音、摄像或键盘记录的直接证据。[统一日志](./install-unified.txt) · [系统检查与读取错误](./system.txt) · [测试期间的 TCC 事件](./tcc-events.txt)。包内另有 [Resources/install.sh](./bundled-install.sh.txt)，属于复制应用的辅助脚本，未见本次 PKG 调用它的记录。

### 为什么安装后的应用严格验签失败

比对展开的 Payload 和安装目录下 344 个原始条目，检查普通文件 SHA-256、符号链接目标和目录，只有一个新增文件，位于 `Contents/Frameworks/Open Browser Framework.framework/Versions/1.1.1057.0/khtn.dat`。`codesign --verify --deep --strict` 在[原应用](./verify.txt)报 `file added`，只在临时副本排除该文件后[验证通过](./verify-copy.txt)。原应用未改动。

测试副本运行约 62 秒后向 `http://se.360.cn/cc/khtn_23.dat` 请求配置，`default #482` 返回 200。[响应体](./khtn_23.dat)共 1,159 字节，从偏移 175 开始的 984 字节与原机、新副本中的文件[逐字节哈希一致](./khtn-hash.txt)。可以解释签名差异。该下载使用 HTTP，响应包含 `sign` 字段，未验证客户端是否强制校验。未认定该数据文件为可执行程序。[逐项清单](./payload.json) · [时间](./artifact-dates.txt) · [验证结果](./validation.txt)。

## 2. 系统信任、监听及持久化

- **信任范围**　登录钥匙串查到 1 张证书，系统钥匙串 3 张，系统根库 151 张。按主体和证书 SHA-256 比对均未发现该 Scholar 根。[管理员信任域](./admin-trust.txt)未发现自定义设置。[用户域](./user-trust.txt)有一条 `*.qiye.163.com` 的邮件站点例外，允许特定主机名不匹配及过期错误，证书 `CA:FALSE`，无证据与此次安装相关。建议单独核实该例外是否仍需保留。[证书清单](./certificates.txt)
- **进程与监听**　原应用主进程 PID 25615，网络服务 25625，另有 Chromium 渲染、GPU、存储和 Crashpad 辅助进程。测试前后均未见其 TCP `LISTEN`。可见 `SingletonSocket` 本地 Unix 套接字，另有出站 TCP 和 UDP。初始主进程向 `1.192.137.10:80` 建立连接，`nettop` 记录收 404、发 650 字节，该连接的内容与用途无法归因。[初始连接](./sockets-initial.txt) · [计数](./live-nettop.txt) · [结束连接](./sockets-end.txt) · [UDP 和本地套接字](./ports-end.txt)
- **系统代理与工具**　系统 HTTP、HTTPS、SOCKS 都指向 `127.0.0.1:7890`，PAC 未启用。FlClashCore 以 root 身份于 16:29:36 启动，早于此次安装，显式经过 7890 测试成功。当前用户的 `lsof` 未显示 7890 的拥有者，不能只凭进程名断定归属。`mitmproxy` 的 Homebrew 链接创建于 11 月 18 日，未见其运行，也未发现其受信根。[进程时间](./process-times.txt) · [文件时间](./artifact-dates.txt) · [初始进程](./process-initial.txt)
- **持久化与网络扩展**　检查系统和用户 LaunchAgents、LaunchDaemons、特权助手、后台项目、当前用户 cron、系统与内核扩展、描述文件、代理、DNS、hosts 和安装时段新建项。未发现对应的 launchd 持久化、VPN 提供程序或系统网络过滤扩展。`com.apple.networkextension.plist` 确有该应用及助手的 [NEPathRule 记录](./networkextension.txt)，属于按应用的网络规则，不能据此认定它安装了网络扩展。系统扩展列表只有小米相机扩展。用户资料、缓存和偏好文件会保留。[启动目录](./launch.txt) · [系统扫描](./system.txt) · [持久化明细](./persistence.txt)
- **测试影响与盲区**　测试期间临时副本在回环地址打开 CDP 随机端口，另有本地探针 `127.0.0.1:62129`，结束后均不再监听，原应用仍运行。[结束进程](./process-end.txt) · [端口](./listen-end.txt)。普通用户无法完整枚举 root 套接字，`netstat` 也未返回有效清单。现场没有安装前全盘快照，未关闭用户应用做退出后对照，短时监听和不可见进程无法排除。

## 3. 浏览器怎样访问学术站点

**访问路径随配置和目标域名变化。** 本机现用浏览器的[代理偏好](./live-proxy.json)是 `direct`，macOS 却启用了 7890 代理。现用实例的[实测结果](./live.jsonl)与采用相同代理偏好的隔离实例吻合。仅在全新配置里访问查 IP 网站容易误判学术出口。

```mermaid
flowchart LR
    A[Open Browser] --> B{浏览器网络路径}
    B -->|跟随系统代理| C[本机 127.0.0.1 端口 7890]
    C --> D[按站点分流]
    B -->|direct 且专用解析生效| E[doh.scholar.work]
    E -->|普通目标| F[原站证书和本地 IPv4 或 IPv6 出口]
    E -->|部分目标| G[205.164.50.x 学术网关]
    G -->|Scholar Service 终止 TLS 后转发| H[两站响应显示 202.112.212.32]
```

1. **解析**　`native` 轮次中，`scholar.google.com` 的 A 查询 `#1297` 关联 `#1298`，以 `application/dns-message` POST 到 `https://doh.scholar.work/dns-query`。返回 `205.164.50.201 / .207 / .203`，同机[系统解析快照](./resolver.txt)为 `173.194.203.*`。[DoH 事件链](./doh-example.jsonl)中还可见 AAAA、HTTPS 记录查询。该解析器也处理普通域名，可了解所查询的域名。`native` 与 `repeat` 分别看到 383 和 94 次 DoH 发送，记录到 200 的有 170 和 49 次。包含多种记录类型、并行请求和重试，不能换算为浏览次数或解析成功率。
2. **建立连接与验签**　`native #1319` 连接 `205.164.50.201:443`，TLS 1.2、HTTP/1.1。`#1322` 校验证书成功，`cert_status=0`、`is_issued_by_additional_trust_anchor=true`、`is_issued_by_known_root=false`。对照组 `default` 经 7890 访问 Scholar，看到 `*.google.com`、签发者 WR2、TLS 1.3、HTTP/2。[连接与验证事件](./native-network.jsonl) · [各页面连接及耗时](./documents.csv)
3. **内置信任**　从两轮收到的 TLS 握手分片重新拼合，可找到完整[站点证书](./scholar-cert1.pem)和[自签根](./scholar-cert2.pem)。根的 DER SHA-256 为 `4da1578b889da6f04cba86f90a347e8fd1569c6469fe2d64c0ef0496310b060a`。与安装包一致的 Framework 二进制在十进制偏移 `230009064`、`452397916` 包含完全相同的 Base64 证书。macOS `security verify-cert -L` 返回 `CSSMERR_TP_NOT_TRUSTED`，OpenSSL 仅在本次命令显式指定该根时验证通过。**无需把这两张证书导入钥匙串。** [验证输出](./validation.txt) · [根证书详情](./ca-details.txt)
4. **影响范围**　[站点证书](./leaf-details.txt)主体为 `Scholar Service`，有 849 个不同的 DNS 备用名称，含 `accounts.google.com`、`mail.google.com`、`github.com` 等。实际握手中确认了 Scholar、Google、英文 Wikipedia、Wikimedia、部分 Google API 等主机。名单只表示证书覆盖范围，不能证明每个名称都被转发。arXiv、PubMed、Nature、Crossref 和普通 IP 查询服务在成功样本中使用各自的公共证书。

浏览器在该专用路径上将 HTTPS 信任交给网关。网关到目标站的连接、验证策略、日志留存均无法从客户端确认。此次未登录、提交真实表单或测试账号，未证明存在密码或正文收集。

## 4. 上报了什么，什么时候触发

### 正常访问和失败访问的差异

**正常导航会暴露站点来源。** 首批五轮中共 34 次向 `https://dd.browser.360.cn/static/a/861.9455.gif` 发送 GET，全部收到 200。`Referer` 带协议、主机和 `/`，例如 `https://arxiv.org/`。这些请求的原始头中均未见查询串或论文路径。`m` 为同一个 32 字符值，跨临时配置仍相同，脱敏表中只保留其 SHA-256 前 12 位 `50e94847edbe`。它能关联本机多次访问，无法据此认定其生成算法或跨设备唯一性。[逐次对照](./beacons.csv) · [原始头标记检查](./marker-audit.txt) · [发送事件摘录](./default-headers.jsonl)

| 测试动作 | 观察与推断 |
|---|---|
| 加载普通网页、JSON、纯文本、重复访问 | example.com、IP 回显、arXiv、PubMed、Nature 等均触发。`repeat #373` 的 arXiv 请求收到 304 后约 9 毫秒创建 `#411` 上报。不同页面共用同一端点和标识，符合浏览器导航事件触发。 |
| 只改 `#fragment`、再次导航到同一地址、显式刷新 | `triggers #130 / #142 / #147` 连续三个请求，页内跳转没有重新请求主文档。`selected #865 / #905` 对应首次打开和禁用缓存刷新。说明并非仅由主文档下载触发。 |
| 空白页、`data:`、空闲和 HTTP 204 | 本轮未见相应的 `861.9455`。结束时空闲观察约 16 秒，无法推断长周期行为。 |
| Google Scholar | 经系统代理两次访问均上报来源，`default #767 / #1071`。经专用证书路径的 `native`、`repeat` 轮次未见该站对应的同类请求，不能将规律外推到每个网站。搜索测试词 `graph theory` 见 Google 相关请求，未在抽查的 360 出站头中找到该词。 |

**错误导航暴露的信息更多。** 在 `selected` 轮次输入完全虚构的 `https://ob-audit-404.invalid/paper/demo?scope=ob-audit-u57#onlylocal`，得到 `ERR_NAME_NOT_RESOLVED`。未点击搜索建议，浏览器已显示内置错误页并自动加载 360 资源。约 3.8 秒后，发往 `www.so.com/brw` 的 `u` 参数包含完整地址，随后 `s.360.cn/so/srp.gif` 的 `q` 参数也带有该值及 `id`、`guid`。两次均收到 200。错误页进一步把带 `u` 的 URL 作为 `Referer` 发给静态资源和推荐接口。

| 主机 | 出站位置 | `selected` 请求编号 |
|---|---|---|
| `www.so.com` | `u` 参数、后续资源的 Referer | 1177、1212 |
| `s.360.cn` | `q` 参数及 Referer | 1225 |
| `ss1.360tres.com` | Referer | 1185、1192 |
| `query.rec.360.cn` | Referer | 1218 |
| `so1.360tres.com` | Referer | 1258 |

这 7 个请求均收到 200。`#` 后的片段通常不会随 HTTP 请求发往原站，此处它成为另一条网址内的编码参数。即使原域名无法解析，内部域名、文档路径、重置链接、临时票据仍可能外泄。只对测试地址作了验证。另一次 `.invalid` 测试也触发了 `/brw`。[解码后字段](./selected-marker-fields.jsonl) · [请求头](./selected-headers.jsonl) · [状态及时间](./selected-requests.jsonl) · [另一轮](./triggers-requests.jsonl)

### 启动、定时任务和新标签页

| 触发条件 | 请求与内容 | 观察依据 |
|---|---|---|
| 首次启动测试配置 | `seupdate.360safe.com/se6/macinstall.cab`，`type=install`，包含产品、渠道、浏览器和系统版本、CPU 型号、`hmn`、`mid` 等 | [normal](./normal-requests.jsonl) 仅见创建任务，未确认此条发出或送达。后续 `/se6/mac.cab` 确认发送并收到 404。 |
| 启动约 6–10 秒 | `dd.browser.360.cn` 的 `830.5103`、`963.1402`、`785.9905`、`1620.5225` 等 GIF，`uapi.mp.360.cn/mp/push` 带 `m` 和 `m2` | [default](./default-requests.jsonl) 中未导航已出现。启动、更新、推送所用 `m` 或 `mid` 的摘要为 `0d9bd928056c`，与导航类不同。推送和 `653.2486 / 653.1477` 使用明文 HTTP，套接字发送事件可核验。 |
| 启动约 14–21 秒 | `twd.f.360.cn/qconf.php` 通过 HTTP POST 206 字节二进制内容，有失败后转 `tconf2.f.360.cn` 的现象 | `default #82` 返回 502，`#124` 返回 200。`selected #336` 首次即成功。未还原二进制语义。[明文发送摘要](./default-network.jsonl) |
| 启动约 44、62、74 秒 | `macact.browser.360.cn/api/getActInfo` 和 `browser.360.cn/ee/ntp/event.html`，随后 `se.360.cn/cc/cvers.dat` 和多份配置，再请求 `scholar.work/update/config_mac_arm.ini` | 多轮不同导航顺序下相对启动时间接近，支持定时触发。`config_mac_arm.ini` 多次返回 404。配置拉取与上传分开计数，不能把每个请求当成一次上报。[native](./native-requests.jsonl) · [用户协议中的自动升级说明](./userprotocol.html) |
| 打开新标签页 | `triggers` 第 83.78 秒打开，约 0.43 秒后出现 `830.6897`、`1609.1826`、`1609.7766`、`1348.8537`、`1609.2022` 及站点推荐请求 | [动作](./triggers.jsonl) · [发送内容](./triggers-headers.jsonl)。单次关联，无法逐个确定事件码含义。 |

还观察到 Chromium 组件更新、Google 服务和网页第三方统计等连接。缺少调用栈或内容证据的请求不直接归因为浏览器收集。二进制中的[固定网址](./static-urls.txt)和[学术域名](./scholar-strings.txt)只作线索。两个安全相关动态库只有 x86_64 架构，测试进程明确记录 `libsesafe.dylib` 加载失败，因此其他架构上的行为可能不同。[架构](./architectures.txt) · [加载记录](./arm64-load.txt)

## 5. 网络出口、信誉与可用性

| 路径 | 所见 IP 与网络 | 如何确认 |
|---|---|---|
| 学术路径上游出口 | **`202.112.212.32`**，北京，AS4538 CERNET | `native #1440` 的 Google 限流页、`repeat #712` 的 Wikimedia 限流页相隔约 6 分钟，响应中均显示同一 IP。两份内容都经学术网关，未取得对端服务器日志，不能保证其他目的地或时段也用它。 |
| 学术连接的对端 | `205.164.50.201 / .203 / .207 / .209` 等 | 浏览器实际连接的网关地址。抽查 `.201`、`.209` 数据库标签为 AS18779 EGIHosting、Hosting。注册地无法证明物理位置。不能把连接对端当作目标网站所见出口。 |
| 现用浏览器普通 IPv4 | `111.203.130.98`，北京联通 AS4808 | 现用实例 IPinfo、隔离实例和直接 IPv4 对照一致。[网页截图](../img/repeat-ipinfo.png) |
| 现用浏览器普通 IPv6 | `2001:250:20a:350f:…:23a1`，北京教育网 CERNET2 | IPIP、Cloudflare、ifconfig.me 与本机直连一致。不同数据库返回 AS23910 或 AS24351，完整 IP 仅见证据和截图。[Cloudflare](../img/native-cf.png) |
| 跟随 7890 的对照 | `154.9.224.14`，洛杉矶，AS979 NetLab Global | IPify、Cloudflare、IPinfo 与显式使用该代理的 curl 一致。国内 IPIP 同时走北京联通，说明还有目的地分流。[IPinfo](../img/default-ipinfo.png) · [IPIP](../img/default-ipCN.png) |

**对“纯净度”的判断**　[IPinfo、ipapi.is、ProxyCheck、ipwho.is 返回值](./reputation.jsonl)中，ProxyCheck 对 `202.112.212.32` 给出 `proxy=no`、`Business`。它对本机已知的代理出口 `154.9.224.14` 也给出 `proxy=no`、`Hosting`，可见该标签不保证无代理。Tor 列表查询失败，部分免费接口未给出安全字段。没有足够数据给出通用信誉分或断言未入黑名单。对用户更重要的是，**学术出口在本次 Google 搜索和 Wikipedia 访问中均触发限流**。可能与共享流量、自动化或网站策略有关，不能确定由 IP 单独导致。

| 访问项目 | 结果 | 导航发起到文档响应事件 |
|---|---|---|
| Google Scholar 首页 | `selected` 首次等待 12 秒超时。`repeat`、`native` 均有 200 | 复测 1.45 秒，`native` 首次成功样本 2.82 秒 |
| Scholar 搜索 `graph theory` | 跳转后 Google `/sorry/index` 429 | 5.27 秒 |
| 英文 Wikipedia `Graph_theory` | `selected` 首次超时，`repeat` 返回 429 | 复测 1.04 秒 |
| arXiv 论文摘要 | `selected`、`repeat` 均可读，复测有缓存再验证 | 0.65、0.68 秒 |
| PubMed、Nature robots.txt、Crossref 公开 API | `native` 各一次 200 | 详见[文档表](./documents.csv) |

`selected` 首轮 37 个 DoH 任务均未记录发送头，复测 `repeat` 恢复，首次超时原因未定。`native` 的 IPify 两个 IPv4 测试超时，其他回显可用。部分缓存响应保留先前的代理地址，已用同配置复测和现用实例交叉核对。以上为小样本，耗时包含重定向等开销，不能代表带宽、往返时延或长期可用率。[直接和代理对照](./controls.jsonl) · [现用实例探针](./live.jsonl) · [Scholar 首页](../img/repeat-scholar.png) · [arXiv](../img/repeat-arxiv.png)

![专用路径访问 Wikipedia 返回 Too many requests](../img/repeat-wiki.png)

## 6. 采集边界、证据与建议

首批实验中，当前账户无法直接打开 BPF 设备，[tcpdump 报错](./bpf.txt)。第 1–5 节主要依据 **Chromium NetLog 的套接字收发字节、DNS、TLS 和 HTTP 事件**，辅以 CDP 页面响应、截图、`lsof`、`nettop`。随后经临时管理员授权取得两份 PKTAP 原始抓包，第 7 节单列复测结果。没有安装抓包根证书、关闭证书校验、修改系统代理或永久更改权限。没有复制现用配置中的账号、Cookie 或历史库。原实例打开过一个本地探针标签，可能留下访问记录。

| 证据前缀 | 实验设置 |
|---|---|
| `live` | 原先运行的实例，通过临时回环页面请求公开测试站点，不携带凭据。`opaque` 只能证明取到了不透明响应。Cloudflare 结果中 `132.0.0.0` 来自 UA 版本号，被 IP 正则一并提取，已排除。 |
| `normal`、`direct` | 初次调试管道超时，`normal` 只用于启动任务观察。`direct` 因旧调试端口记录未完成，不用于统计。 |
| `default`、`triggers` | 应用临时副本，分别用两份隔离配置，未设置浏览器代理，实测跟随系统 7890。分别做正常导航与触发条件测试。 |
| `native` | 复用 `default` 的临时资料，启动时指定 `--no-proxy-server`。与 `triggers` 同时进行，各自独立 NetLog，套接字快照会包含两边。 |
| `selected`、`repeat` | 另一份隔离资料，仅预置与原实例相同的两项代理偏好。无禁用代理命令行开关。首次与重启复测，用于排除先前代理缓存影响。 |

每轮 `*.jsonl` 记录动作、响应和进程观察，`*-requests.jsonl` 中 `ms` 为任务创建，`send_ms` 为观察到发送头，`response` 为响应状态。缺失字段表示没有捕获相应事件。`*-headers.jsonl` 是筛选后的头部，`*-network.jsonl` 保留解析、连接、证书和部分明文发送摘要。编号只在该轮有效，重定向可能复用编号。`phase` 仅表示当时正在进行的动作。浏览器自报 `Chrome/132.0.6834.83`，部分 UA 带 `QIHU 360EE`，无法仅凭版本号判断其补丁覆盖。

为减少个人信息留存，已去除临时原始 NetLog 和测试资料，保留[采集哈希索引](./capture-index.json)、脱敏事件、测试标记、证书及两轮学术连接的原始 TLS 字节流（[native](./native-scholar-tls.jsonl.gz)、[repeat](./repeat-scholar-tls.jsonl.gz)）。证据目录仍含本机路径、IP、站点、系统信息和标识摘要，**不宜原样公开**。主要采集和分析代码见 [run.mjs](./run.mjs)、[extract.py](./extract.py)、[system.py](./system.py)、[live.py](./live.py)。这些脚本记录了测试方法，部分依赖当时 PID 或临时路径。离线复核可在本目录执行以下两条命令，Python 需 3.11 或以上。

```sh
shasum -a 256 -c evidence/SHA256SUMS
python3 evidence/verify.py
```

**使用建议**　保留办公和个人浏览器的独立会话，避免在该浏览器中处理邮箱、统一身份认证、未公开论文、带令牌的链接或内网地址。若曾在相关路径登录重要账号，可从可信设备核对登录记录并撤销不再需要的会话。无需为此次调查授予完全磁盘访问、相机或麦克风权限。建议向服务方询问私有证书覆盖范围、错误页外发完整 URL 的关闭方式、标识保存期限及共享出口限流处理机制。

## 7. 管理员授权后的深度抓包

**两次实抓共 4,785 帧。** 两条独立 TCP 连接都返回了前文的私有证书链。错误页外发完整网址可由程序源码、浏览器发送记录和网络连接三方核对。另有一项此前未确认的行为，打开新标签页会通过明文 HTTP 向 360 查询站点信息，第一条响应能对应到此前访问过的 Google Scholar。

### 抓包范围与文件

| 本机首帧至末帧 | 捕获范围 | 保留文件 |
|---|---|---|
| 17:36:24–17:38:52 | 按进程名选取，排除当时已运行的用户助手 PID。共 35 帧，其中 32 帧来自 en0。包含主进程启动通信。助手名称截断导致网页流量大多漏采 | [原始 browser.pcapng](./deep/browser.pcapng) · [仅 en0 的 PCAP](./deep/browser-en0.pcap) · [过滤条件](./deep/timeline.jsonl) · [帧表](./deep/browser-frames.csv) |
| 17:41:57–17:44:02 | 按 PID 或有效 PID 选取测试主进程 29878、网络服务 29897 和现用主进程 25615。共 4,750 帧，en0 有 3,752 帧，lo0 有 998 帧。含 TCP 4,671 帧、UDP 79 帧 | [原始 target.pcapng](./deep/target.pcapng) · [仅 en0 的 PCAP](./deep/target-en0.pcap) · [过滤条件](./deep/target-timeline.jsonl) · [帧表](./deep/target-frames.csv) · [流量表](./deep/target-flows.csv) |

两轮都使用从同一 PKG 展开的临时应用，独立配置沿用第 6 节的两项代理偏好，第二轮复用第一轮的测试记录。下文 `deep/selected` 和 `deep/wire` 是此次两轮，编号与前文分开。原实例没有退出，未纳入原实例的网页网络助手。采集仅覆盖过滤条件内的 TCP 和 UDP，回环只保留 7890 和 53 端口。第二轮在启动后约 36 秒打开抓包设备，首个测试页面在设备打开后访问。第二轮的早期启动行为仅有 NetLog。

`tcpdump` 打开设备后降到当前用户权限，限时分别为 185 和 140 秒。[第一次](./deep/capture.log)和[第二次](./deep/target.log)的授权脚本均返回非零错误，没有取得内核丢包统计。首轮自动提取因临时目录缺少证书比对文件中断，补齐后从同一份原始日志重新提取。两份抓包均能由系统 `tcpdump` 完整读至文件末尾，所有已保存帧的捕获长度均等于报告长度，无法排除过滤遗漏、开始前或结束后的流量。原始 PCAPNG 保留进程和接口信息，导出的 PCAP 只含 en0，逐帧比对时间和数据一致。**这两种包都含未经脱敏的原始数据，仅供本地复核。**

### 主进程的 80 端口连接

- **现用浏览器**　`10.26.90.254:64159 → 1.192.137.10:80` 两轮各 12 帧，都是无载荷 ACK，序列号呈 TCP 保活探测和应答特征。第一段 [28 次计数采样](./deep/original-main.csv)未变。对比两个窗口，同一连接的两个方向序列号各前进了 16 字节，说明间隙存在未捕获的传输，不能断言全程只有保活或据此还原内容。[结束时连接与计数](./deep/end.txt)
- **隔离启动**　第一轮 PID 29209 在 17:36:38.916 直接连接 `123.6.49.138:80`。帧 6、7、10、12、13、15、16 的载荷共发 586、收 344 字节。首字节均为 `a1`，每段长度与 16 字节头加长度字段一致，未见 HTTP 请求行或标准 TLS 握手。逐段 SHA-256 和 [NetLog 套接字记录](./deep/selected-main.json)完全吻合。收发在首次网页导航前约 6 秒已完成，后续页面切换时没有观察到这条连接发送新的应用数据。[7 段数据摘要](./deep/browser-binary.csv) · [启动及页面操作](./deep/selected.jsonl)
- **触发关系**　五轮可对照记录中，`qconf.php` 返回 200 后 2–6 毫秒发起连接，17–23 毫秒后连接建立。第二轮对端变成 `1.192.137.3:80`，启动时的二进制收发长度和前缀相近。另有 `/mp/push` 返回 `mpid` 的记录。这支持启动阶段建立长连接的判断，仍不能仅凭时序判定其服务归属、二进制内容，或把测试副本的收发内容归给原实例。[跨轮时序](./deep/qconf-timing.csv) · [启动响应摘要](./deep/startup-responses.json) · [第二轮事件](./deep/wire-extra.json)

### 学术解析、TLS 与代理分流

| 观察 | 可定位的证据 |
|---|---|
| 学术域名解析与证书替换 | `deep/wire #220` 得到 `205.164.50.206 / .209 / .207`。从第 15、54 帧起的两条 `.206:443` 连接，本地端口 52727、52728，ClientHello 的 SNI 都是 `scholar.google.com`。重组 TLS 证书消息后，叶证书和私有根 DER 均与第 3 节一致。页面 TLS 1.2、HTTP/1.1、200。[网络事件](./deep/wire-network.jsonl) · [握手表](./deep/target-tls.csv) · [页面](../img/deep-wire-scholar.png) |
| 同时存在 DoH 和系统 DNS | 第 1 帧起的连接指向 `101.42.45.144:443`，SNI 为 `doh.scholar.work`。但第 287 帧为 `mDNSResponder` 代测试助手向 `223.5.5.5:53` 发出的明文 `scholar.google.com.hk` A 查询，第 289 帧收到 `199.59.148.20`。第 2184 帧还查询了 `query.rec.qss-lb.com`。能确认域名可见，不能据此判断解析结果是否被用于加载页面。27 个 DNS 帧中仅 2 个出站，其余多为单侧响应，不能据此统计完整查询次数。[DNS 表](./deep/dns53.csv) |
| QUIC 尝试 | `.206:443` 的 UDP 流从第 242 帧起，看到 5 个 1,250 字节出站数据报，未抓到反向数据。NetLog `#279` 有 Scholar QUIC 会话发送及关闭事件。实际主页通过 TCP 返回，不能据此推断所有 QUIC 均被阻断。[会话事件](./deep/wire-extra.json) |
| `direct` 配置下的后台流量 | Scholar 直接连接网关，同时在 `lo0` 抓到发给 `127.0.0.1:7890` 的 `CONNECT translate.googleapis.com:443`、`CONNECT update.googleapis.com:443` 和 3 次组件下载 GET。应用的代理偏好不能代表每个后台请求。第 1098 帧通过明文 HTTP 请求 `se.360.cn/cc/khtn_23.dat`，1100–1101 帧重组出的文件与第 1 节完全一致。[HTTP 表](./deep/target-http.csv) · [系统代理](./deep/proxy.txt) |
| 可用性复测 | 第一轮 Scholar 首页 200，同一网关 `.207` 的英文 Wikipedia 仍返回 429，响应再次显示 `202.112.212.32`。普通 arXiv 和 IPinfo 页面可用。[响应摘要](./deep/wiki-echo.txt) · [限流截图](../img/deep-selected-wiki.png) · [普通出口](../img/deep-wire-ipinfo.png) |

### 页面上报的直接证据

**错误页自动带出完整地址。** 对照安装包内 [errorpage.zip](./deep/errorpage.zip) 的哈希和 [neterror.js](./deep/neterror.js.txt) 第 90、197–200 行，`showerrorinfo` 接受 `lasterrorurl`，当 `error-search` 区域未设为隐藏时直接设置 iframe 地址。决定是否显示结果的代码位于加载回调内。仅隐藏结果不能保证阻止请求。

```js
iframe.src = 'https://www.so.com/brw?src=360chrome_' + errorcode + '&u=' + encodeURIComponent(lasterrorurl);
```

两轮都没有点击搜索建议。第一轮完整标记在 [7 个请求、5 个主机](./deep/selected-error.json) 中出现。第二轮更换路径、查询串和片段后，[4 个请求、3 个主机](./deep/wire-error.json) 收到完整测试值 `https://ob-audit-404.invalid/test?item=ob-audit-u79#onlylocal`，两轮均返回 200。第二轮第 2043、2153 帧起的连接分别对应 `www.so.com` 和 `s.360.cn`。**参数与 Referer 由 NetLog 的 HTTPS 发送头确认**，原始包只能直接核对这些连接和可见的握手字段。两轮还各捕获 5 次 `861.9455`，包括只改片段的 `#1080`。[发送头](./deep/wire-headers.jsonl) · [请求状态](./deep/wire-requests.jsonl)

**新标签页查询浏览过的站点。** 第二轮打开 `chrome://newtab/` 约 0.19 秒后开始创建一批请求。第 3116、3689、3710、3760、3778、3792 帧通过明文 HTTP 向 `cloud.browser.360.cn/site/info` 提交 `rn` 和 `sitedata`，全部返回 200。6 个响应的 `rn` 都比相应请求大 360。首个响应第 3123 帧含标题“谷歌学术搜索”和图标地址，随后第 3465 帧向 `p4.qhimg.com` 下载[图标 PNG](./deep/download.png)。临时配置的 `Top Sites` 中，唯一的[缓存图标 JPEG](./deep/cache.jpg)对应 `https://scholar.google.com/`，两图可见内容一致，尺寸和编码不同。后 5 个响应的标题和图标字段为空。

六个 `sitedata` 是十六进制文本，按顺序折算为 23、38、28、18、36、16 字节，均与测试配置前六项网址去掉查询串后的字符数相差 4，顺序也吻合。这个现象提示请求可能涉及具体页面路径。未在字段中直接读到这些 URL，不能据长度确认后五项内容或推断完整历史上传。第一轮没有打开新标签页，未见此接口。前一批 `triggers` 打开过新标签页也未见此接口，因此触发可能还与已积累的站点、缓存或其他条件有关。[字段摘要](./deep/siteinfo.csv) · [仅测试配置的前六项](./deep/test-top-sites.json) · [页面时序](./deep/wire.jsonl)

**空闲和关闭。** 第二轮空闲约 35 秒，没有新的 `861.9455`，仍有组件更新和配置下载。两轮 `close` 阶段未见新建 URL 请求，不能排除复用连接、延迟发送或其他进程。测试副本、未脱敏 NetLog、一次性配置及临时调试端口均已清理。原浏览器仍在运行，未放宽 BPF 设备权限。

### 离线复核

用 Wireshark 打开原始 PCAPNG，帧编号以各自文件为准。可使用 `ip.addr == 1.192.137.10`、`tcp.port == 52727`、`dns.qry.name == "scholar.google.com.hk"`、`http.host == "cloud.browser.360.cn"` 分别核对。以下复核只读本地文件，无需管理员权限。[验证脚本](./deep/verify_deep.py) · [验证输出](./deep/validation.txt) · [首轮采集](./deep/capture.py) · [精确 PID 采集](./deep/target.py) · [第二轮实际操作脚本](./deep/probe.mjs)

```sh
python3 -B evidence/deep/verify_deep.py
```
