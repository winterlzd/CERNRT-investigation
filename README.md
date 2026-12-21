# 赛尔学术资源服务 Open Browser 调查

**建议只用它查阅可以公开、也可以被关联到本人的资料。** 专用通道能让部分原本打不开的网站返回内容，但网关能看到经过它的 HTTPS 请求和响应。学术导航页还会把访客标识、学校和 IP 放在同一条访问记录里。不要把浏览器的锁形图标、校园网准入或未登录状态当作匿名保证。

## 结论先读

| 问题 | 判断 | 简短证据 |
|---|---|---|
| 客户端有风险吗？ | **有，主要是访问隐私与额外信任。** 未发现它在系统中植入受信根或留下独立常驻监听工具。 | [内置错误页第 199 行](evidence/deep/neterror.js.txt)把失败网址交给 `encodeURIComponent(lasterrorurl)`，再发往 `www.so.com`。测试地址连 `#onlylocal` 都传了出去。 |
| 网络有风险吗？ | **有，部分 HTTPS 连接终止于学术网关。** 网关具备读取和改写内容的条件。没有证据证明它留存了密码或稿件。 | [原始握手](evidence/deep/target-tls.csv)中，请求 `scholar.google.com`，收到 `Scholar Service` 证书，签发者是 `Scholar Root CA v1`。 |
| 有政治或校规风险吗？ | **访问政治敏感内容存在可追溯和合规风险。** 观察到疑似按网址区别处理的拒绝页。没有证据证明这次请求触发了政治标签、告警、上报学校或处分。 | 中文维基《某某事件》得到“页面走丢了”，《图论》得到 Wikimedia 机器人策略提示。[同域对照](evidence/sites/wiki-headers.json)中的两条请求走同一网关。 |
| 会关联到学生本人吗？ | **已确认关联到学校和访客，未确认直接关联到姓名或学号。** 采用校园网实名准入的学校可能利用认证和地址分配记录进一步关联。 | [两次导航页事件](evidence/sites/association.json)的 `visitorId` 一致，`schoolId`、`name` 和 IP 与学校识别接口结果一致。`name` 在这里是学校名。 |
| 网站能用吗？ | 测了 **40 个主机名、43 个网址**。26 个至少一次显示目标内容或产品入口，YouTube 另有 1 个替代页面，16 个没有取得预期内容。 | [逐次对照表](evidence/sites/matrix.csv)包含 77 次浏览器观察和 40 项直连对照。Scholar 首页能打开，实际检索却返回 `429`。 |

调查对象为 macOS 版 Open Browser 1.1.1057.0。下文只列与产品或服务有关的证据。原始抓包、现场日志和完整截图含设备信息或访问记录，**请勿连同报告直接公开**。

## 哪些网站能打开

按实际页面判断。收到 `200` 但显示地区限制、浏览器自己的错误页或替代门户的，单独归类。同一地址有成功也有失败时，表中写明成功范围。测试未登录、未上传文件，未验证付费全文、账号功能、视频播放、模型推理或代码拉取。

| 实测结果 | 站点及边界 |
|---|---|
| 学术和文献页面可读 | 学术资源导航页、Google Scholar 首页、[arXiv 论文摘要](img/deep-wire-arxiv.png)、PubMed、bioRxiv、Nature、Springer Nature Link、IEEE Xplore、Semantic Scholar、Crossref 单篇论文元数据 |
| 开发、搜索和知识服务可打开 | [GitHub](img/sites-github.png)、Hugging Face、Docker Hub、PyPI、Google 首页、Google 翻译、Google 地图、Wikidata、Bing、百度、[英文维基 Graph theory](img/sites-wiki-en.png)。该英文词条此前也返回过 429。 |
| 仅确认产品或登录入口 | Gmail 和 Drive 跳至 Google Workspace 产品页。OpenAI 官网、[Gemini](img/sites-gemini-loaded.png) 和 NotebookLM 的公开入口可显示。OpenAI 官网能开不代表 ChatGPT 能用。 |
| 改由平台提供内容 | 输入 `www.youtube.com`，返回 `302`，最终显示 `scholar.edu.cn/ytb` 的分类频道页。未进入原版 YouTube 首页。[响应头](evidence/sites/retest-headers.json) · [页面截图](img/sites-youtube.png) |
| 明确拒绝或限流 | Google News 与中文维基《某某事件》返回中文 `403`。中文《图论》返回 Wikimedia 机器人策略 `403`。Scholar 搜索 `graph theory` 跳转到 Google `/sorry/index`，返回 `429`，提示异常流量。 |
| 需要人机验证 | Stack Overflow、ScienceDirect、ResearchGate 均显示验证或安全检查页，主文档 `403`。直连对照也收到 `403`，无法将其归因于学术网关。 |
| 地区或协议错误 | Claude 一轮跳至 `app-unavailable-in-region`，另一轮 QUIC 协议失败。ChatGPT、Perplexity 在连接学术网段时出现 TLS 协议错误，没有取得 HTTP 响应。 |
| 未建立可用连接 | Facebook 连接被拒，Reddit 连接重置。BBC、Reuters、X 与中文维基 `/wiki/Graph_theory` 在观察窗口内超时。最后这个英文拼写路径只在专用解析故障时测过，另用中文《图论》做了对照。 |

证据可按表中站点查阅 [测试网址](evidence/sites/list.json)、[首轮页面](evidence/sites/sites-documents.jsonl)、[重启复测](evidence/sites/retest-documents.jsonl)、[延长加载观察](evidence/sites/follow-documents.jsonl)、[连接错误](evidence/sites/connection-errors.json)和 [curl 直连结果](evidence/sites/control.jsonl)。这些结果是样本，不能推导出永久开放或永久封禁清单。

## 中文维基百科的两种 403

按指定网址访问[《某某事件》](https://zh.wikipedia.org/wiki/%E5%85%AD%E5%9B%9B%E4%BA%8B%E4%BB%B6)，再访问同一主机的[《图论》](https://zh.wikipedia.org/wiki/%E5%9B%BE%E8%AE%BA)。首次两条导航都超时，浏览器日志中没有对应的 HTTP 发送头。重启后，两个页面均通过 `205.164.50.208`、TLS 1.2、`Scholar Root CA v1` 返回了真实 HTTP 响应。

| 项目 | 《某某事件》 | 《图论》 |
|---|---|---|
| 主文档 | `403 Forbidden` | `403 Please respect our robot policy` |
| 页面文字 | “页面走丢了”，提供“返回首页”和“返回上页” | `Wikimedia Error`，提供 Wikimedia 联系方式和请求诊断信息 |
| 响应头 | `Content-Length: 5222`，未见 `Server`、`X-Cache` 或 `X-Client-IP` | `Content-Length: 3534`，有 `Server: Varnish`、`X-Cache`、`X-Client-IP` |
| 截图节选 | ![某某事件的中文拒绝页](img/wiki-article-crop.png) | ![图论的 Wikimedia 策略页](img/wiki-control-crop.png) |

**最有辨识度的对照来自 Google News。** 它也经过 `.208`，同样返回 `403 Forbidden`、5,222 字节和“页面走丢了”。不同站点出现同一拒绝页特征，同站不同词条却收到不同响应，支持学术链路存在按域名或路径实施策略的判断。仅靠 DNS 无法区分同一域名下的两个词条。证据尚不能确定规则匹配的是完整 URL、关键词、内容类别还是其他条件，也无法确认具体由哪一层生成页面。

该轮在已检查的发送头里，《某某事件》路径出现在发往 `zh.wikipedia.org` 的主文档请求和同站图标请求的 `Referer`。未见它作为明文词条名出现在发往 360 的请求头，也未见该轮触发下文的导航统计。网关仍可看到完整请求路径。HTTP 403 与域名解析失败触发的内置搜索页是两种情况。

[两次主文档](evidence/sites/wiki2-documents.jsonl) · [头部对照](evidence/sites/wiki-headers.json) · [词条名匹配记录](evidence/sites/wiki2-summary.json) · [Google News 响应](evidence/sites/retest-headers.json) · [完整截图一](img/wiki-article.png) · [完整截图二](img/wiki-control.png)

## 分流和屏蔽发生在哪里

```mermaid
flowchart TD
  A[输入网址] --> B[浏览器选择代理和解析路径]
  B --> C[专用 DoH 或系统解析]
  B --> D[系统代理路径]
  C --> E[普通站点地址与公共证书]
  C --> F[学术网关地址]
  F --> G[私有证书终止 TLS]
  F --> H[连接或握手失败]
  G --> I[返回站点内容或站点风控页]
  G --> J[改向平台页面或返回统一拒绝页]
```

1. **通道有资源清单。** [河南大学说明](https://net.henu.edu.cn/info/1046/5498.htm)写明“资源清单由教科网统一配置、动态调整”。[常州工程职业技术学院说明](https://library.czie.edu.cn/2026_11/24_11/content-140652.html?verify=1)写明采用“站点白名单与访问日志留存相结合的管控方式”。导航页获取站点列表时提交 `schoolIdList`。这些材料能说明准入管理方式，无法证明每所学校部署完全一致。未获得专用转发的普通网站仍可能经公开网络打开。
2. **专用解析决定部分连接去向。** 浏览器向 `doh.scholar.work/dns-query` 发送 DNS 请求。首轮该服务的 TLS 连接连续关闭或重置，44 个 DoH 任务均未记录发送头。重启后换到另一服务地址，351 次发送、330 次记录到 200。GitHub 首轮出示 Sectigo 公共证书，复测解析到 `205.164.50.*` 并出示 Scholar 证书。arXiv 在同轮仍使用公共证书。[DoH 建连](evidence/sites/bootstrap.json) · [解析结果](evidence/sites/retest-network.jsonl)
3. **证书覆盖和实际准入要分开看。** 学术站点证书含 849 个不同 DNS 名称，其中有通配符。ChatGPT 和 Perplexity 在范围内，也解析到了学术网关，却在握手阶段失败。此类错误无法证明命中了内容屏蔽规则。部分后台更新仍经系统代理，抓包中还出现过系统明文 DNS 查询，不能假定所有请求只经过专用解析器。[证书名称](evidence/leaf-details.txt) · [代理请求](evidence/deep/target-http.csv) · [明文 DNS](evidence/deep/dns53.csv)
4. **建立 HTTPS 后仍可能改向或拒绝。** YouTube 的 `Location: https://scholar.edu.cn/ytb/` 直接说明了跳转目的地。Google News 与中文维基的统一拒绝页支持通道侧策略这一解释。相反，带 Wikimedia 机器人策略或 Google 异常流量提示的页面，应按站点风控特征单独记录。客户端看不到网关与上游之间的完整会话。

### 出口与“纯净度”

Google 限流页、Wikimedia 错误页及复测成功的英文维基主文档均显示过 **`202.112.212.32`**，归属 AS4538 中国教育和科研计算机网。`205.164.50.*` 是浏览器连接的入口。部分静态资源的 `X-Client-IP` 不同，可能涉及缓存或其他出口，不能用单个资源头推断整站路径。ProxyCheck 给出 `proxy=no`，但在已知代理对照中也给过相同标签。无法给出可靠的通用“纯净分”。

> 学术专线用中国教育网 IP 去查维基百科，最稳定的教学成果，恐怕是让大家先学会 HTTP 429。

同一个英文 `Graph theory` 词条曾返回 `429`，也用同一报告出口拿到 `200`。出口所属国家本身解释不了这种差异。共享请求量、自动化访问、缓存和站点策略都可能影响结果。[早期 429](evidence/wiki-extract.txt) · [复测 200](evidence/sites/retest-headers.json) · [Google 限流](evidence/429-extract.txt) · [信誉查询](evidence/reputation.jsonl)

## 学校、学生和访客标识如何关联

**导航页有独立的访问记录接口。** 在未登录任何个人账号的隔离配置中打开导航页，再刷新一次。以下是页面自动发出的请求，字段只列名称，未展示学校、IP 或标识的实际值。

| 请求 | 可核对的事实 |
|---|---|
| `GET …/school-info-entity/identifyIP` | 返回 `id`、`schoolName`、`ipaddr`、网络类型及地区字段。 |
| `POST …/terminal/save` | 提交 `terminal`、`businessType`、`ipAddr`、`schoolId`。 |
| `POST …/visit-info-clickhouse/trackingRecord` | 两次 `page_view` 均携带 `visitorId`、`schoolId`、`name`、`ipAddress`、`url`、`title`、`userAgent` 等。响应均为 `success=true`，含记录 ID 和相同访客标识。 |

本次比对确认 `name == schoolName`，`schoolId` 与学校识别结果匹配。只能证明导航页把这些信息一起提交。单独测试两个维基词条的轮次没有发现这个接口，不能把导航页记录扩大解释为每个外站的全文访问日志。也未证实平台 `visitorId` 与 360 的 `m` 可以直接互换。[接口字段](evidence/sites/portal-fields.json) · [值的相等性核对](evidence/sites/association.json) · [各轮接口计数](evidence/sites/portal-scope.json)

**实名风险来自多方记录可以结合。** [汕头大学通知](https://stuecc.stu.edu.cn/info/1027/7016.htm)明确“国际学术资源访问账号实行实名制管理”，[河南大学通知](https://net.henu.edu.cn/info/1046/5498.htm)要求校园网实名认证。若学校保有认证、地址分配或 NAT 映射记录，并能与通道日志对应，就可能回溯到具体账号。仅有共享出口 IP 无法识别某名学生。没有取得学校后台、日志保留期限、调阅权限或跨方关联记录。[通知摘录](evidence/sites/stu.json) · [准入要求](evidence/sites/henu.json) · [日志说明](evidence/sites/czie.json)

**政治与合规风险需要看具体行为。** [软件协议](evidence/userprotocol.html)第 2.2 节限制转发、复制或散播特定内容，第 2.3 节另有限制网络行为分析的条款。学校还可能限定用途。一次页面请求、内容传播和违纪认定是三个不同问题。现有材料不足以确认个人被标记或受到处理，也不能承诺浏览行为不会被记录。

## 客户端和上报行为

| 检查项 | 实测证据 |
|---|---|
| 安装包及脚本 | 安装包与官方下载副本 SHA-256 相同，签名主体为北京奇虎科技。[安装后脚本](evidence/postinstall.txt)尝试改写相机、麦克风 TCC 记录，[安装日志](evidence/install.log)两次报告 `unable to open database file`。另一次完全磁盘访问检查被拒。未发现成功静默授权的证据。 |
| 根证书、监听与持久化 | 系统信任检查拒绝 Scholar 链，应用框架却包含相同私有根。[原始抓包](evidence/deep/target.pcapng)中两条 Scholar 握手的叶证书和根均逐字节吻合。可见范围内未发现该包安装系统根、独立监听器、后台守护程序或网络扩展。[复核输出](evidence/validation.txt) · [持久化检查](evidence/persistence.txt) |
| 配置下载 | 应用目录新增 `khtn.dat` 导致严格验签失败。`http://se.360.cn/cc/khtn_23.dat` 响应末尾 984 字节与新增文件一致。未验证应用是否强制校验下载签名。[内容比对](evidence/khtn-hash.txt) |
| 正常导航 | 早期与深度抓包合计 44 次 `dd.browser.360.cn/static/a/861.9455.gif`，带相同 `m` 和站点来源，例如 `Referer: https://arxiv.org/`。只改页内片段也能触发。逐站测试另有 42 次同端点发送并返回 200，不能换算为 42 个独立页面。[前 34 次](evidence/beacons.csv) · [补抓 10 次](evidence/deep/beacons.jsonl) · [本轮记录](evidence/sites/sites-requests.jsonl) |
| 域名解析失败 | 未点击建议，错误页已向 `www.so.com/brw` 发送 `u`，其中含 `/paper/demo?scope=ob-audit-u57#onlylocal`。经参数和 `Referer` 扩散到 5 个主机。带票据的链接、内网域名和文档路径存在外泄风险。[逐字段证据](evidence/deep/selected-error.json) |
| 新标签页 | `cloud.browser.360.cn/site/info` 收到 6 次 HTTP 表单请求，第一条返回“谷歌学术搜索”和图标地址。另 5 条无法由字段长度确认内容。[表单摘要](evidence/deep/siteinfo.csv) · [图标核对](evidence/deep/validation.txt) |
| 启动及长连接 | `qconf.php` 响应后，主进程在首次导航前完成 7 段二进制收发，网络包与 NetLog 哈希一致。另有持续连接在观测窗口内只有保活，窗口之间存在未捕获传输。未确认二进制正文的用途。[触发顺序](evidence/deep/qconf-timing.csv) · [载荷摘要](evidence/deep/browser-binary.csv) |

## 证据与复核

逐站测试使用独立配置、公开网址、浏览器主文档事件及 NetLog。`sites` 是首轮，`retest` 是重启复测，`wiki` 与 `wiki2` 是中文词条对照，`portal` 和 `follow` 核对导航页字段及延迟加载。没有提交学号、密码或真实稿件。直连使用 curl，协议和客户端特征不同，结果仅作参考。没有尝试绕过拒绝页或人机验证。

此前两次授权抓包共 4,785 帧，保留[主进程包](evidence/deep/browser.pcapng)和[网络服务包](evidence/deep/target.pcapng)。过滤范围和抓取窗口有限，未取得内核丢包统计。此次新增站点的结论依据浏览器事件、响应头和实测截图，未另抓网卡包。原始包可用于核对 TLS 握手，HTTPS 内的路径和表单字段来自浏览器内部观察。

[完整对照表](evidence/sites/matrix.csv) · [逐站测试脚本](evidence/sites/visit.mjs) · [脱敏提取](evidence/sites/summarize.py) · [本地现场记录，含敏感信息](evidence/initial-investigation.md) · [SHA-256 清单](evidence/SHA256SUMS)

在项目根目录运行以下命令即可离线复核，无需重新访问测试站点或授予管理员权限。

```sh
shasum -a 256 -c evidence/SHA256SUMS
python3 -B evidence/verify.py
python3 -B evidence/deep/verify_deep.py
python3 -B evidence/sites/matrix.py
```
