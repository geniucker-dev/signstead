# Signstead 整体产品与系统架构 · v2

Signstead 为自托管网站提供登录，为 MCP 工具提供按用户授权。示例使用私有测试网站和独立 MCP 资源，New API 作为另一项网站接入示例，分别配置客户端。域名均为文档示例，scope、有效期和策略数值为设计示例或初始默认值。

## 1　产品边界与管理权

安装者可以自己认领控制台、创建个人项目、邀请自己成为项目用户，并给自己的业务账号直接授权。一个人即可完成这条路径。也可以为团队创建单独的项目并委派管理。每个项目有独立的用户目录、业务凭据、会话、组、客户端、资源、授权策略、issuer 和签名密钥。业务身份以 (issuer, sub) 标识。跨项目同邮箱属于两个账号，重置、Passkey、禁用或移组只作用于对应账号。项目显示名可改，内部 project_id 永久稳定，已投入使用的 issuer 不可转给其他项目。

| 身份 | 如何获得、可以做什么 |
| --- | --- |
| 安装者 | 主机操作者启动服务，在交互终端执行 bootstrap-token，取得 15 分钟单次认领链接，建立首位实例管理员。仅空库且未认领时开放；认领成功后关闭初始化能力。 |
| 实例管理员 | 独立控制台账号。可以有多人，每人单独登录与留痕。管理实例、创建或停用项目、委派或撤去其他管理员，可管理项目的成员、应用、权限及审计。最后一位有效实例管理员不可撤去，变更在数据库中串行检查。 |
| 项目管理员 | 控制台账号经显式绑定可管理一个或多个指定项目，可邀请成员、管理组和接入、撤权、查看该项目事件。可提交本项目的登录域名申请、查看检查结果。实例管理员掌管实例路由、激活、停用、归档和管理角色委派。 |
| 项目用户 | 在指定项目用密码或 Passkey 登录，仅能使用获分配的应用与资源，自助管理自己的凭据和连接。管理账号需另领该项目成员邀请才能使用业务应用；委派对话框可同时生成独立成员邀请。 |

控制台账号只供管理，控制台不开放业务客户端注册或模拟用户登录。实例管理员有权改变策略，每次操作以本人身份审计。生产使用独立管理主机，例如 admin.example.org，承载控制台、管理 API、认领与恢复。管理端使用本机的 host-only cookie、完整主机名 RP ID 和独立会话类型。项目身份服务按下节定义接受请求。

### 项目登录域名

**首版的地址选择。** 创建草稿时，可选部署者明确预留给项目的子域，也可填用户控制的完整主机名。前者能省去临时项目的选名步骤，二者均给项目一个专属 HTTPS origin。比如个人项目使用 `login.personal.example.org` 时，控制台、私有测试网站、New API 的回调和 MCP 资源的资源地址仍各有自己的用途。已有域下的子域足够，无须另买域名。无可用主机时可先在管理台配置草稿。首个公网项目在 Signstead 一侧只需管理和项目登录两个可用主机名。

| 考虑的方案 | 取舍 |
| --- | --- |
| 每项目一个主登录主机，根 URL 为 issuer（采用） | 项目网站、MCP 客户端和用户共享一个明确的身份入口。每次新增公网项目需落实一个可路由、有证书的主机名。可以预配受控子域。 |
| 另设共享身份主机，以路径区分项目 | 好处是共享主机已开通时新增项目无需 DNS。代价是多一套路径发现规则，以及共享同一 origin 和 Passkey RP ID。草稿和临时测试已能覆盖本次快速建项目的需要。 |
| 共享协议 issuer 加自有登录前台 | 可维持中央 issuer，但登录事务须在两个 origin 之间安全往返；邀请、同意、会话与恢复更复杂。本版只维护一个活动协议与浏览器入口。 |

这是设计选择：首版不提供共享项目路径、协议别名或备用登录域，网址栏里看到的主机就是该项目的主机。DNS CNAME 可让该主机解析到服务入口，浏览器使用的地址、证书名与 issuer 仍取原主机名。

**认领与开通。** 设置域名时只填写项目登录主机。接入详情分列「项目登录地址」「网站回调地址」「MCP 资源 URI」。项目管理员可提出希望使用的主机名，意向本身不占名、不触发配证。实例管理员受理后检查绑定、决定是否接入本实例并负责激活；有 DNS 权限的人配置记录，主机操作者配置 Caddy。个人部署时同一人可以完成各步。控制台给出所需记录、TLS 及站点检查结果、失败原因、重新检查入口，只有激活后才提供可分发的邀请和客户端配置。

1. 规范化域名为小写 IDNA A-label，显示规范名供核对。专属主机输入仅接受完整 DNS 名；排除 IP、通配符、公共后缀、路径、端口和控制台/系统保留名。数据库防止同一主机并发认领。项目提报可覆盖，实例管理员受理待验证的认领后才临时保留主机，初始 TTL 24 小时，过期的未用名可重新申请验证。
2. 自有域申请得到专用于该项目、该主机、限时一次的 DNS TXT 值，例如放在 `_signstead.login.personal.example.org`。核对公开 DNS，变更候选名就作废先前证明。实例操作者亲自管理并明确预配置、分配的主机可凭受信配置和操作者的控制权确认留痕，省去额外 TXT。域来自其他所有者或外部 DNS 委派时，须先验证本次独立 TXT 证明才配置站点。单纯看到 A/CNAME 指到服务器、能签证书或能登录项目，都不足以证明申请获准绑定此域。
3. 运维者给该主机配置精确 Caddy 站点及 DNS 指向。先仅暴露限定的无凭据开通探测；从用户实际访问链路核对 SNI、证书主机名/有效期及一次性预期响应，防止指到另一实例或只收到 CDN 默认页。核验以短超时、小响应、无重定向和有效公信证书为准；宿主机无法经公网回环时，可由受信外部运维端探测并在管理端确认。若实现服务端探测，解析与建连必须限制到核准的公网地址，采用与 CIMD 同级的出站保护。个人版可手动执行公网探测，无需把 DNS 密钥、Caddy 管理接口或公网 URL 抓取器交给应用。所有权和路由/TLS 两项均就绪后，实例管理员显式确认，事务激活并冻结项目的唯一 issuer；重试幂等，失败时保留原配置和诊断。
4. Caddy 仅转发明列主机，应用仅信受控入口。边缘核对允许的请求 authority、SNI 与预期映射，清除客户端自报的转发 host/proto，仅接受配置代理链生成的值。应用从已激活绑定读取项目和外部地址，未知、停用或冲突的 Host 就地拒绝，不能落到第一个项目。项目侧链接、邀请与恢复 URL 均取自冻结配置；回到网站或 ChatGPT 的 redirect_uri 另与该客户端登记值精确匹配。

**域名生命周期。** 控制台展示每项目状态及待处理的外部接入方。本地保留旧名不能阻止域名的新持有人运营它。

| 变更 | 首版行为与影响 |
| --- | --- |
| 改名或取消草稿 | 释放从未启用的候选名、作废挑战，控制台中的项目草稿可继续编辑。激活即冻结项目的主机及 issuer，随后才开放登录、Passkey、发现、邀请和对外交付客户端配置。 |
| 同域短时故障 | 配证失败、换 DNS 商等情形可暂停入口，保留原绑定和目录。原持有人持续控制同一主机，修好 DNS/TLS、核验整条通路并复核状态后，在原项目恢复；issuer、sub、有效的 Passkey 绑定均保持相同。 |
| 暂停、移除或失控 | 实例管理员近期重认证，关闭项目身份/协议入口，吊销其运行态。控制台、用户目录、配置与审计保留。临时暂停仅允许复核后用原域恢复；永久移除则退役、关闭 Caddy 站点并永久保留主机及 issuer 的占用记录。控制台列出待通知的接入方。 |
| 投产后确需不同主机 | 假设 A 是旧主机、B 是新主机。用 B 建新项目，完成域权、TLS、独立密钥、用户与准入的配置。先用独立测试接入验证 B。A 仍受控且安全时可在过渡期正常工作；如目标网站只容一个 OIDC 提供方，安排维护窗口切换其信任。验证 B 后停用并退役 A。丢失 A 的控制权则立即停用并通知外部各方撤旧信任。 |
| 可以退回什么 | 正式切换前可放弃 B，A 及未切换的接入继续使用；RP 已改到 B 时须另行回改其信任并对账 B 期间的账号/数据。在 A 仍属原项目、受持续控制且只被暂停的前提下，可按原项目流程恢复 A。永久退役后不支持复用 A；已吊销会话、邀请和用户同意均不复活。 |

运行态包括浏览器会话、WebAuthn 挑战、邀请与恢复链接、待处理授权事务、code、grant、access/refresh token。停用与吊销在同一事务提交；各签发/兑换事务与停用串行检查项目状态。已交付的 ID token、网站本地会话与业务 API key 由 RP 处置。A 的 cookie 和 Passkey 仅在原主机、原目录与当前有效凭据记录下可用。新项目 B 的用户收到来自可信渠道的新邀请并设置凭据、登记新 Passkey；新项目不复制密码、凭据或既有同意。

接入方在换域前保存回退配置及经核对的主体映射。B 产生新 issuer 和新 sub。网站调整信任与客户端配置，核准精确回调；网站账号和业务数据的所有者或共享关系按经核实的新旧 (iss, sub) 映射迁移，禁止按邮箱自动合并。MCP 资源运营者更新资源文档的 `authorization_servers`、自省端点及新凭证，沿用未变的 MCP 资源 URI。ChatGPT 重新发现、注册或绑定客户端并取得用户同意。退役主机不转发发现、授权、POST、邀请参数或 bearer。若 A 失控，网站、资源端及客户端立即撤旧信任、停止向其发送凭证，轮换可能暴露的长期 secret，处理既有外部会话并核查数据访问记录。

## 2　用户和管理员每天看到什么

- **安装与委派**。从终端认领后设密码、可选绑定 Passkey，建首个个人项目，选定登录地址并完成开通后，在项目总览点「以成员身份加入」，给自己签发一次性成员邀请。管理首页从实例管理员列表和项目切换器进入；受托者只见获委派的项目。管理员邀请同样一次性、过期且可撤；已有管理账号须先重认证再接新绑定。所有管理员失联时主机 CLI 定向恢复，留下审计。
- **配置准入**。Applications 分开登记两个网站和 ChatGPT 客户端，Resources 登记 MCP 资源的确切 URI、scope 及资源自省凭据。初始准入为空。管理员分别决定各个网站、工具和数据的准入。网站和资源都可按成员或组授权，无隐含权限。网站详情给精确回调、RP 登录起点、issuer、发现地址、Client ID 和只展示一次的 secret；资源详情给 protected metadata 模板、scope、客户端绑定和自省凭据。成员详情逐项展示直接或组授权的来源，以及移除后的有效权限。
- **邀请与恢复**。管理员输入一个或多行邮箱，选可选的初始组和有效期（默认 7 天），每个邮箱生成独立单次链接私发。GET 只预览项目和收件邮箱，POST 接受；重发使旧链接失效。服务端核验项目、邀请状态、目标组、有效期，在同一事务创建或确认成员、入组并消耗链接。项目内已有该邮箱须用原账号重认证后接受。可设显示名与 preferred_username；需要用户名的接入给出项目内唯一稳定建议值，由用户确认。复制链接不能证明邮箱收件权，无独立验证时 email_verified=false，按 scope 披露；若目标确需 true，再接实际邮件验证。首版无 SMTP 也能用。忘记密码可由有权管理员线下核实后生成短效单次恢复链接（默认 30 分钟）。普通重置与失窃恢复区分：重置后撤销该账号既有会话/令牌，疑似失窃时另行使遗失 Passkey 失效并重设可用凭据。操作页面显示影响。
- **登录与 Passkey**。受邀者设密码后可立即登记 Passkey，也可跳过。项目登录同时提供一键 Passkey、邮箱优先和密码，支持密码管理器与粘贴。每项目 RP ID 取当前登录域完整主机名，expected origin 为其精确 HTTPS origin；管理端独立。注册时 user.name 用本项目邮箱、displayName 用显示名；每账号一个不复用的 userHandle，多枚凭据共用它。邮箱优先仅用该项目账号的 allowCredentials，控制账号枚举；免输入时服务端校验 credential、userHandle、当前项目、origin、RP ID、UV 和一次性 challenge。同项目有多个账号时可重选账号或用密码。新增/重命名/删除自己多枚 Passkey、改密码、轮换客户端密钥、提拔实例管理员要求近期认证（建议 10 分钟）。保留可用登录方式。[WebAuthn RP ID 与凭据范围](https://www.w3.org/TR/webauthn-3/#relying-party-identifier)
- **业务与同意**。网站从 RP 自己的登录入口启动，可复用当前项目的 SSO 会话，获分配的第一方网站可按管理员明示的信任设置跳过资料同意。账号中心列出可启动的网站、安全与会话、Connected apps。MCP 首次连接及扩权要显示项目、用户、客户端身份与来源、资源 URI、具体动作和同意/拒绝按钮。拒绝或无权限时可切换账号或联系项目管理员，不消耗成功 grant。用户和管理员都可撤指定连接。
- **界面实现**。控制台以 Authgear 的项目切换、左侧导航、表格/详情页为参照；普通用户流程借鉴 Pocket ID 的简短邀请及 Passkey 引导。项目导航为 Overview、Members & Invites、Groups、Applications、Resources、Grants & Audit、Settings（含登录域名）；全局入口有 Projects、Administrators、实例事件。白底、浅灰画布、单一主操作色；移动端用单列表单，可用键盘完整操作，错误在字段旁并由读屏播报。自行实现 Bun + Vite + React/TypeScript、Radix 交互组件与共享样式/i18n；独立打包 console 与 auth/account，从同一 Rust 镜像提供静态资源。避免引入与本产品数据模型无关的前端依赖。默认英文、完整简体中文，尊重显式语言选择及支持的 ui_locales；不展示套餐，管理员静态注册应用默认不限数量。[Authgear](https://docs.authgear.com/get-started/5-minute-guide) · [Pocket ID](https://pocket-id.org/docs/setup/user-management)

## 3　持久化模型与判定时机

PostgreSQL 为唯一持久状态来源。以下为逻辑 schema。所有项目对象带 project_id，作为引用目标的表有 UNIQUE(project_id,id)，子表用复合外键；请求的项目上下文由已核准的主机绑定确定，再与会话、客户端、资源凭证的项目及当前状态交叉核对。普通用户 API 不接受传来的 project_id 作为已获授权的证明。

| 表组 | 键、关联与约束 |
| --- | --- |
| 控制面 | console_users 单目录邮箱唯一；console_passkeys、console_sessions、console_invites 引用管理账号；instance_admin 标记与 project_admins(console_user_id,project_id) 绑定。管理邀请的目标项目用关联表；实例与项目权限在每次管理请求核验。 |
| 项目目录 | projects 保存 id、frozen_slug、name、state 和主域绑定引用，slug 唯一并留墓碑。canonical_issuer 取首次激活绑定的固定 HTTPS 根地址，永久冻结；草稿无活动 issuer。project_users 有 UUID、sub、user_handle、email、email_verified、normalized_email、preferred_username、password_hash、status；项目内邮箱唯一。groups、group_members 只连本项目对象；组不嵌套。 |
| 域名与激活 | 项目状态为 draft、active、suspended、retired。项目提报存为可编辑的非独占意向。project_domains 保存 project_id、规范 host、状态、所有权核验方式、挑战摘要/有效期、路由探测标记、验证/激活/退役时间及操作者。待验、活动、暂停和退役名均受全局 host 唯一约束；待验到期或取消释放，首次启用的域永久归原项目。每项目最多一条待验认领及一个首次激活的主机；激活时事务检查控制台保留名、两项证明和项目状态并记录事件。仅活动项目与活动绑定组合能签发。 |
| 凭据与邀请 | user_passkeys 多对一用户，持久化 rp_id 与注册 origin，(rp_id,credential_id) 唯一，保存库所需公钥/计数/备份状态、名称、上次使用时间。sessions 含会话摘要、认证时间、空闲与绝对到期；webauthn_challenges 有用途、RP ID、精确 origin、账号/项目上下文、短 TTL、一次消费状态。invites、invite_groups、recovery_tokens 保留摘要、归属、过期、消费或撤销时间。 |
| 客户端与业务权限 | oauth_clients 含规范标识、registration_kind（static/cimd/dcr）、用途、grant types、认证方法、PKCE/同意策略、状态；client_redirects 精确 URI，client_secrets 可有重叠有效期。resources 以 (project_id, resource_uri) 唯一，token_format 首版固定 opaque，resource_scopes 及 resource_credentials 独立。client_resource_scopes 引用本项目两端及真实 scope。网站准入分 client_user_grants/client_group_grants；资源权限分 resource_user_scopes/resource_group_scopes，通过外键约束用户/组/资源/scope。动态注册仅在实测需要时实现，仍受同一绑定。 |
| 运行状态 | 签发和消费复核当前项目、域名绑定与运行态；一次性 authorization_codes 绑定用户、客户端、精确回调、会话、PKCE、resource、scope、nonce、授权记录；oauth_grants 记录主体、client、resource/网站、同意范围与撤销时间。access_tokens 保存摘要、用途、grant、audience 与实际 scopes；refresh_families/refresh_tokens 保存摘要、前驱关系、期限和吊销状态。resource 自省和网站 UserInfo 两种用途分开。 |
| 密钥和事件 | signing_keys 按项目存 kid、alg、加密私钥、公钥、KEK 版本及状态。audit_events 记录实例/项目、操作者、动作、目标、时间、结果、correlation ID；认证、邀请恢复、凭据、组及权限、客户端/资源、签发撤销、域名申请/验证/启停、密钥与运维事件可检索；定义访问范围、保留期和脱敏导出。事件引用以历史快照保留，不能用作授权外键。 |

网站登录需项目、账号、客户端均启用，且用户或其任一组拥有该网站准入。MCP 同时要求获准的 client/resource 绑定、项目、客户端、资源与用户均启用。可授权的资源 scope 为「直接与各组资源权限的并集 ∩ client-resource 上限 ∩ resource 定义」。已发 token 还须受其签发范围与有效同意约束。授权、换码、刷新、UserInfo、自省都复核当前规则与相应绑定；扩权不能靠刷新取得。项目内组被移除但仍有直接授权，剩余权限继续有效；关联对象全部失效即拒绝。

资源服务器按实际开放的工具划分 scope。以下用 sample.read 与 sample.write 演示有读写工具时的策略：首次连接只请求获批的最小读范围，写工具缺权另发 insufficient_scope。实际工具、权限名称及可见对象在接入时映射。默认过量请求明确拒绝；若 M0 证明指定 ChatGPT 入口总申请全量 scope 并因此阻断只读用户，可为**此资源**启用受控缩减：已知请求与有效权限非空的交集在同意页逐项标明，token 响应显式返回实际 scope，客户端仍只能执行获授工具；未知 scope 或无可授业务权限直接拒绝。身份 scope（openid/profile/email）单独按 client 策略与同意处理，不能用其凑非空资源权限。写操作在资源端逐次验证。 [MCP scope 策略](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) · [OAuth token 响应](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1)

## 4　协议与三方接入合同

**发现与路由**。以个人项目选择专属登录域 `https://login.personal.example.org` 为例，以下 `I` 表示这个已保存的 issuer 字符串（无尾斜杠），`Admin` 表示控制台 `https://admin.example.org`。私有测试网站 的登录起点及 redirect_uri 在网站一侧。若 MCP 资源为 `https://tools.example.net/mcp`，该完整 URI 是资源标识及令牌受众，在它自己的主机发布资源发现。AS 发现、ID token、RFC 9207 授权响应 iss 及有效资源 token 自省结果中的 iss 均与 `I` 逐字一致。公开 metadata/JWKS 可跨域无凭据读取并有限缓存，私人响应 no-store，账户与授权接口不开放宽泛凭据 CORS。[OIDC Discovery §4.3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation) · [RFC 8414 §3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3) · [MCP AS 发现](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)

| Host / 路由 | 责任 |
| --- | --- |
| `I/.well-known/oauth-authorization-server` | OAuth AS metadata，声明实际启用的认证方法、grant、S256 与 RFC 9207。 |
| `I/.well-known/openid-configuration` | OIDC metadata，列同一 issuer 及项目的 JWKS、授权、换码、UserInfo 地址。 |
| `I/oauth/` 下的 `authorize`、`token`、`userinfo`、`jwks`、`revoke`、`introspect` | 浏览器授权、后端换码/刷新、资料、项目公钥、RFC 7009 撤销、RFC 7662 自省。仅实际启用 DCR 时提供并公告 `register`。 |
| `I/login`、`I/invite`、`I/consent`、`I/account`、`I/logout`、`I/recover` | 托管页面及同源表单/API；本项目 SSO 登出与第三方会话独立。 |
| 待验项目主机的 `/.well-known/signstead-domain-verify` | 只供开通探测，返回该次预期路由标记，无用户资料、不缓存。其余项目路径在激活前拒绝。 |
| `Admin/console`、`Admin/api/console`、管理认领/恢复 | 控制台、管理 API 与受控操作。管理主机与项目主机分派不同处理器。 |
| `https://tools.example.net/mcp` 及同主机 `/.well-known/oauth-protected-resource/mcp` | MCP 端点发布 Bearer 挑战与资源 metadata；`authorization_servers` 引用 `I`。工具调用和对象权限由资源服务器处理。 |

**授权服务器通用行为**。仅声明实现的授权码 flow，redirect_uri 精确匹配；无效回调本地显示错误。state 由客户端发起并绑定浏览器事务；服务端原样回送，回跳成功和错误均回送与 issuer 完全相同的 iss（RFC 9207）。授权码单次约 90 秒，绑定 project/client/redirect、S256、resource、获授范围，机密客户端按已登记的 token_endpoint_auth_method 验证。网站签发 RS256 ID token（iss、永不复用的 sub、aud=该网站 client_id、iat、exp、如请求则 nonce）及仅可用于 UserInfo 的不透明 access token。资料按已授 scope 输出。校验 OIDC 客户端和协议用例以实际支持的 profile 为准。 [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html) · [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) · [OAuth 安全实践](https://www.rfc-editor.org/rfc/rfc9700.html)

**New API**。建专属机密客户端并显式分配获准账号或组。New API 设置正确公开 Site/Server Address，复制后台的 Redirect URL；上游 OIDC 源码用 /oauth/oidc，并向 token 端点以表单 client_secret_post 换码，随后以 Bearer 请求 UserInfo。另有 /api/oauth/oidc 属于其自身接口。配置 well-known 或该版支持的端点配置，提供 openid/profile/email 与 sub、name、preferred_username、email；未核验邮箱保持 false。已查代码没有发送 code_verifier；以目标实例重新核对，若确需兼容，只对这个机密客户端开放不发 challenge 的例外。请求一旦带 challenge，兑换必须验证；公共客户端、MCP、自建网站一律 S256。固定版本记录首次建号、再登入、同邮箱已存在时的人工绑定/拒绝、本地注册开关、Scope/claims 读取，不能以 email 自动合并；如目标行为不安全，调整 RP 配置或版本后再验收。 [New API 设置](https://docs.newapi.ai/en/docs/guide/feature-guide/system-settings/settings-auth) · [已核对的上游实现](https://github.com/QuantumNous/new-api/blob/128089fa7ddf41b575206a0feb28940d33793833/oauth/oidc.go)

**私有测试网站**。在项目中登记独立机密客户端、精确回调、获准账号或组及 RP 登录起点。网站采用成熟 OIDC RP 库处理 state、nonce、PKCE、JWKS 验签、iss/aud/exp 及 UserInfo.sub 核对，将 (iss,sub) 对应到本地用户，用独立服务端会话 cookie。门户启动应用应进入 RP 的登录起点。网站自己的角色、对象权限、退出及已登录会话的时限由网站控制。两网站以后重新登录/刷新会受移组和禁用影响；既有 RP cookie、New API 的业务 API key 须由 RP 自己过期或撤销。若需指定分钟内强制下线，明确目标并接短会话重验或 RP 撤销，不把 IdP 注销当作已实现的联动。

**MCP 客户端与资源服务器**。客户端作为 OAuth 客户端，工具服务作为 HTTP 资源服务器，Signstead 在个人项目主地址上承担授权服务器职责。受保护请求缺有效凭证返回 401 Bearer，带 resource_metadata；资源服务器在规范位置（如 /.well-known/oauth-protected-resource/mcp）发布 RFC 9728 文档，resource 精确等于配置的规范 MCP URI（含必要的路径），authorization_servers 含项目 issuer，挑战声明本操作的最小 scope；资源文档描述实际支持范围。ChatGPT 读取 AS metadata，以授权码 + PKCE S256，并在授权和换码携带 RFC 8707 resource。AS 只给已登记 URI 签发，将其作为 token 记录的唯一业务 audience；refresh 绑定相同资源，禁止换到另一受众。MCP 流程中若 client 请求 openid，按实际允许/同意的 OIDC 身份范围发 ID token 给 client；它不得用于调用工具。OpenAI 说明其客户端可能自动请求共同发现文档里公布的 OIDC scopes。实测必须覆盖附加 scopes 与 scope 缩减；若工作区另要求经 UserInfo 的已验证邮箱域控制，应单独设计并验收对应邮箱验证和令牌路径，首版的资源 token 不能直接访问 UserInfo。 [MCP 授权规范](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) · [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) · [OpenAI 认证说明](https://developers.openai.com/plugins/build/auth)

**注册决策在 M0 实测**。协议顺序是有预注册信息先用，随后 CIMD，再到兼容 DCR。OpenAI 文档说明可用 predefined、CIMD、DCR；自动识别时优先支持 CIMD，同时提供 DCR 的 builder 可以选择。授权服务器是否按 RFC 9207 公告和回送 iss、连接的创建时间/回调模式会影响稳定或 callback-ID 专属 URI；只复制目标连接管理页的精确回调。注册只产生客户端身份，不产生用户同意、资源绑定或组权限。 [MCP 注册](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) · [OpenAI 注册及回调](https://developers.openai.com/plugins/build/auth)

1. 目标入口允许填预注册 ID/secret 时，以此打通专属客户端、精确回调与绑定；发现文档无 CIMD 标志和 registration_endpoint。
2. 若需 CIMD，仅按管理员预先登记的该连接官方 HTTPS 元数据 URL 解析 URL 型 client_id，记录 kind 和缓存。验证下载与连接目的地（拒本地/保留地址，防重绑定）、TLS、无跳转、短超时/大小限制（初值 3 秒/16 KiB）；JSON client_id 必须与 URL 相等，回调须匹配文档及本地批准值，token 认证方法是双方支持且本地允许的交集。仅在实现及启用后声明 client_id_metadata_document_supported。M0 记录目标选择 none + PKCE 或 private_key_jwt；若需要后者，实现断言验签、aud/iss/sub、有效期与 jti 防重放，JWKS 取用同受控规则。
3. DCR 在 2026-07-28 MCP 中已标记为兼容旧实现。仅当目标入口实证要求才做：默认关闭、按项目允用，严格限制注册参数、精确预核的回调集合、允许的方法和范围，并限流、审计、维护可用的连接凭据。无授权记录本身不足以自动删除仍使用中的已注册客户端。人为解除连接或核实为孤儿后清理。任何切换都用相同准入模型、重新执行真实工具调用测试。

**资源执行与撤销**。资源服务器在受保护操作逐请求用专属机密凭证经 TLS 自省，不缓存成功结果。Signstead 仅对该资源自身的有效 token 返回 active 及 iss/aud/sub/scope/exp/client_id，返回权限受当前策略及原同意约束；已全失权、错误受众、网站 UserInfo token、ID token 都按无效处理。反方向，UserInfo 对 MCP token 返回 401。资源服务器在实际执行前验证以上字段，按工具检查必要 scope，并以 (iss,sub) 检查数据集/对象所有者或业务共享；工具列表过滤可改善体验，执行入口必须独立执行校验。不得把用户 bearer 透传到上游。无效凭证 401，合法凭证缺工具 scope 时 403 + insufficient_scope；对对象拒绝用业务拒绝，不能靠扩大 scope 绕过。自省超时或 5xx 返回 503，不携带 invalid_token 挑战，也不执行工具。OpenAI 工具级授权 UI 按文档声明 securitySchemes，并在适用的工具错误返回 _meta["mcp/www_authenticate"]（含 error/error_description 等），与 HTTP 层和资源元数据一致。撤连接使对应 token 与 refresh 失效；撤销事务提交后，下一次开始的自省即反映变更。已在执行的调用、已读出的数据及 RP 本地会话有各自生命周期。 [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) · [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html) · [OpenAI 工具认证](https://developers.openai.com/plugins/build/auth)

## 5　实现、生命周期与运维

**自研 Rust 模块化单体**。一个二进制支持 serve 与管理 CLI，PostgreSQL 支持事务和复合外键。HTTP（Axum/Tower/Tokio）→ 应用服务（控制台/目录/认证、OAuth/OIDC、策略、审计）→ SQLx repository；策略服务同时供管理预览、签发与自省调用，依赖有类型的 ProjectId/ConsoleUserId/ProjectUserId。密码、JOSE、WebAuthn 用成熟库，WebAuthn 由 webauthn-rs 管理验证状态；协议编排、持久化、准入和运维由本项目维护。后台 Tokio 清理过期短时记录，在重放检测和审计期限过后再清旧摘要。单实例前置内存限速辅以持久化的一次性与锁定状态，分对象限制认证、邀请恢复、WebAuthn、token 和条件注册端点。数据库不可用则停止签发或授权，/healthz 看进程，/readyz 看库、schema 和必要密钥。无独立 Redis、微服务或 Bun 生产运行时。

**会话和凭据**。密码采用带盐 Argon2id，部署时按内存与并发调参；随机 session/code/token、客户端及资源 secret 用强随机数，明文只交付一次，库存摘要。会话 cookie 用 `__Host-` 前缀、Secure、HttpOnly、SameSite=Lax、Path=/，无 Domain 属性。管理和项目分别命名，服务端再验会话类型、项目及当前绑定。同一父域的 HTTPS 子域可属于 same-site，SameSite=Lax 不能隔离其间的跨 origin 请求。托管页面及其会话 API 写入须使用 CSRF token 并精确核对相应主机的 Origin，统一托管页面不运行租户脚本；公开协议端点按协议使用客户端认证与事务校验。会话建议控制台空闲 12 小时/最长 7 天，业务空闲 7 天/最长 30 天。密码恢复或禁用可踢出该主体。单次挑战 5 分钟、code 90 秒、AT/ID token 初始 5 分钟。MCP 如需离线延续，客户端与同意显式授权后发绑定 grant 的 refresh 族（绝对 30 天）。刷新锁行、消费、复核、原子签发；已用 token 重放 revoke family，M0/M4 实测并发和网络重试，默认无静默宽限。并行刷新确有问题时再联调经认证的幂等策略。登录、注销、单台设备退出、撤某连接、禁用账号分为不同操作，界面告知影响。

**签名与备份**。每项目独立 RS256 key，版本化 KEK 封装私钥，KEK 作为只读 secret 挂载且独立离线保管。JWKS 先发布 next 公钥，跨过公告缓存期后启签，旧公钥留至最后一个旧 token 过期加时钟偏差；紧急撤钥协调 RP 刷新缓存并更换信任。客户端/自省 secret 轮换允许短期双摘要。批准 CLI 包括 serve、migrate、bootstrap-token、recovery reset-console、recovery revoke-runtime、key rotate 与 key rewrap；长效密钥和链接不得进入镜像、日志、浏览器 referrer 或跟踪系统。认领/邀请/回调页面无第三方脚本、不缓存，日志剔除查询参数及敏感路径。

**部署与恢复**。在部署目录存放 compose.yaml、配置、只读 secrets、PostgreSQL 数据卷与受限备份目录。Bun 构建两份 UI、Cargo 构建发布二进制、运行容器非 root。固定镜像版本，应用只发布至宿主机 loopback，数据库仅 Compose 内网。从空库安装。

**DNS 与 TLS。** 宿主机 Caddy 增加精确命名的站点，一条管理路由加上实际使用的登录主机，同一服务拆 admin 和 auth 两个监听面，通过 Compose 分别发布到宿主机的两个 loopback 端口。控制台站点只转 admin，项目站点只转 auth，每个处理器再核对主机及路由；健康和运维接口只走内部通道。按需 TLS 与动态 Caddy 控制面待项目规模有明确需要再考虑。用户已有域可配 A/AAAA 至入口或在 DNS 服务支持处使用 CNAME。DNS 服务商自行选择。直连 Caddy 时以公开可信的主机证书服务，可使用满足网络条件的 ACME HTTP-01/TLS-ALPN-01，也可按部署条件选择 DNS-01。已有 Cloudflare 代理可继续使用；逐主机核对边缘证书覆盖、正确的回源 Host/SNI 和匹配的源站证书，采用 Full (strict)。源站可用有效公开证书或匹配的 Cloudflare Origin CA 证书；经代理的 ACME 首签与续期需实测其验证通路，例如边缘强制 HTTP 转 HTTPS、源站尚无有效证书时，HTTP-01 可能在回源阶段失败。按条件选用 Origin CA、宿主机持有最小权限凭证的 DNS-01，或在边缘转向规则中为 HTTP-01 挑战保留可达的 80 端口通路。仅受代理信任的 Origin CA 证书不能直接用于普通浏览器直连。无需通配符证书、CF for SaaS、集中托管客户 DNS 或任意主机按需签证。动态/敏感响应禁缓存，发现、JWKS、token、自省端点及其客户端实际路径应通畅、无交互挑战；混合直连与 Cloudflare 时，只对来自已核准的 Cloudflare 代理网段的请求采信其客户端 IP 头，直连客户端自带的转发头不作为审计或限速依据；另测 MCP 流式连接。运维者记录解析、证书续期和最近成功检查时间。[Caddy 自动 HTTPS](https://caddyserver.com/docs/automatic-https) · [Cloudflare Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)

每日加密 pg_dump，分别备份 Compose、配置、Caddy、DNS 及使用中的 CDN 路由参数、独立保存 KEK/版本，异机保留并定期做隔离还原。升级前维护窗口或设写入屏障，备份并验证，再用同版本镜像串行加锁迁移、切换镜像、检查 ready/发现/验签/自省。仅 schema 兼容时单独回退镜像；否则配套回档，记录备份点与数据损失窗口。恢复时先隔离公网、验证解密和历史签名材料，作废恢复点中的会话、挑战、code、邀请、恢复链接、grant、AT/RT 等易复活状态；由主机操作者对账备份后人员/角色、权限、Passkey、密码变更、禁用及长效密钥撤换，无法核实的凭据或账号先锁定/重设，逐个复核现有域名控制权、最新绑定/退役记录、路由和证书，防止旧备份复活已释放的地址；与 RP 运维者处理外部会话后再开放。备份策略用恢复演练验证。

## 6　实施顺序与真实放行条件

| 阶段 | 开发切片 | 可验证交付 |
| --- | --- | --- |
| M0 确定接入合同 | 确定可控的测试主机、两站版本与地址、RP 库、MCP SDK 及目标工作区入口。在隔离环境探测 DNS/TLS、真实回调、认证方式、发现、scope、SDK 自省及 refresh/并发行为。 | 记录日期、版本、脱敏请求、观察和未知项。按目标入口确定一个 ChatGPT 注册路径；权限或环境暂缺时明确列为 M4 待验。 |
| M1/M2 身份、域名与管理 | 空库认领 → 一人建立个人项目 → 激活登录域 → 邀请自己的业务账号 → 直接授权、登录。另做管理员委派、组授权与成员门户。 | PostgreSQL 验并发认领、邀请和最后管理员。用临时第二项目、两个主机和同一邮箱验目录、cookie、Passkey、授权码、签名、授权和审计隔离。Playwright 跑完整流程；Chromium 虚拟认证器与至少一台真设备覆盖多枚、错选、重新登记；检查英文、简中、键盘、移动视口。 |
| 域名专项（M1/M2，M5 复验） | 真正不同的 FQDN，一组用实例受控子域，一组模拟外部所有者；在本地/CI 用测试 DNS 与受信测试 CA 验证，不依赖第二个真实组织。 | 验重复认领、错误/过期 TXT、错误探测响应、错证书/未知 Host、错面路由、域未激活及退役均不发凭据。演练草稿改域、同域暂停修复、不同域新建项目并行重接入、取消迁移和旧域退役。验并发刷新与停用、旧链接/cookie/code/grant/AT/RT 作废、不同项目主体与 RP ID、外部主体重绑、墓碑阻止新认领。 |
| M3 两个网站 | OIDC、项目文档和密钥、UserInfo、静态客户端；标准测试 RP 与适用 OIDC conformance 用例。 | **New API**：目标版本从其登录页发起，已分配用户首登和再登同一账号；未分配、临时项目同邮箱、已有同邮箱冲突各按预期处理；撤组后阻新登录，记录既有 cookie/API key 效果。**私有测试网站**：从真实站点发起，用密码或 Passkey 后回站；验证 (iss,sub)、state/nonce、issuer/audience/签名/期限、拒绝流程、移组和本地会话退出/重建。 |
| M4 MCP | 打通资源元数据、注册选项、用户同意、scope 与对象权限、在线自省、refresh、撤销；先用 mock/Inspector，再用真实 ChatGPT 工作区。 | **MCP 接入测试**：留证实际发现/注册/回调，首次拒绝和同意、测试成员调用已获准的工具，验证实际对象范围；用可控测试账号及测试数据覆盖只读、拒写和经同意扩权、跨用户对象拒绝、错误受众拒绝、刷新/并发、撤组和撤连接后旧 token 的下一请求失败、自省故障 503、恢复与重新连接。记录实际用户界面表现与提交撤销至下一次请求的时间。 |
| M5 生产演练 | Compose 从空库安装。演练域名开通、故障、停用与修复，密钥/secret 轮换、备份还原、升级和管理员失联恢复。 | 在实际选用的 DNS/TLS/Caddy 链路上完成两网站与 MCP 回归，若启用 CDN 则从边缘验证。记录版本、日期、项目、精确回调、脱敏 correlation ID、预期与实测差异。Bun 工具链、Playwright E2E、英文 Conventional Commits。 |

部署前需要用户确定控制台与个人项目的长期主机、实际可操作的 DNS/TLS 链路、两网站的目标实例与测试权限、目标 ChatGPT 入口，以及愿意授权的成员、网站、工具、数据与 RP 本地会话时限。各网站独立配置客户端与授权。需要隔离业务目录或策略时，可创建另一个项目。公开注册、匿名多人邀请、任意 URL 客户端注册、SAML/SCIM、上游登录、可编程策略、跨站强制登出、离线 JWT 资源令牌和多副本待具体需求再设计。静态应用默认无数量配额。

本稿是产品与实施设计。所列规范、上游实现及厂商文档用于确定接口，未在目标 New API/私有测试网站、ChatGPT 工作区、真实设备或实际 DNS/CDN/Caddy 链路完成测试；后续记录将区分规范要求、自动化结果和真实目标实测。
