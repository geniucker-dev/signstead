# 集成接入

[首页](../README.zh-CN.md) · [English](integrations.md) · 简体中文

## 第一方 OIDC 网站

网站自行控制受保护页面、业务数据和现有会话授权，Signstead 仅负责 OIDC 登录认证。

1. 在 Signstead 控制台的**应用**中，登记网站提供的确切 HTTPS 回调 URL 和同源登录 URL，并确认信任该第一方网站。
2. 保存客户端 ID 和仅显示一次的客户端密钥。
3. 将该网站分配给需要访问的项目成员。
4. 在网站侧配置：
   - 客户端 ID 和仅显示一次的客户端密钥
   - 发现地址：`https://id.example1.com/.well-known/openid-configuration`
   - 流程：授权码流程 + `S256` PKCE
   - 令牌认证方式：`client_secret_basic`（如在控制台注册为 `client_secret_post`，则使用对应方式）
   - 与 Signstead 中登记完全一致的回调地址
5. 从网站的登录端点发起登录。

## New API rc.52

已测试的 New API 版本使用 `client_secret_post`，且不发送 PKCE 质询。

1. 在 Signstead 中为 New API 注册专用的第一方客户端，显式选择 `client_secret_post` 作为令牌认证方式，并为该客户端启用传统 PKCE 例外。
2. 将 New API 的服务器地址设为它的公网 HTTPS 源地址。
3. 在 Signstead 中登记 `https://<new-api-host>/oauth/oidc` 作为确切回调地址、`https://<new-api-host>/login` 作为登录 URL，并在 Signstead 的**应用**中将该应用分配给指定的项目成员。
4. 在 New API 中，先在关闭 OIDC 的状态下保存项目的发现地址和客户端凭据，然后再开启 OIDC 并再次保存。
5. 由获分配的成员从 New API 发起登录测试。

New API 会请求 `openid profile email` 并从 UserInfo 读取邮箱地址。Signstead 会将邀请邮箱标记为 `email_verified: false`；已测试的 New API 版本接受该地址用于首次创建账号，并以 `sub` 作为本地 OIDC 绑定标识。请保持配置的签发方（issuer）稳定；更换提供方或签发方前，先核对现有绑定。

## 预注册 MCP 访问

1. 在项目侧边栏的**可选集成 → MCP 授权**中，注册确切的 HTTPS 资源 URI 以及它实现的权限范围（scope）标识与操作描述，并保存资源 ID 和仅显示一次的自省密钥。
2. 在该资源下注册专用的机密客户端，填写确切的 HTTPS 回调地址和允许的权限范围上限。MCP 客户端使用 `client_secret_basic`。
3. 为每位成员或分组显式授予各项操作的权限。仅设置客户端范围上限和范围定义不会授予访问权限。
4. 配置资源在其自身主机上发布 RFC 9728 受保护资源元数据，声明确切的资源 URI、Signstead 项目签发方和支持的权限范围。
5. 使用项目的 OAuth 授权服务器发现地址、带 `S256` 的授权码流程、在授权和令牌请求中传入确切的 `resource` 参数，并使用 `client_secret_basic` 换取令牌。Signstead 会请成员允许或拒绝连接，并仅签发获批的资源权限范围。
6. 资源在每次处理受保护请求时，使用自己的 HTTP Basic 凭据访问项目的 `/oauth/introspect` 端点，校验签发方、受众、主体、过期时间和当前权限范围，再结合主体检查业务对象权限。资源被停用或授权被撤销时，令牌变为无效；如果自省端点不可用或失败，应返回服务不可用并跳过工具执行。

成员可以在账号页面断开连接，项目管理员也可以在资源的成员连接列表中撤销单个连接。客户端可以使用已注册的凭据在 `/oauth/revoke` 撤销自己的访问令牌；浏览器中的账号连接会保留，直到被主动断开或被新连接替换。

### 离线访问与刷新令牌

在线资源令牌有效期为 5 分钟。如需提供离线访问：

1. 为已注册的客户端启用离线请求，并在请求的操作中附带 `offline_access`。成员可以通过一个默认未勾选的独立选项，批准最多持续 30 天的离线使用。`offline_access` 仅用于请求同意，不会成为资源权限。账号页面会显示该客户端、已获批权限和过期时间，并支持断开连接。
2. 获批的客户端刷新令牌时，必须使用 HTTP Basic 向令牌端点同时发送 `grant_type=refresh_token`、当前刷新令牌以及填为原资源 URI 的 `resource`。如需缩小本次签发的新访问令牌权限，可另外传入可选的 `scope` 参数，值为此前获准的操作权限子集；不能用权限子集替换或省略 `resource`。
3. 每次成功响应后立即替换本地保存的刷新令牌，并将刷新请求串行化。如果服务端已成功但响应丢失，重试旧令牌会撤销该连接；此时需重新发起授权并获取同意。

重放已消耗的刷新令牌会撤销该连接及其访问令牌。刷新令牌家族在首次换取后 30 天过期。关闭离线请求会撤销该客户端的离线连接，同时保留在线连接。

参考规范：[OAuth 刷新](https://www.rfc-editor.org/rfc/rfc6749.html#section-6) · [轮换与重放](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) · [资源指示器](https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2)
