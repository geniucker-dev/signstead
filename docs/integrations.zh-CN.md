# 应用与服务接入

[首页](../README.zh-CN.md) · [English](integrations.md) · 简体中文

## 第一方 OIDC 网站

1. 在项目后台选择 **应用 → 添加应用 → 网页应用**，登记回调地址。可另外填写 HTTPS 入口地址，让成员从门户打开网站。
2. 把 Client ID 和仅展示一次的 Client Secret 保存到网站服务端配置。
3. 把应用分配给要使用它的成员或用户组，按下表配置网站的 OIDC 库。
4. 从网站发起登录。用已分配账号测试登录，并确认网站的受保护页面及数据接口会拦截未登录请求。

| 参数 | 配置 |
| --- | --- |
| Issuer | `https://id.example1.com` |
| 发现地址 | `https://id.example1.com/.well-known/openid-configuration` |
| 授权类型与 PKCE | `authorization_code`，使用 `S256` |
| 令牌端点认证 | 默认 `client_secret_basic`，也可在登记时选择 `client_secret_post` |
| 回调地址 | 可登记 1–32 条不同的 HTTPS URI，按原文精确匹配，区分大小写及查询参数转义。不得含片段、用户信息、通配符或 OAuth 响应参数。 |
| OIDC 范围 | 请求 `openid`，按需加上 `profile` 或 `email`。 |
| 界面语言 | `ui_locales` 可传入以空格分隔的语言列表，如 `zh-Hans en-GB`。优先采用成员主动选择的语言，其次按请求列表、浏览器偏好匹配，最后回退到英文。 |

由 OIDC 库校验 state、nonce、签发方、受众、有效期和 JWKS 签名。调用 UserInfo 后，核对其中的 `sub` 与 ID Token 一致。用 `(issuer, sub)` 映射本地账号。网站自行保护页面和数据，并管理本地会话。

需要成员确认资料范围时，可启用授权确认。Signstead 按成员、客户端和已同意的范围保存记录。传入 `prompt=consent` 可再次询问。静默请求用 `prompt=none`，缺少同意时返回 `consent_required`。成员可在授权连接中撤销已保存的同意。

## 原生与命令行应用

原生 OIDC 应用选择**原生应用 / CLI**。资源调用方可在 **MCP / API 客户端**中选择公开客户端。用系统浏览器发起授权码流程，必须启用 `S256` PKCE。令牌端点认证方式为 `none`，换码和撤销请求均须提供 `client_id`。

可以登记精确的 HTTPS 回调，也可以用 HTTP 环回 IP 字面量，例如 `http://127.0.0.1/callback` 或 `http://[::1]/callback`。用 IP 字面量替代 `localhost`。发起授权时允许使用系统分配的临时端口，IP、路径和查询部分须与登记一致。换码时原样传回实际回调 URI，包括该端口。[RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)

## New API rc.52

1. 在 Signstead 单独登记一个网页应用。在高级设置里选择 `client_secret_post`，并为这个客户端启用传统无 PKCE 兼容例外。
2. 在 New API 中把服务器地址设为实际对外使用的 HTTPS 源站地址。
3. 在 Signstead 登记回调地址 `https://<new-api-host>/oauth/oidc`，并把应用分配给所需成员。
4. 先关闭 New API 的 OIDC 开关，填写并保存发现地址和客户端凭据。再打开 OIDC 并保存一次。
5. 测试首次登录和再次登录，并确认 New API 如何处理已有同邮箱的本地账号。

New API rc.52 从 UserInfo 读取邮箱。Signstead 对邀请登记的邮箱返回 `email_verified: false`。用稳定的 `(issuer, sub)` 标识身份，更换签发方前核对已有绑定。已有的同邮箱账号应在独立核实身份后再绑定。

## MCP 与受保护的 API

1. 在 **API 资源**登记服务的精确 HTTPS URI 和实际支持的权限范围，保存资源 ID 及仅展示一次的自省密钥。
2. 在**应用**中登记 **MCP / API 客户端**和回调地址。选择目标资源，为客户端设置可申请的范围上限。机密客户端按登记方式认证，公开客户端用 `none`。
3. 在资源卡片上给成员或用户组授予具体操作权限。最终可用范围取客户端上限、成员权限和成员同意的交集。
4. 由资源服务发布保护资源元数据。例如 `https://api.example.org/mcp` 对应 `https://api.example.org/.well-known/oauth-protected-resource/mcp`。填写精确的 `resource`、包含项目 Issuer 的 `authorization_servers` 和 `scopes_supported`。未认证请求的 Bearer 挑战应包含元数据地址。[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)
5. 客户端通过项目的 `/.well-known/oauth-authorization-server` 发现端点，使用授权码流程和 `S256` PKCE。在授权和换码中都传入精确的 `resource`，申请所需操作范围。成员确认后，Signstead 签发不透明访问令牌。[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)
6. 资源端每次处理受保护请求前，经 HTTPS 调用项目的 `/oauth/introspect`，用资源 ID 和自省密钥做 HTTP Basic 认证。要求 `active: true`，校验 `iss`、`aud`、`sub`、`scope` 和 `exp`。在执行前用 `(iss, sub)` 再核对目标对象的业务权限。[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)

| 自省或权限结果 | 资源端处理 |
| --- | --- |
| 缺少有效凭据 | 返回 `401` 和 Bearer 挑战。 |
| 有效令牌缺少操作范围 | 返回 `403` 和 `insufficient_scope`。 |
| 自省超时、失败或响应无法校验 | 返回 `503`，拒绝执行工具。下一次请求重新自省。 |

成员可在门户解除连接，项目管理员可在资源卡片上撤销指定成员的连接。

### 离线访问与刷新令牌轮换

在线访问令牌有效期为 5 分钟。需要离线访问时，为客户端在指定资源上打开离线访问，并在授权请求中随操作范围一起传入 `offline_access`。成员须单独勾选同意，有效期最多 30 天。

刷新请求发到令牌端点，沿用客户端登记时的认证方式。

| 表单字段 | 取值 |
| --- | --- |
| `grant_type` | `refresh_token` |
| `refresh_token` | 当前刷新令牌 |
| `resource` | 原请求中的精确资源 URI |
| `client_id` | 公开客户端必填 |
| `scope` | 可选，填写原同意范围的子集以缩小权限 |

刷新应串行执行，每次成功后立即替换旧令牌。已消费的令牌再次提交会吊销整个连接及其访问令牌，即使上次响应因网络故障丢失也是如此。发生重放后须重新授权。刷新令牌家族从首次换码起最多存续 30 天。
