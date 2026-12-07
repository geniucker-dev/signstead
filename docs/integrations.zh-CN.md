# 应用与服务接入

[首页](../README.zh-CN.md) · [English](integrations.md) · 简体中文

## 第一方 OIDC 网站

1. 在项目后台选择 **应用 → 添加应用 → 网页应用**，登记回调地址。可另外填写 HTTPS 入口地址，让成员从门户打开网站。
2. 把 Client ID 和 Client Secret 保存到网站服务端配置。手动登记的机密客户端密钥使用服务端 KEK 加密保存，可在 `/admin` 验证身份后再次显示或复制（显示 30 秒后自动隐藏；启用加密存储前创建的旧密钥需先轮换一次，RFC 7591 动态注册客户端的密钥仅在注册时返回）。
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

1. 在**API 资源**中登记端点的完整 HTTPS URI，定义操作范围，并在创建时选择访问令牌格式。
2. 在**应用**中登记 **MCP / API 客户端**，设置回调地址、资源和允许申请的范围。也可以在资源上开启动态客户端注册。
3. 向需要访问的成员或用户组分配操作范围。只有客户端被允许申请、成员拥有且成员明确同意的范围才会签发。
4. 在 API 服务端发布受保护资源元数据。例如，`https://api.example.org/mcp` 的元数据地址为 `https://api.example.org/.well-known/oauth-protected-resource/mcp`。将 `resource` 设为登记的准确 URI，在 `authorization_servers` 中填写项目 Issuer，并列出 `scopes_supported`。收到未经认证的请求时，在 Bearer 认证质询中提供元数据地址。[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)
5. 通过项目的 `/.well-known/oauth-authorization-server` 获取授权和令牌端点；该元数据会同时公布已启用资源的操作范围以及 `openid`、`profile`、`email`（当有活跃客户端绑定开启离线访问或资源允许动态离线访问时，还会公布 `offline_access`）。使用 `S256` PKCE。MCP 客户端必须在 `/oauth/authorize` 和 `/oauth/token` 请求（包括刷新请求）中通过 `resource` 发送规范资源 URI。作为对省略 `resource` 的客户端的兼容处理，Signstead 可在专用 MCP 或 API 客户端（`oidc_enabled = false`）恰好绑定一个资源时推断授权目标，也可在令牌端点根据授权码或刷新令牌确定资源。同时启用 OIDC 登录的混合客户端必须在授权时传入准确的 `resource`，才能进入资源授权流程。授权时省略 `scope` 或仅填写 `offline_access`，会申请该客户端在此资源上获准申请的全部操作范围。显式传入空 `scope`，或申请身份范围却未指定任何操作范围，都会被拒绝。为兼容 MCP 客户端，客户端可在 `/oauth/authorize` 中同时申请至少一个 MCP 操作范围和 `openid`，也可加上 `profile`、`email` 及可选的 `nonce` 参数。Signstead 会在同意页面说明将共享的身份声明，并在 `/oauth/token` 返回以客户端 ID 为受众的 `id_token`。资源 `access_token` 和令牌响应顶层的 `scope` 仅包含获准的操作范围。签名资源访问令牌是否包含成员邮箱，由**在 JWT 访问令牌中包含成员邮箱**设置控制。UserInfo 用于网站 OIDC 流程。[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) [MCP 授权规范](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#resource-parameter-implementation)

### 在资源端验证访问令牌

- **不透明令牌。** 保存资源 ID 和自省密钥（使用服务端 KEK 加密保存，可在 `/admin` 验证身份后再次显示或复制；启用加密存储前创建的旧密钥需先轮换一次）。收到请求时，用这组凭据通过 HTTPS 和 HTTP Basic 调用 `/oauth/introspect`。要求 `active: true`，并检查 `iss`、`aud`、`sub`、`exp` 和操作所需的 `scope`。自省会实时检查撤销状态，并返回签发范围与当前授权范围的交集。[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)
- **签名 JWT。** 从 Issuer 的 `/oauth/jwks` 获取公钥并按 `kid` 选取。每次请求都要校验 `typ: at+jwt` 头部字段、RS256 签名、准确的 `iss` 和 `aud`、有效的 `sub`、尚未过期的 `exp` 和操作范围。JWT 最多有效 5 分钟。成员失去的范围不会出现在后续令牌中。断开连接后无法续期，已签发 JWT 仍可在到期前通过本地验证。如果资源按邮箱匹配账号，可开启**在 JWT 访问令牌中包含成员邮箱**。同意页面会提示共享的邮箱，令牌中的 `email_verified` 为 `false`。为已有资源开启邮箱共享后，成员需要重新授权。

两种方式都应使用 `(iss, sub)` 作为稳定的身份标识，并在执行工具前检查目标对象的访问权限。

| 校验结果 | 资源端响应 |
| --- | --- |
| 缺少有效令牌 | `401`，附上 Bearer 质询 |
| 令牌有效但缺少所需范围 | `403`，错误为 `insufficient_scope` |
| 自省超时、失败或响应不可用 | 返回 `503`，本次不执行工具，下次请求时重新自省。 |

成员可在门户断开连接。项目管理员可在资源卡片中断开单条连接。

### 动态客户端注册

在资源上开启 **允许动态客户端注册（RFC 7591）** 后，OAuth 元数据会公布 `/oauth/register`。客户端无需管理员会话即可登记回调地址。Signstead 会将客户端绑定到项目中已启用且允许动态注册的资源，并授予对应的范围上限。访问仍须满足成员权限与同意。公开客户端必须显式传入 `"token_endpoint_auth_method": "none"`，可使用 HTTPS 回调或 `127.0.0.1`、`[::1]` 等环回 IP。省略此字段时默认使用 `client_secret_basic`。机密客户端须使用 HTTPS 回调，并使用注册时返回的密钥认证。[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html)

`/oauth/register` 接受从元数据复制的 `scope`，其中可以同时包含资源操作范围与 `openid`、`profile`、`email` 或 `offline_access`。绑定的资源开启**允许动态注册的客户端申请离线访问**后，即使客户端像 ChatGPT 连接器一样仅使用 `"grant_types": ["authorization_code"]` 注册，也可以申请 `offline_access` 并获得刷新令牌。成员仍须单独勾选同意离线访问。

成员同意连接后，客户端才会出现在管理界面。未获同意的注册记录在创建满一小时且没有进行中的授权请求后，即可由系统自动清理。关闭某资源的动态注册后，未经同意的客户端会解除与该资源的绑定，已获同意的客户端仍可在管理界面操作。仅在资源确实需要时，才允许动态注册的客户端申请离线访问。

在本机使用 MCP Inspector 网页端时，请打开 `http://127.0.0.1:6274`。Inspector 根据页面的 Origin 生成 OAuth 回调地址，而 Signstead 要求使用 HTTP 的环回回调直接填写 IP 地址。[MCP Inspector 配置](https://github.com/modelcontextprotocol/inspector/blob/main/docs/mcp-server-configuration.md)

### 个人访问令牌

如果 MCP 宿主、命令行工具或 CI / 自动化脚本只支持静态 `Authorization: Bearer <token>` 请求头（例如不使用 `mcp-remote` 的 T3 Code `mcp_config.json`，或无法打开浏览器完成交互式 OAuth 授权的无头 Agent），可以使用个人访问令牌。

个人访问令牌默认关闭。启用与使用流程如下：

1. 项目管理员在 `/admin` 编辑目标 API 资源，开启**允许使用个人访问令牌**。管理员也可以在资源卡片的**个人访问令牌**区域点击**为自己创建令牌 →**，直接跳转到 `/account` 为当前资源创建令牌（需先在**成员与用户组权限**中为自己的账号分配至少一项权限范围）。
2. 在该资源上至少拥有一项权限范围的成员打开 `/account` 的 **API 资源访问令牌**区域，在对应资源行点击**为此资源创建令牌**，通过密码或通行密钥确认身份后，勾选所需的权限范围并选择有效期（7、30 或 90 天）。每位成员在单个资源下最多同时保留 5 个活跃令牌；展开任意资源行即可查看或撤销已有令牌。
3. Signstead 会一次性展示该令牌，并附上可直接粘贴的 `Authorization` 请求头与 `mcp_config.json` `headers` 配置示例：

```json
{
  "mcpServers": {
    "example": {
      "url": "https://api.example.org/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

`url` 默认填入已登记的 API 资源 URI；如果 MCP 服务挂载在子路径（例如 `/mcp`），请确保包含完整的端点路径。

令牌的验证与撤销行为取决于资源的访问令牌格式：

- **不透明令牌资源。** 每次请求都会通过 `/oauth/introspect` 实时校验。撤销令牌、收窄权限、修改成员密码、完成账号恢复、禁用成员、暂停或退役项目，或关闭资源上的个人令牌、停用或删除该资源都会立即生效，同时记录令牌的上次使用时间。
- **签名 JWT 资源。** 每个个人令牌都使用独立的一次性 RS256 签名密钥（`kid`）签发，公钥发布在 `/oauth/jwks` 中（每个项目最多同时保留 32 个活跃的 JWT 个人令牌），私钥在签名后立即销毁。撤销令牌、移除该令牌包含的任一权限范围、修改成员密码、完成账号恢复、禁用成员、暂停或退役项目、切换**在 JWT 访问令牌中包含成员邮箱**，或关闭资源上的个人令牌、停用或删除该资源时，对应的 `kid` 会立即从 `/oauth/jwks` 中移除；缓存了 JWKS 的 API 服务端在缓存刷新前仍可能短暂接受该令牌。

### Fast Note Sync Service（MCP）

1. 在 Signstead 中创建名为 **Fast Note Sync MCP** 的**签名 JWT** 资源，URI 为 `https://fns.example.com/api/mcp`。定义 `notes:read`、`notes:write`、`files:read`、`files:write` 和 `vaults:read`，并将所需范围分配给要连接的成员或用户组。
2. 为 ChatGPT、Claude、Cursor 等连接器开启**允许动态客户端注册（RFC 7591）**。若要在 JWT 的 5 分钟有效期结束后继续使用连接，还需开启**允许动态注册的客户端申请离线访问**。ChatGPT 注册时仅发送 `"grant_types": ["authorization_code"]`，授权时可同时申请 `openid email` 和操作范围，仍可使用此设置。启用资源邮箱共享后，同意页面会说明资源访问令牌和客户端 ID 令牌各自的接收方。Signstead 对邀请登记的邮箱返回 `email_verified: false`，而 FNS 的 `email` 和 `email_or_fixed_uid` 模式仅按邮箱字符串匹配现有账号。在为多位用户开启邮箱映射前，管理员必须独立核实每位受邀的 Signstead 成员确实拥有对应的 FNS 账号，再开启**在 JWT 访问令牌中包含成员邮箱**。
3. 将以下配置写入 FNS 的 `config.yaml`，把示例地址换成实际的 FNS 公网地址和 Signstead Issuer。单用户实例可关闭 JWT 邮箱声明，使用 `subject-mapping.mode: fixed_uid`，并将 `subject-mapping.fixed-uid` 设为目标 FNS 用户 ID。此时所有获准访问的成员都会映射到该账号。[Fast Note Sync Service OAuth 配置](https://github.com/haierkeys/fast-note-sync-service/blob/master/docs/runbook/mcp-oauth-stytch.zh-CN.md)

```yaml
server:
  ext-api-url: "https://fns.example.com"
oauth:
  enabled: true
  resource: "https://fns.example.com/api/mcp"
  issuer: "https://login.example.com"
  jwks-url: "https://login.example.com/oauth/jwks"
  authorization-servers:
    - "https://login.example.com"
  scopes-supported: ["notes:read", "notes:write", "files:read", "files:write", "vaults:read"]
  required-scopes: ["notes:read", "files:read", "vaults:read"]
  subject-mapping:
    mode: email
    claim: email
  stytch:
    enabled: false
```

4. 重启 FNS，在 MCP 客户端中添加 `https://fns.example.com/api/mcp`，然后在 Signstead 登录并同意连接。

如果 MCP 宿主无法运行 OAuth 或 `mcp-remote`（例如仅支持静态请求头的 T3 Code），可在 Fast Note Sync API 资源上开启**允许使用个人访问令牌**。成员随后可在 `/account` 签发限定权限范围的 JWT 个人令牌，直接通过 `Authorization: Bearer <token>` 接入上述同一套 FNS OAuth / JWKS 配置，无需在不同客户端之间共用短期的 OAuth 刷新令牌。

### 离线访问与刷新令牌轮换

访问令牌最多有效 5 分钟。需要离线访问时，为客户端在指定资源上开启离线访问，并在授权请求中传入 `offline_access`。如果只需要部分操作范围，请一并列出。成员须单独勾选同意，有效期最多 30 天。资源允许动态注册的客户端申请离线访问时，即使客户端注册时仅填写 `"grant_types": ["authorization_code"]`，也可在成员同意后获得刷新令牌。

刷新请求发到令牌端点，沿用客户端登记时的认证方式。

| 表单字段 | 取值 |
| --- | --- |
| `grant_type` | `refresh_token` |
| `refresh_token` | 当前刷新令牌 |
| `resource` | MCP 客户端必填，使用与授权请求相同的规范资源 URI。兼容省略此参数的客户端时，Signstead 可从刷新令牌推断资源。 |
| `client_id` | 公开客户端必填 |
| `scope` | 可选，填写原同意范围的子集以缩小权限。可重复传入 `offline_access`。仅填写 `offline_access` 时保留当前仍可使用的全部已同意操作范围。也可随操作范围一并传入先前已获同意的 OIDC 身份范围。刷新响应会更新资源 `access_token` 和 `refresh_token`，不会重新签发 `id_token`。 |

刷新应串行执行，每次成功后立即替换旧令牌。已消费的令牌再次提交会吊销整个连接及其不透明访问令牌，即使上次响应因网络故障丢失也是如此。已签发的 JWT 仍按原时间到期。发生重放后须重新授权。刷新令牌家族从首次换码起最多存续 30 天。
