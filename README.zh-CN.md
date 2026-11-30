# Signstead

[English](README.md) · 简体中文

Signstead 为网站提供按项目隔离的登录服务。当前版本支持认领管理控制台、使用运维人员预留或经 DNS 验证的 HTTPS 项目域名、邀请成员，以及为成员明确分配使用 OIDC 的第一方网站。

## 安装

在 `.env` 中将 `SIGNSTEAD_ADMIN_HOST` 设为控制台的确切主机名。如果要预留由自己控制的项目主机名，将它们列入 `SIGNSTEAD_PROJECT_HOSTS`。也可以留空，改用 DNS 验证自定义项目主机名。安装 Docker Compose，然后在仓库目录中生成部署所需的秘密数据。每次部署只需生成一次。

```sh
umask 077
mkdir -m 0700 secrets
openssl rand -hex 32 | tr -d '\n' > secrets/postgres_password
{
  printf 'postgres://signstead:'
  cat secrets/postgres_password
  printf '@postgres/signstead'
} > secrets/database_url
openssl rand -out secrets/signing_kek 32
chmod 0444 secrets/database_url secrets/signing_kek
docker compose up -d --build
```

限制对 secrets 目录的访问。Compose 以只读方式挂载数据库连接 URL 和签名用的原始 KEK，供非 root 应用进程读取。请将原始 KEK 与部署恢复资料一起妥善保存。

Signstead 在开启监听前执行所有待应用的数据库迁移。安装或升级后，在 Signstead 容器内检查存活状态和就绪状态。运维端口为容器回环地址上的 8082。宿主机仅发布控制台端口和项目端口。

```sh
docker compose exec -T signstead bash -se <<'SH'
for path in healthz readyz; do
  exec 3<>/dev/tcp/127.0.0.1/8082
  printf 'GET /%s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' "$path" >&3
  IFS= read -r status <&3
  status=${status%$'\r'}
  printf '%s %s\n' "$path" "$status"
  test "$status" = 'HTTP/1.1 204 No Content'
  exec 3>&-
done
SH
```

为每个确切的公网主机名配置 [HTTPS 入口](https://caddyserver.com/docs/caddyfile/options#strict_sni_host)，两个应用端口都应保持在回环地址上。避免将含敏感信息的请求查询字符串写入日志。使用下列 Caddy 配置时，请将示例主机名替换为你有控制权的主机名。

```caddyfile
{
    servers {
        strict_sni_host on
    }
}

admin.example.org {
    reverse_proxy 127.0.0.1:8080 {
        header_up -Forwarded
        header_up -X-Forwarded-Host
        header_up -X-Forwarded-Proto
        header_up Host admin.example.org
    }
}
id.example1.com {
    reverse_proxy 127.0.0.1:8081 {
        header_up -Forwarded
        header_up -X-Forwarded-Host
        header_up -X-Forwarded-Proto
        header_up Host id.example1.com
    }
}
```

每个项目都使用你为它填写的确切登录主机名。例如，一个项目填 `id.example1.com`，另一个项目填 `id.example2.com`。第一个项目的签发方（issuer）是 `https://id.example1.com`。`id` 只是示例。

在终端运行 `docker compose exec signstead signstead bootstrap-token`。打开一次性 URL 并设置控制台密码。如果预留了主机名，创建项目时选中它。通过公网 HTTPS 路由打开探测地址，核对证书和地址栏中的确切主机名，然后复制探测响应值。将它提交到控制台以激活签发方（issuer）。

要使用自定义登录主机名，可以填写完整 DNS 名称创建草稿，也可以把草稿委派给项目管理员，由对方提议主机名。实例管理员可将提议的名称预留 24 小时。在 `SIGNSTEAD_DOMAIN_DNS` 中填写 Signstead 可访问的可信递归解析器 IP 地址和 TCP 端口，IPv6 地址用方括号括起来。等待验证期间，实例管理员或受委派的项目管理员可以在项目概览中复制记录名称、类型和值。以 `id.example1.com` 为例，TXT 记录名为 `_signstead.id.example1.com`。请把记录信息交给管理外部 DNS 区域的人。实例管理员可以更换验证值，使旧值失效。旧验证记录如果没有可复制的值，也可以在这里更换。解析器应能查询该区域的公网视图。使用与实例管理员商定的 A、AAAA 或 CNAME 记录，将确切的登录主机名指向实例入口。完成 TXT 验证后，为确切的主机名配置 HTTPS 站点，通过公网路由检查探测响应，并正常验证证书。也可以在命令行运行 `curl --silent --show-error --fail --proto '=https' --connect-timeout 3 --max-time 5 --max-filesize 256 -w '\n%{http_code}\n' 'https://id.example1.com/.well-known/signstead-domain-verify'`。确认返回 HTTP 200 后，复制探测值。激活后可删除 TXT 记录。实例管理员可释放草稿的预留，以便更换候选主机名。仅填写候选名称不会预留它。

在项目概览中暂停项目，会停止登录并作废该项目的 Signstead 会话、待接受的成员邀请、授权码和访问令牌。恢复时需要发起新一轮审核，重新验证域名控制权和 HTTPS。以前通过预配置使用的主机名，如果已从 `SIGNSTEAD_PROJECT_HOSTS` 中移除，现在需要通过 TXT 验证。以前通过 TXT 验证的主机名仍需采用同样的验证方式。恢复后保留已经确定的签发方、成员、网站访问授权和签名密钥。网站已经建立的会话由各网站管理。永久停用项目后，主机名仍会保留预留状态。

在「成员与邀请」中给自己发出邀请，并在项目登录主机上打开链接接受邀请。在「应用」中注册网站，保存仅显示一次的客户端密钥，并将网站分配给自己的项目成员账号。在网站侧配置准确的回调地址、授权码流程、S256、`client_secret_basic` 和项目的发现地址。从网站的登录端点发起登录。

打开管理主机的根路径即可回到控制台。成员可以打开项目登录主机的根路径，查看自己的账号和获准访问的网站。

在**管理员**页面，实例管理员可以邀请另一名实例管理员，也可以把一个或多个未永久停用的项目委派给控制台账号。已有控制台账号的人员需要登录并确认密码，再接受邀请。如果实例管理员无法登录，请在交互式终端中运行 `docker compose exec signstead signstead recovery reset-console <email>`。私下打开有效期为 30 分钟的链接，为指定管理员重置密码。账号身份保持不变，恢复操作会撤销这个账号此前的控制台会话。

### 通行密钥与账号恢复

成员可从项目门户打开**账号安全**，控制台用户可从控制台导航打开。添加、命名或移除通行密钥前，需要登录或重新确认身份。通行密钥绑定到确切的 HTTPS 登录主机。浏览器可以直接选择通行密钥，也可以用在该主机上输入的邮箱查找。仍可使用密码登录。

**账号安全**会列出当前控制台或项目中有效的 Signstead 会话，标明当前会话，并显示每个会话的最后活动时间和到期时间。可以逐个退出会话。结束项目会话时，该会话关联的网站授权码和访问令牌也会失效。

如果距离上次登录已过了一段时间，改密码前需用密码或通行密钥重新确认身份。改密码会退出该账号的所有会话，并取消尚未使用的密码恢复链接。在项目内，这还会清除该账号待处理的授权，并断开 MCP 连接，包括离线访问。已登记的通行密钥和已分配的权限仍然有效。网站自行管理自己的会话。

验证成员身份后，在**成员与邀请**中为该成员打开**恢复账号**，私下发送有效期为 30 分钟的恢复链接。如果签发人失去项目访问权限、被停用或启动了账号受侵后的恢复流程，链接会立即失效。迁移 0008 会清除早期未记录签发人的待用成员链接。受影响的链接应在核实成员身份后重新签发。常规密码重置会退出已有的 Signstead 会话，并保留通行密钥。认证器遗失或疑似受侵时，选择**立即撤销已有通行密钥和会话**。对控制台账号，在上述本地恢复命令后追加 `--revoke-passkeys`，可立即执行相同的撤销。两种情况下都要先完成密码重置，再登记新认证器。

Signstead 使用按 MPL-2.0 许可发布的 [webauthn-rs 0.6.2](https://docs.rs/crate/webauthn-rs/0.6.2)。该库和相关 WebAuthn crate 的发布源码可在[上游项目](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d)获取。传递依赖 [crypto-glue 0.2.3 源码归档](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate)是 Cargo.lock 锁定的原始发行版本，采用 [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/)。选用的 RustCrypto 后端使用现有 Rust 镜像。登记通行密钥需要安全的浏览器上下文，以及标准的 WebAuthn JSON API。

### 私有网站示例

要接入私有网站，请在项目中注册该网站确切的 OIDC 回调地址，只给自己的项目成员账号授予访问权限。本地测试依赖方使用合成的观测记录，同时检查登录流程和直接访问受保护页面、数据时的权限。实际网站负责自己的页面、数据和已有会话的授权。

### 轮换项目签名密钥

运行运维 CLI 时，使用与 Signstead 相同的数据库和只读 KEK 配置。指定项目 UUID，并生成一个新的 UUID 作为新密钥 ID。重试同一操作时沿用该密钥 ID。

```sh
signstead key status PROJECT_UUID
signstead key rotate PROJECT_UUID publish NEW_KID
signstead key rotate PROJECT_UUID activate NEW_KID
signstead key rotate PROJECT_UUID retire OLD_KID
```

发布后，确认项目的公开 JWKS 中包含两把密钥。等待 60 秒的 JWKS 缓存有效期过去后，才可激活新密钥。如果恢复暂停的项目，待激活密钥的等待时间将重新计时。重叠期间，既有令牌仍可用旧公钥验证。等到 CLI 报告的保留期限过去，再停用旧公钥。该期限覆盖旧 ID 令牌的有效期及 60 秒时钟偏差。配置入口和依赖方，使它们遵守公布的 JWKS 缓存有效期。CLI 会报告密钥 ID、所处阶段和期限。

### 使用新版本 KEK 重新封装加密数据

原有的 `SIGNSTEAD_KEK_FILE` 对应版本 1。轮换时要挂载只读密钥目录并设置 `SIGNSTEAD_KEK_DIR`。每个 `VERSION.key` 文件恰好包含 32 个随机字节。过渡期间，可以保留原版本 1 的挂载和旧环境变量。每个版本号都应始终对应最初注册的字节内容，原文件请保存在离线备份中。

请选择维护窗口。升级前停止早于 0016 的服务进程，在重新封装期间保持停机。为运维 CLI 提供两个版本的密钥。用 `kek-status` 查询当前修订号，将它与计划使用的源版本和目标版本一并记录。若当前策略使用版本 1、修订号为 0，请对同一个数据库执行以下命令。

```sh
signstead key kek-status
signstead key rewrap 1 2 0
signstead key kek-status
```

重新封装在同一个事务中更新加密的签名密钥、待验证的 DNS 记录值、通行密钥填充数据和当前策略。操作失败或结果不明确时，用相同的源版本、目标版本和修订号重试。在这次切换仍是最近一次操作的情况下，成功后再次运行同一命令只会验证目标版本，不会重写数据。若修订号已经再次变化，旧命令会失败。请查询新的修订号，核对当前版本后，再决定是否发起新操作。例如，上述切换成功后，如果确实要回滚且保有两份原始密钥文件，可运行 `signstead key rewrap 2 1 1`。此后有意再次从版本 1 切换到版本 2 时，使用修订号 2。已注册的版本号绝不能用来存放其他字节内容。

确保目标密钥可用后重启，检查就绪状态，在依赖方完成一次登录，并核对尚待交接的 TXT 验证记录。验证后，从在线挂载中移除源密钥。备份数据库，并离线保留与数据库匹配的当前 KEK 版本。完成 0016 迁移后，首次启动或重新封装时，已初始化的 0014 安装会保留原先派生的通行密钥填充数据。全新安装或直接从 0013 及更早版本升级时，会一次性生成独立的填充数据。这项一次性变更不会使已有通行密钥失效。此后的重新封装会保留该填充数据。

#### 将 Compose 安装切换到版本化密钥目录

在部署目录中运行以下命令。继续限制对外层 `secrets` 目录的访问。绑定挂载的子目录须允许 UID 65532 进入，每个密钥文件也须允许该用户读取。创建版本 2 时，按以下方式初始化子目录，执行一次即可。

```sh
mkdir -m 0755 secrets/kek
install -m 0444 secrets/signing_kek secrets/kek/1.key
(umask 077; openssl rand -out secrets/kek/2.key 32)
chmod 0444 secrets/kek/2.key
```

将以下内容保存为 `compose.kek-dir.yaml`。请使用支持 `!reset` 和 `!override` 的 Docker Compose 版本。覆盖配置会移除旧的密钥文件设置和挂载，并将版本化目录以只读方式绑定挂载。

```yaml
services:
  signstead:
    environment:
      SIGNSTEAD_KEK_FILE: !reset null
      SIGNSTEAD_KEK_DIR: /run/signstead-kek
    secrets: !override [database_url]
    volumes:
      - type: bind
        source: ./secrets/kek
        target: /run/signstead-kek
        read_only: true
```

验证合并后的配置，在维护窗口停止 Signstead，并让 PostgreSQL 继续运行。如果 `kek-status` 报告版本 1、修订号 0，执行重新封装，再按新挂载配置重新创建 Signstead 服务。

```bash
set -e
compose=(docker compose -f compose.yaml -f compose.kek-dir.yaml)
"${compose[@]}" config --quiet
"${compose[@]}" stop signstead
"${compose[@]}" run --rm --no-deps signstead key kek-status
"${compose[@]}" run --rm --no-deps signstead key rewrap 1 2 0
"${compose[@]}" up -d --no-deps --force-recreate signstead
```

参照[安装](#安装)一节执行容器内健康检查，将 `docker compose exec -T` 换成 `"${compose[@]}" exec -T`。重新在网站登录一次，确认正常。离线保留版本 1，以恢复旧备份，并保存版本 2，用于恢复新备份。核对两份离线副本后，停止 Signstead，从部署主机移除 `secrets/kek/1.key` 和原始的 `secrets/signing_kek`。保留 `secrets/kek/2.key`，按覆盖配置重新创建服务，再检查健康状态和登录。以后每次用 Compose 启动时都要包含覆盖配置。直接重启容器会继续使用旧环境变量和挂载。

### 从备份恢复实例

每天生成一次加密的 PostgreSQL 归档，记录备份时间、Signstead 版本，以及 `signstead key kek-status` 报告的当前 KEK 版本。备份时暂停写入，确保数据库与记录的 KEK 版本一致。将匹配的原始 KEK 字节离线保存，与归档及其加密口令分开存放。同时保存部署配置、控制台和项目主机名绑定、HTTPS 入口和 DNS 配置，以及任何 CDN 路由参数。限制这些资料的访问权限。

在能连接 PostgreSQL 的机器上用 Bash 执行下列命令。将 `SOURCE_HOST`、`SOURCE_PORT`、`SOURCE_ROLE` 和 `SOURCE_DATABASE` 分别设为源主机名（或 Unix 套接字目录）、端口、登录角色和数据库名。将 `BACKUP_FILE` 设为新归档路径。如果用密码认证，让 `PGPASSFILE` 指向运维人员拥有的私密文件，权限设为 `0600`，其中填写匹配的 `host:port:database:user:password` 条目。备份和恢复时都要在环境变量中设置此文件路径。将 OpenPGP 加密口令保存在离线恢复资料中。

```bash
set -euo pipefail
umask 077
pg_dump --host="$SOURCE_HOST" --port="$SOURCE_PORT" --username="$SOURCE_ROLE" \
  --dbname="$SOURCE_DATABASE" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output "$BACKUP_FILE.partial"
mv -- "$BACKUP_FILE.partial" "$BACKUP_FILE"
```

1. 记录备份时间距事故发生的时间差。保持公网入口关闭，并停止所有使用待恢复数据库的 Signstead 进程。使用独立的 PostgreSQL 实例和新的数据库。在配置隔离的目录中运行与备份匹配的 Signstead 构建版本。
2. 将 `RESTORE_HOST` 和 `RESTORE_PORT` 设为隔离的目标数据库集群。将 `RESTORE_ADMIN_ROLE` 设为有权为 `RESTORE_ROLE` 创建数据库的角色，将 `RESTORE_DATABASE` 设为新数据库名。使用密码认证时，密码文件需包含管理员角色连接维护数据库（`postgres`）的条目，以及应用角色连接新数据库的条目。让 `RESTORE_DATABASE_URL_FILE` 指向 Signstead 将读取的私密连接文件，确认其中的目标主机、端口、数据库名和应用角色均一致。先验证归档，再以流式方式导入新库。

   ```bash
   set -euo pipefail
   export DATABASE_URL_FILE="$RESTORE_DATABASE_URL_FILE"
   export PGHOST="$RESTORE_HOST" PGPORT="$RESTORE_PORT"
   gpg --decrypt "$BACKUP_FILE" >/dev/null
   createdb --maintenance-db=postgres --username="$RESTORE_ADMIN_ROLE" --owner="$RESTORE_ROLE" -- "$RESTORE_DATABASE"
   gpg --decrypt "$BACKUP_FILE" |
     pg_restore --exit-on-error --single-transaction --no-owner --no-acl \
       --username="$RESTORE_ROLE" --dbname="$RESTORE_DATABASE"
   signstead migrate
   signstead recovery revoke-runtime
   ```

   恢复命令作用于当前选定的整个数据库。它清除从备份还原的 Signstead 会话、通行密钥交互请求、OIDC 请求、授权码和访问令牌、MCP 请求、同意记录、授权码、访问令牌和刷新令牌，以及待用的实例认领凭证和密码恢复凭证。它会撤销尚未接受的成员和管理员邀请，同时保留邀请历史。命令会报告是否有数据变更，并在有变更时写入一条不含秘密数据的实例审计事件。如果执行失败或结果不明确，请在所有 Signstead 进程仍然停止时重试。对已清理的同一数据库成功重试时，结果会显示 `"changed":false`。
3. 通过 `SIGNSTEAD_KEK_DIR` 或原先版本 1 使用的 `SIGNSTEAD_KEK_FILE`，以只读方式挂载匹配的 KEK。继续使用恢复配置和数据库连接文件，在尚未占用的回环端口启动 Signstead。

   ```bash
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 signstead serve
   ```

   在另一个终端中运行 `curl --fail http://127.0.0.1:18082/readyz`。核对保留下来的签发方和 JWKS。通过使用原有确切主机名的私有 HTTPS 路由检查控制台和成员登录，以及 OIDC 和 MCP。必要时，为已有实例管理员运行 `recovery reset-console EMAIL`。
4. 核对并处理备份后发生的变更。检查管理员角色、项目成员与权限、停用账号、密码和通行密钥变更，以及是否有长期使用的客户端密钥、资源密钥或签名密钥被轮换或撤销。无法核实的项目应锁定或重置。验证每个登录域名的当前控制权，包括最新的绑定和永久停用决定、DNS、TLS、HTTPS 路由和所有 CDN 映射。更换已过时的待验证 DNS 记录值。核验收件人后，按需重新签发邀请和恢复链接。
5. 重新开放公网入口前，与各依赖方协调。网站会话和业务 API 密钥独立于 Signstead，已经发出的 ID 令牌在到期前可能仍能通过验证。依赖方须自行处理这些会话和凭据。用户需要重新建立 MCP 连接并再次同意授权。

### 成员邀请与停用

在已激活的项目中打开**成员与邀请**。最多填写 50 个邮箱地址，选择初始群组和有效期，然后将各个链接分别复制给对应收件人。默认有效期为七天。如果任一地址无效、规范化后重复、属于已停用成员，或已经有待接受链接，整批邀请都会被拒绝。可通过邀请历史撤销邀请，也可以明确替换待接受、已过期或已撤销的链接。重新发送前，需要确认邀请列表中显示的状态。已有成员须确认当前密码，才能用同一账号接受新的群组成员资格。

停用成员会保留其账号、通行密钥、群组成员资格和已分配权限，同时立即结束该成员的 Signstead 会话，作废待用邀请、恢复链接和网站授权凭据，并断开 MCP 连接，包括离线访问。重新启用账号后，成员可以再次登录，之前保存的权限也会恢复。网站自行管理已经建立的本地会话。

### 预先注册的 MCP 访问

在项目的 **MCP 资源**页面，注册确切的 HTTPS 资源 URI，以及该资源提供的权限范围标识符和操作说明。记录资源 ID 和仅显示一次的自省密钥。在该资源下注册专用的机密客户端，填写确切的 HTTPS 回调地址和客户端可请求的权限范围上限。客户端详情和一次性凭据交付界面均会显示注册的令牌端点认证方式。MCP 客户端使用 `client_secret_basic`。共享端点也支持注册为使用 `client_secret_post` 的网站。请为所需的每项操作分别向成员或群组明确授权。定义权限范围或设置客户端的范围上限，本身不会授予权限。

在资源自己的主机上发布 RFC 9728 受保护资源元数据，列出确切的资源 URI、Signstead 项目签发方和支持的权限范围。使用项目的 OAuth 授权服务器发现地址、授权码流程和 S256，在授权和令牌请求中都填写确切的 `resource`，并用 `client_secret_basic` 交换令牌。Signstead 会请成员同意或拒绝连接。令牌只包含已获同意的资源权限范围。成员可在账号页断开连接，项目管理员也可在资源的成员连接列表中逐个撤销连接。

资源每次收到受保护请求时，都需使用自己的 HTTP Basic 凭据调用项目的 `/oauth/introspect`。验证签发方、受众、主体、到期时间和当前权限范围。使用主体标识另行检查业务对象的访问权限。资源被停用或授权被撤销后，令牌将失效。如果自省端点不存在或调用失败，应返回服务不可用，并跳过工具执行。客户端可使用注册的凭据，在 `/oauth/revoke` 撤销自己的访问令牌。浏览器账号页仍会列出该连接，直到用户断开它或它被新连接取代。

在线访问仍使用有效期为五分钟的资源令牌。要提供离线访问，请为已注册客户端启用离线访问请求，并将 `offline_access` 与所请求的操作权限一并提交。成员可勾选一个默认不选中的独立选项，同意客户端继续使用这些权限，最长 30 天。`offline_access` 用于请求同意，本身不会成为资源权限。账号页会显示客户端、权限和到期时间，还可断开连接。

已获授权的客户端通过 HTTP Basic 认证向令牌端点发送 `grant_type=refresh_token`、当前刷新令牌和相同的 `resource`。每次收到成功响应后，都要替换保存的刷新令牌，并串行发起刷新。如果服务端已处理成功但响应丢失，重试同一个旧令牌会撤销连接。此时需重新发起授权并再次取得同意。重用已经消耗的值会撤销该连接及其访问令牌。整组令牌在首次交换后 30 天到期。客户端可指定操作权限的子集，用于签发新的访问令牌。禁用离线访问请求会撤销该客户端的离线连接，并保留在线连接。[OAuth 刷新令牌](https://www.rfc-editor.org/rfc/rfc6749.html#section-6) · [轮换与重放](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) · [资源指示符](https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2)

本地 MCP 测试使用独立资源、合成数据和测试客户端。

### New API rc.52

经测试的构建使用 `client_secret_post`，不发送 PKCE 质询。请注册专用的第一方客户端，并为该客户端启用旧版 PKCE 兼容例外。将 New API 的服务器地址设为其公网 HTTPS 源。将 `https://<new-api-host>/oauth/oidc` 注册为确切的回调地址，将 `https://<new-api-host>/login` 注册为登录 URL。在 New API 中填写项目发现 URL 和客户端凭据。New API 会请求 `openid profile email`，并从 UserInfo 读取邮箱地址。在经测试的构建中，先在禁用 OIDC 的状态下保存发现 URL 和客户端凭据，再启用 OIDC 并再次保存。

Signstead 将邀请填写的邮箱地址标记为 `email_verified: false`。经测试的 New API 构建接受该地址用于首次创建账号，并以 `sub` 作为本地 OIDC 绑定。请保持配置的签发方稳定。如果要更换提供方，请先验证现有绑定，再更换签发方。

## 审计事件与保留期限

实例管理员可以打开**实例事件**，查看实例级事件。项目自己的事件在该项目的**审计**页面查看。受委派的管理员可查询和导出所管理项目的事件。支持按动作前缀、结果、UTC 日期区间（含首尾日期）或关联 ID 筛选。JSON 导出最多包含 10,000 条匹配事件，省略操作者和目标。遇到更大的结果集时，可收窄筛选范围。

新事件会记录操作结果及随机生成的关联 ID，同一数据库事务写入的事件共用该 ID。当应用记录了拒绝决定，例如成员拒绝同意 MCP 连接，界面会显示相应的拒绝事件。旧事件中未知的结果和关联 ID 继续保留为未知。关联 ID 用于关联同一事务内记录的事件，不会跨请求跟踪用户。视图会显示结构化的目标标识符，并隐藏历史事件中的自由文本目标。

审计事件默认永久保留。可以为自己的安装选择保留期限，并使用固定的 UTC 截止时间。删除前，先验证受保护的备份，再按有限的日期范围导出需要的历史记录。请选择维护窗口，以 PostgreSQL 运维角色连接到目标数据库。要预览影响范围，请替换示例中的截止时间并运行以下命令。

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z <<'SQL'
SELECT project_ref, count(*)
FROM audit_events WHERE created_at < :'cutoff'::timestamptz GROUP BY project_ref;
SQL
```

如果预览结果符合选定的保留策略，请使用同一数据库连接和截止时间，在事务中执行删除。把截止时间和受影响的记录数记入维护记录。如果记录数与预期不符，执行 `ROLLBACK`。

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z
```

在交互式提示符下执行删除，检查受影响的记录数后再提交事务。

```sql
BEGIN;
DELETE FROM audit_events WHERE created_at < :'cutoff'::timestamptz;
```

## 本地验证

浏览器测试需要 Rust、Bun 1.4.3、PostgreSQL 命令行工具、OpenSSL 和 `script`。测试运行器和本地依赖方都由 Bun 执行。安装锁定版本的 Playwright 浏览器，然后从仓库目录运行测试。

```sh
(cd frontend && bun install --frozen-lockfile && bun --bun x playwright install chromium --only-shell)
for suite in website members keys client-secrets runtime-recovery account-security project-profile audit-events security-context; do
  CARGO_BUILD_JOBS=1 tests/run-e2e.sh "e2e/$suite.spec.mjs" --workers=1 || exit 1
done
```

每套测试都要单独调用运行脚本，以便认领一个全新的实例。只运行网站测试时，直接运行 `tests/run-e2e.sh` 即可。恢复测试还需要 GnuPG。它会加密真实数据库转储，将其恢复到第二个私有 PostgreSQL 集群，并在撤销运行时凭据后让测试环境改用恢复的数据库。每次运行都会创建私有的临时 PostgreSQL 集群、测试 TLS 证书、两个项目主机名，以及一个以临时 SQLite 业务数据库为后端的本地 OIDC 依赖方。需要时可为脚本设置 `PG_BIN`、`BUN` 或 `SIGNSTEAD_TEST_*` 端口变量。
