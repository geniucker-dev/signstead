# 实例运维

[首页](../README.zh-CN.md) · [English](operations.md) · 简体中文

## 重置控制台管理员

如果实例管理员无法登录，请在交互式终端中运行以下命令，并将 `admin@example.org` 替换为现有实例管理员的邮箱：

```sh
docker compose exec signstead signstead recovery reset-console admin@example.org
```

私下打开有效期为 30 分钟的链接，为指定管理员重置密码。普通模式下，签发链接时会撤销此前的控制台会话及待接受邀请，并保留现有通行密钥，密码在兑换链接后完成重置。如果认证器丢失或疑似受损，在命令末尾追加 `--revoke-passkeys`，立即吊销现有通行密钥、控制台会话、待接受邀请以及该管理员签发的待用成员恢复链接，并在完成密码重置后再注册新的认证器。

项目成员的账号恢复方式见[成员账号恢复](administration.zh-CN.md#成员账号恢复)。

## 轮换项目签名密钥

使用与 Signstead 相同的数据库和只读 KEK 配置运行运维 CLI。传入项目 UUID，并生成一个新的 UUID 作为新密钥 ID。重试操作时保持使用同一个密钥 ID。

```sh
signstead key status PROJECT_UUID
signstead key rotate PROJECT_UUID publish NEW_KID
signstead key rotate PROJECT_UUID activate NEW_KID
signstead key rotate PROJECT_UUID retire OLD_KID
```

发布后，确认项目的公开 JWKS 已包含新旧两把密钥。激活需等待 60 秒 JWKS 刷新窗口；恢复已暂停的项目会为待激活密钥重新计算该窗口。重叠期内，已有令牌仍使用旧公钥验证。仅在超过 CLI 报告的保留截止时间（涵盖旧 ID 令牌过期时间及 60 秒时钟偏差）后，再退役旧密钥。请配置边缘节点和依赖方遵守公开的 JWKS 刷新截止时间。

## 使用新 KEK 版本重加密存储

初始 `SIGNSTEAD_KEK_FILE` 为版本 1。轮换时需挂载只读密钥目录并设置 `SIGNSTEAD_KEK_DIR`。每个 `VERSION.key` 文件包含恰好 32 字节随机数据。保持每个版本号与原始字节严格对应，并将源文件保存在离线备份中。

请在维护窗口操作。升级前停止 0016 之前的服务实例，并在重加密期间保持停止。为运维 CLI 挂载新旧两个版本的密钥，通过 `kek-status` 读取当前修订号（revision），然后对同一数据库执行 `rewrap`（例如在修订号 0 将版本 1 切换至版本 2）：

```sh
signstead key kek-status
signstead key rewrap 1 2 0
signstead key kek-status
```

`rewrap` 会在单个事务中更新加密的签名密钥、待处理的 DNS 验证值、通行密钥填充以及当前策略。如果执行失败或结果不确定，使用相同的源版本、目标版本和修订号重试。成功后，在当前转换仍有效时再次执行同一命令只会校验目标版本，不会重复写入；如果修订号已变化，旧命令会失败，此时需先读取新的修订号并确认当前版本再决定下一步操作。例如上述切换成功后，使用两个原始文件主动回退需执行 `signstead key rewrap 2 1 1`，后续再从 1 切到 2 则使用修订号 2。切勿在已注册的版本号下替换不同的字节内容。

使用目标版本密钥重启服务，检查就绪状态，登录一个依赖方网站，并确认所有待处理的 TXT 交接。验证完成后，从在线挂载中移除源版本密钥，备份数据库，并将匹配的活动 KEK 版本离线保存。0016 之后的首次启动或重加密时，已初始化的 0014 安装会保留原有的派生通行密钥填充，全新安装或从 0013 及更早版本直接升级则会生成一次独立填充；现有通行密钥凭据在该一次性变更中保持有效，后续重加密会保留该填充。

### 将 Compose 部署切换为密钥目录

以下步骤需要宿主机已安装 Docker Compose（支持 `!reset`/`!override` 和 JSON 配置输出）、Bash、Python 3、OpenSSL 以及 `stat`、`ln`、`wc`、`cmp`、`tr`。如果从旧版本升级，请先构建或更新本地 `signstead` 镜像，确保其中包含 `signstead key check-files` 命令。

在原始 `secrets/signing_kek` 仍完整可用时，于部署目录执行：

```sh
bash scripts/prepare-secrets.sh prepare-kek-directory
```

离线保存两把 KEK 的副本。对于使用默认文件查找的原始服务配置，运行以下脚本生成持久的 `compose.override.yaml`（如果已存在覆盖文件、自定义 Compose 选择或自定义服务密钥列表，脚本会拒绝写入）：

```sh
bash scripts/prepare-secrets.sh write-kek-override
```

对于已定制的部署，请将变更合并到常规生效的 Compose 文件中：移除 `SIGNSTEAD_KEK_FILE`（或在覆盖文件中使用 `!reset null`）和旧版 `signing_kek` 密钥挂载，添加 `SIGNSTEAD_KEK_DIR=/run/signstead-kek`，并将 `./secrets/kek` 以只读方式绑定挂载到该路径。如果使用 `secrets: !override`，必须保留**所有**非 KEK 密钥及其 `source`、`target` 等选项。保留原有的项目名称、数据库卷、环境变量、网络和 `.env` 配置，并在继续前持久化完整的 Compose 文件选择。

在**新的普通终端**中（不加临时 `-f` 参数），单独运行 `docker compose run --rm --no-deps signstead key kek-status` 读取当前版本和修订号。如果报告版本 1、修订号 0，运行以下维护子 shell（会在停服前以服务真实 UID 检查生效的 Compose 模型和密钥文件）：

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 1 2
  docker compose stop signstead
  docker compose run --rm --no-deps signstead key rewrap 1 2 0
  docker compose up -d --no-deps --force-recreate signstead
)
```

在新的普通终端中、在线版本 1 尚在时，先运行 `check-kek-directory 1 2` 检查并重建服务（检查成功才重建），以确认 Compose 文件选择已持久化：

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 1 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

**先**运行[检查容器健康并配置 Caddy](quickstart.zh-CN.md#2-检查容器健康并配置-caddy)并验证一次原账号登录及待处理的 TXT 交接，**再**退役在线版本 1。核对两份离线原件后，从部署宿主机删除 `secrets/kek/1.key` 和 `secrets/signing_kek`，使用常规命令检查版本 2 并重建服务，然后重复就绪和登录检查：

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

版本 1 请随旧备份一起离线保留。

### 已通过显式 `-f` 切换的部署（含仅剩 v2）

不要运行 `prepare-kek-directory`、生成新密钥、取回 v1 或重新加密。在 `.env` 中就地持久化原有的完整 Compose 文件列表、顺序和分隔符（例如 `COMPOSE_FILE=compose.yaml:compose.kek-dir.yaml`），如果此前通过 `-p` 指定过项目名称，同时在 `.env` 中持久化对应的 `COMPOSE_PROJECT_NAME`，保留原有项目名称、其他 `.env` 设置、自定义密钥 `target` 和数据库卷。

在新终端中，使用 `key kek-status` 报告的当前活动版本（示例中为 2）执行：

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

检查内部就绪状态、确认当前策略与修订号未变，并在原签发方完成一次新登录。离线版本 1 保持离线。

## 从备份恢复实例

每日在写入暂停窗口制作加密的 PostgreSQL 备份，确保数据库内容与记录的 KEK 版本一致。记录备份时间戳、Signstead 版本以及 `signstead key kek-status` 输出的活动 KEK 版本。将匹配的原始 KEK 字节与备份文件、加密口令分开离线保存，同时留存部署配置、主机绑定、HTTPS 入口与 DNS 配置以及 CDN 路由参数。

在可连接 PostgreSQL 的机器上用 Bash 执行备份，设置 `SOURCE_HOST`、`SOURCE_PORT`、`SOURCE_ROLE`、`SOURCE_DATABASE` 和新的备份文件路径 `BACKUP_FILE`。将 OpenPGP 加密口令保存在离线恢复资料中。使用密码认证时，执行 `export PGPASSFILE` 指向由运维者拥有、权限为 `0600` 的私有文件（包含匹配的 `host:port:database:user:password` 条目）：

```bash
set -euo pipefail
umask 077
pg_dump --host="$SOURCE_HOST" --port="$SOURCE_PORT" --username="$SOURCE_ROLE" \
  --dbname="$SOURCE_DATABASE" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output "$BACKUP_FILE.partial"
mv -- "$BACKUP_FILE.partial" "$BACKUP_FILE"
```

恢复步骤：

1. 记录备份时间与故障发生时间之间的间隔。保持公网入口关闭，停止该恢复数据库对应的所有 Signstead 进程。使用独立的 PostgreSQL 实例和新建数据库，并在隔离配置目录中运行匹配版本的 Signstead。
2. 在指向**新建**隔离数据库的受控子 shell 中，设置 `PGHOST`（单个 TCP 主机或绝对路径的 Unix 套接字目录）、`PGPORT`（1–65535）、`PGUSER`（应用角色）、`PGDATABASE`（字面数据库名）、`RESTORE_ADMIN_ROLE`（须有权为 `PGUSER` 创建数据库的维护角色）以及适用的 `PGSSLMODE`。使用密码认证时，通过 `export PGPASSFILE` 指向权限为 `0600` 的私有文件（包含 `RESTORE_ADMIN_ROLE` 在 `postgres` 库以及 `PGUSER` 在 `PGDATABASE` 库的条目；不要将口令放入命令行参数或日志）。清除无关连接变量，先做预检，再建库、导入、迁移并撤销恢复出的运行时状态：

   ```bash
   set -euo pipefail
   umask 077
   unset DATABASE_URL DATABASE_URL_FILE PGHOSTADDR PGSERVICE PGSERVICEFILE PGPASSWORD PGOPTIONS

   : "${PGHOST:?Set PGHOST}" "${PGPORT:?Set PGPORT}" "${PGUSER:?Set PGUSER}" "${PGDATABASE:?Set PGDATABASE}" "${RESTORE_ADMIN_ROLE:?Set RESTORE_ADMIN_ROLE}"
   [[ $PGHOST != *,* && $PGHOST != *[[:space:]]* ]]
   [[ $PGHOST == /* || $PGHOST =~ ^[[:alnum:].:-]+$ ]]
   [[ $PGPORT =~ ^[0-9]{1,5}$ ]]
   (( 10#$PGPORT >= 1 && 10#$PGPORT <= 65535 ))
   [[ $PGDATABASE =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]
   [[ $PGUSER =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $RESTORE_ADMIN_ROLE =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]
   case ${PGSSLMODE-prefer} in
     disable|allow|prefer|require|verify-ca|verify-full) ;;
     *) exit 1 ;;
   esac
   export PGHOST PGPORT PGUSER PGDATABASE PGSSLMODE PGPASSFILE

   psql -X --dbname=postgres --username="$RESTORE_ADMIN_ROLE" -v ON_ERROR_STOP=1 -c 'SELECT 1'
   gpg --decrypt "$BACKUP_FILE" >/dev/null
   createdb --maintenance-db=postgres --username="$RESTORE_ADMIN_ROLE" --owner="$PGUSER" -- "$PGDATABASE"
   gpg --decrypt "$BACKUP_FILE" |
     pg_restore --exit-on-error --single-transaction --no-owner --no-acl --dbname="$PGDATABASE"
   signstead --pg-env migrate
   signstead --pg-env recovery revoke-runtime
   ```

   目标库若已存在会直接报错，任何认证或导入失败都必须保持公网入口关闭并停止操作。`--pg-env` 会跳过 `.env`，并对 `migrate` 与 `recovery revoke-runtime` 使用同一组 `PG*` 目标。`signstead --pg-env recovery revoke-runtime` 作用于整个选定数据库：它会清除恢复库中的 Signstead 会话、通行密钥流程状态、OIDC 请求、授权码与访问令牌、MCP 请求、授权同意记录、MCP 授权码、访问令牌与刷新令牌以及待处理的认领和密码恢复凭据；撤销未接受的成员和管理员邀请（保留历史记录）；同时作废草稿或已暂停项目中待验证的 TXT 和 HTTPS 探测，释放草稿的临时域名预留，并保留已暂停项目的冻结域名、签发方和验证方式。该命令会报告是否发生变更，并在实际变更时（包括仅域名变更）记录一条不含秘密数据的实例审计事件。如果失败或结果不确定，在所有 Signstead 进程保持停止的状态下重试；对已清理的数据库重试成功时会返回 `"changed":false`。

3. 通过 `SIGNSTEAD_KEK_DIR` 或原始版本 1 的 `SIGNSTEAD_KEK_FILE` 以只读方式挂载匹配的 KEK（见[使用新 KEK 版本重加密存储](#使用新-kek-版本重加密存储)），传入隔离的域名与密钥配置，并在**同一目标 `PG*` 环境**下于未占用的回环端口启动 Signstead：

   ```sh
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 signstead --pg-env serve
   ```

   在另一个终端运行 `curl --fail http://127.0.0.1:18082/readyz`（Compose 部署见[检查容器健康并配置 Caddy](quickstart.zh-CN.md#2-检查容器健康并配置-caddy)）。验证保留的签发方和 JWKS，并通过使用原始确切主机名的私有 HTTPS 路由检查控制台与成员登录、OIDC 和 MCP。如有需要，使用 `recovery reset-console EMAIL` 重置已有实例管理员的密码。

4. 核对备份之后发生的变更：管理员角色、项目成员与权限、已停用账号、密码与通行密钥变更，以及轮换或吊销过的长效客户端、资源或签名密钥；无法核实的凭据或账号先锁定或重置。逐一核查各登录域名的当前控制权、最近的域名绑定与永久退役决定、DNS、TLS、HTTPS 路由和 CDN 映射，替换过期的待验证 DNS 质询，并在核实接收人后重新签发所需邀请和恢复链接。
5. 重新开放公网入口前，与各依赖方网站协调。网站会话和业务 API 密钥独立于 Signstead，已签发的 ID 令牌在过期前仍可能通过验证。用户需要重新建立 MCP 连接并再次授予同意。

## 审计事件与保留策略

实例管理员可在**实例事件**查看实例级事件；项目管理员或受委派管理员可在项目内**审计**页面查看该项目的事件。支持按操作前缀、结果、起止 UTC 日期或关联 ID 筛选。JSON 导出最多包含 10,000 条匹配事件且省略操作者与目标字段；数据量更大时请缩小筛选范围。

新事件会记录操作结果以及同一数据库事务内共享的随机关联 ID。当应用记录拒绝决定（例如拒绝 MCP 授权同意）时，会记录为拒绝结果；关联 ID 仅用于串联同一次事务中的写入事件，不会跨请求跟踪用户。旧事件保留未知结果和关联 ID。视图仅展示结构化目标标识，不展示自由格式的历史目标。

审计日志默认永久保留。删除历史记录前，先确认已有受保护的备份，并按时间范围导出所需历史。在维护窗口以 PostgreSQL 运维角色连接目标数据库，先用固定 UTC 截止时间（`cutoff`）预览并记录受影响数量，再用同一数据库和同一 `cutoff` 在事务中删除；数目符合预期时由操作者明确执行 `COMMIT;`，否则执行 `ROLLBACK;`：

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z <<'SQL'
SELECT project_ref, count(*)
FROM audit_events WHERE created_at < :'cutoff'::timestamptz GROUP BY project_ref;
SQL
```

```sh
psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z
```

```sql
BEGIN;
DELETE FROM audit_events WHERE created_at < :'cutoff'::timestamptz;
```
