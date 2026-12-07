# 实例运维

[首页](../README.zh-CN.md) · [English](operations.md) · 简体中文

## 版本与升级

| 镜像引用 | 用途 |
| --- | --- |
| `geniucker/signstead:latest` | Compose 默认值，跟随最新正式版。 |
| `geniucker/signstead:0.1.0` | 固定到指定发布版本。 |
| `geniucker/signstead:0.1` | 跟随 0.1 系列的最新补丁。 |
| `geniucker/signstead@sha256:<digest>` | 固定镜像内容，适合可复现部署。 |
| `geniucker/signstead:edge` | 跟随 `main` 的开发构建。 |

升级前先制作[加密备份](#备份与隔离恢复)。若固定了版本或摘要，先更新 `.env` 中的 `SIGNSTEAD_IMAGE`。如果仍用旧版的源码构建配置，先换用支持拉取镜像的 `compose.yaml`。保留原部署的数据库卷和 Compose 文件选择。

```sh
docker compose pull signstead && docker compose up -d signstead
```

Signstead 启动时自动执行待应用的数据库迁移。升级后[检查就绪状态](quickstart.zh-CN.md#2-配置-caddy-并检查服务)，再验证一次网站登录。

维护者推送 `vMAJOR.MINOR.PATCH` 或带预发布后缀的标签时，CI 发布 `linux/amd64` 和 `linux/arm64` 镜像。随后串行提升适用的浮动标签，并根据提交记录生成 GitHub Release Notes。镜像标签省略 SemVer 的 `+build` 元数据。手动重跑旧标签可补发该版本及 Release，`:latest` 和已由较新版本占用的浮动标签不会回退。

## 重置控制台管理员

管理员无法登录实例控制台时，在交互终端运行下列命令，把邮箱替换为已有管理员的地址。

```sh
docker compose exec signstead signstead recovery reset-console admin@example.org
```

私下打开 30 分钟有效的一次性链接，设置新密码。签发链接会结束原有控制台会话并撤销待接受的邀请。若认证器丢失或疑似被盗，在命令末尾加 `--revoke-passkeys`，同时吊销通行密钥及该管理员签发的待用项目交接和应急恢复链接。重置后再注册新通行密钥。

项目成员的恢复由[项目管理员](administration.zh-CN.md#恢复成员账号)办理。

## 轮换项目签名密钥

用连接同一数据库、挂载同一只读 KEK 的 `signstead` CLI 操作。Compose 部署可给下列命令加上 `docker compose exec signstead` 前缀。用项目 UUID 替换 `PROJECT_UUID`，为新 `kid` 生成 UUID，重试时沿用同一个值。

1. 查看状态并发布新公钥。

   ```sh
   signstead key status PROJECT_UUID
   signstead key rotate PROJECT_UUID publish NEW_KID
   ```

2. 确认项目 JWKS 同时包含新旧公钥，等待 60 秒缓存窗口后激活新密钥。项目暂停后恢复时，待激活密钥的窗口重新计时。

   ```sh
   signstead key rotate PROJECT_UUID activate NEW_KID
   ```

3. 待状态命令报告的保留期限过去，再退役旧密钥。保留期限覆盖最后一个旧 ID Token 或签名 JWT 资源访问令牌的到期时间加上 60 秒时钟偏差。JWT 个人访问令牌使用每个令牌独立的一次性签名密钥，不受项目签名密钥轮换影响。

   ```sh
   signstead key rotate PROJECT_UUID retire OLD_KID
   ```

## 使用新 KEK 版本重加密存储

`SIGNSTEAD_KEK_FILE` 对应版本 1。轮换时用 `SIGNSTEAD_KEK_DIR` 挂载只读目录，每个 `VERSION.key` 包含精确的 32 个随机字节。版本号始终对应同一份原始字节。离线保存轮换前后的密钥。

### Compose 首次从 v1 切换到 v2

准备支持 `!reset`、`!override` 和 JSON 配置输出的 Docker Compose，以及 Bash、OpenSSL 和 Python 3。将外层 `secrets/` 权限保持为 `0700`，使用已有读取权限的宿主机账号。

> [!NOTE]
> 若准备过程中留下 `.new` 文件，先确认脚本已退出。只有确认它与已发布文件指向同一 inode，才删除残留并重试。

**准备并预检。** 保留原来的 `secrets/signing_kek`，执行下列命令并离线备份两版密钥。

```sh
bash scripts/prepare-secrets.sh prepare-kek-directory
```

默认 Compose 部署可用以下命令生成持久的 `compose.override.yaml`。

```sh
bash scripts/prepare-secrets.sh write-kek-override
```

已有覆盖文件或自定义服务时，在实际使用的 Compose 配置中移除 `SIGNSTEAD_KEK_FILE` 和旧 `signing_kek` 挂载，设置 `SIGNSTEAD_KEK_DIR=/run/signstead-kek`，将 `./secrets/kek` 只读挂载到该目录。使用 `secrets: !override` 时保留所有其他密钥的来源、目标及选项。保持项目名、网络、数据库卷和其他环境配置，持久保存 Compose 文件选择。

先执行 `docker compose pull signstead`，再从普通 shell 检查新容器是否能读取两版密钥。预检失败时保持原服务运行。

```sh
bash scripts/prepare-secrets.sh check-kek-directory 1 2
```

**停机并轮换。** 在维护窗口停止本部署。确认停止成功后再继续。

```sh
docker compose stop signstead
```

停止连接同一数据库的其他 Signstead 进程。全部停止后查看 KEK 状态。该命令会先应用待执行的数据库迁移。

```sh
docker compose run --rm --no-deps --pull never -T signstead key kek-status
```

确认策略为版本 1、修订号 0，再重加密并重建服务。若执行结果不明，先查询策略。已切到版本 2、修订号 1 时直接重建服务。

```sh
(
  set -e
  docker compose run --rm --no-deps --pull never -T signstead key rewrap 1 2 0
  docker compose up -d --no-deps --force-recreate signstead
)
```

**验证并移除在线旧密钥。** 从新 shell [检查就绪状态](quickstart.zh-CN.md#2-配置-caddy-并检查服务)，重新走一次网站登录；如有正在交接的域名，核对 TXT 流程，并在 `/admin` 中确认已存储的客户端或资源密钥可正常显示。确认两份离线原件齐全、活动版本为 2 后，再清除在线 v1 并复查就绪状态和登录。

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 1 2
  rm -f -- secrets/kek/1.key secrets/signing_kek
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

重新备份数据库。版本 1 随旧备份留在离线存储中。

### 已使用版本目录的 Compose 部署

1. 用当前的 `-f` 和 `-p` 选择记录项目名、数据库卷、就绪状态、活动密钥版本及可读取的修订号。若旧版 CLI 无法读取修订号，升级后再记录。在线旧库使用与旧服务匹配的 CLI。
2. 在原有 `.env` 中持久化完整的文件顺序和分隔符，例如 `COMPOSE_FILE=compose.yaml:compose.kek-dir.yaml`。曾用 `-p` 时也写入 `COMPOSE_PROJECT_NAME`。保留自定义密钥挂载和数据库卷。
3. 在新 shell 核对项目及数据库卷，运行 `docker compose pull signstead`，再以当前活动版本做无数据库预检，例如 `bash scripts/prepare-secrets.sh check-kek-directory 2`。
4. 预检通过后执行 `docker compose stop signstead`，并停止共用数据库的其他 Signstead 进程。随后用 `docker compose up -d --no-deps --force-recreate signstead` 重建服务。
5. 核对就绪状态、活动版本、修订号（若有旧值）、项目、数据卷和 Issuer，重新登录一次。现有版本目录可直接沿用，包括只保留 v2 的目录。

### 通用 CLI 与重试

停服后，用匹配的 CLI 启用双版本目录，运行 `signstead key kek-status` 读取活动版本与修订号。重加密命令依次接收源版本、目标版本和当前修订号，例如 `signstead key rewrap 1 2 0`。它在同一事务内原子地重加密签名私钥、待验证的 DNS TXT 挑战、通行密钥填充材料，以及手动登记的机密 OAuth 客户端和不透明 API 资源当前存储的密钥，并切换活动策略。启用加密存储前创建的旧版仅摘要凭据与动态注册连接器密钥没有存储加密信封，因此在手动轮换密钥前，对应的信封计数为 `0`。

结果不明时可用原参数重试。若同一次切换已完成，CLI 只核验结果。若修订号又有变化，先读取当前策略再决定下一步。携目标密钥重启后，先核验就绪状态、登录、待处理的 TXT 验证，并在 `/admin` 中确认已存储的客户端或资源密钥可正常显示，再从在线挂载中移除旧的源密钥文件。

## 备份与隔离恢复

### 每日加密备份

暂停写入后制作 PostgreSQL 备份，记录备份时间、Signstead 版本及 `signstead key kek-status` 显示的活动 KEK 版本。将加密归档、GPG 口令、对应版本的原始 KEK 字节和部署配置分别离线保管。部署配置包括 Compose、Caddy、DNS 和使用中的 CDN 路由。

在可连接数据库的宿主机设置 `SOURCE_HOST`、`SOURCE_PORT`、`SOURCE_ROLE`、`SOURCE_DATABASE` 和新的 `BACKUP_FILE`。如需密码认证，导出 `PGPASSFILE`，指向含精确匹配条目、权限为 `0600` 的文件。

```bash
set -euo pipefail
umask 077
pg_dump --host="$SOURCE_HOST" --port="$SOURCE_PORT" --username="$SOURCE_ROLE" \
  --dbname="$SOURCE_DATABASE" --format=custom --no-owner --no-acl |
  gpg --symmetric --cipher-algo AES256 --output "$BACKUP_FILE.partial"
mv -- "$BACKUP_FILE.partial" "$BACKUP_FILE"
```

### 导入备份并撤销运行态凭据

1. 记录备份时间与故障时间之间的差距。关闭公网入口，停止指向恢复库的所有 Signstead 进程。选择独立 PostgreSQL 实例上的一个新数据库名。
2. 在匹配的源码或发行目录操作。宿主机需有 Bash、GPG、PostgreSQL 客户端工具和匹配版本的 `signstead`。可导出 `SIGNSTEAD_BIN` 指向二进制绝对路径。设置 `BACKUP_FILE` 和 `RESTORE_ADMIN_ROLE`。维护角色须能连接 `postgres`、创建属主为 `PGUSER` 的数据库，并在 PostgreSQL 16 及以上能 `SET ROLE` 到 `PGUSER`。

   导出 `PGHOST PGPORT PGDATABASE PGUSER TMPDIR`。`TMPDIR` 须私密、受保护，并能容纳一份解密归档。脚本退出时会清理明文。遇到主机崩溃或强制终止后，检查该目录是否有残留。

   - **TCP**：导出 `PGSSLMODE=verify-full`、`PGSSLROOTCERT` 和 `PGPASSFILE`。`PGHOST` 须与证书匹配。CA 文件使用 PEM 格式。密码文件须为权限 `0600`、以 LF 换行的普通文件，为 `RESTORE_ADMIN_ROLE` 连接 `postgres` 和 `PGUSER` 连接 `PGDATABASE` 各写一条精确记录。用反斜杠转义字面冒号或反斜杠。恢复及后续连接中，PostgreSQL 工具与 Signstead 均使用指定 CA 校验证书和主机名。
   - **Unix 套接字**：将 `PGHOST` 设为套接字目录的绝对路径，设置 `PGSSLMODE=disable` 或取消设置，并取消 `PGPASSFILE` 和 `PGSSLROOTCERT`。使用本机 peer 或 trust 认证。

3. 在同一个 shell 运行以下命令。`--pg-env` 从导出的环境读取配置，跳过 `.env`。先清除 `PGHOSTADDR`、`PGSERVICE`、`PGPASSWORD` 和 `PGCHANNELBINDING` 等额外覆盖变量。

   ```bash
   unset DATABASE_URL DATABASE_URL_FILE
   (
     set -e
     bash scripts/restore-database.sh "$BACKUP_FILE" "$RESTORE_ADMIN_ROLE"
     "${SIGNSTEAD_BIN:-signstead}" --pg-env migrate
     "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery revoke-runtime
   )
   ```

   恢复脚本在建库前验证归档可读。导入失败时，导入事务会回滚，新建数据库仍在。若提交结果不明，保持隔离并核实。需要从头再来时，选用新的库名。

   `revoke-runtime` 会清除全库的会话、通行密钥流程、OIDC 与 MCP 请求、同意、授权码和令牌，以及尚未使用的认领和恢复凭据；同时撤销全部有效的个人访问令牌（使不透明个人令牌失效，并从 `/oauth/jwks` 移除 JWT 个人令牌的公钥），并删除尚未获批的动态注册客户端。它撤销待接受的邀请并保留历史，作废草稿或暂停项目中待验证的 TXT 和 HTTPS 探测并释放草稿的临时预留，同时保留已激活绑定以及暂停项目的冻结域名、Issuer 和验证方式。

   如撤销失败或结果不明，保持停服并单独重试撤销命令。实际变更会写入实例审计。再次检查已清理的数据库时，返回 `"changed":false`。

4. 如需找回实例控制台，在上一步成功后设置 `ADMIN_EMAIL`、导出 `SIGNSTEAD_ADMIN_HOST`，并在同一环境交互执行。用隔离 HTTPS 路由打开 30 分钟内有效的链接。

   ```sh
   "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery reset-console "$ADMIN_EMAIL"
   ```

### 验证后切回流量

1. 保留同一个 `--pg-env` 目标环境。导出匹配的 `SIGNSTEAD_KEK_DIR` 或 v1 的 `SIGNSTEAD_KEK_FILE`、`SIGNSTEAD_ADMIN_HOST`，以及部署所需的 `SIGNSTEAD_PROJECT_HOSTS`、`SIGNSTEAD_DOMAIN_DNS` 或 `SIGNSTEAD_UI_DIR`。使用未占用的回环端口启动。

   ```sh
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 "${SIGNSTEAD_BIN:-signstead}" --pg-env serve
   ```

2. 在另一终端运行 `curl --fail http://127.0.0.1:18082/readyz`。通过保留原始主机名的隔离 HTTPS 路由检查 Issuer、JWKS、控制台与成员登录、OIDC 和 MCP。
3. 对账备份点之后的角色、成员权限、禁用状态、密码、通行密钥及长效凭据变更。无法核实的账号或凭据先锁定或重置。逐一核对当前域名控制权、近期绑定或退役决定、DNS、证书和代理路由。
4. 为仍需验证的外部域名重新发起所需 TXT 和 HTTPS 探测。核实收件人后补发邀请和恢复链接。与接入方协调处理网站会话和业务 API 密钥。用户须重新授权 MCP 连接，并按需重新创建个人访问令牌（已撤销的 JWT 个人令牌公钥会立即从 JWKS 移除，取决于资源端的 JWKS 缓存刷新）。此前签发的 OIDC ID Token 和 OAuth 资源 JWT 访问令牌在 `exp` 到期前仍可在依赖方和资源服务端通过验签，签发后的有效期最长为 5 分钟。完成核对后再开放公网入口。

## 审计事件与保留策略

实例管理员可在**实例事件**查看实例级记录，也可从实例控制台查看各项目的审计日志。项目管理员从项目的 `/admin` 查看本项目记录。

可按操作前缀、结果、UTC 日期范围和 `correlation_id` 筛选。每次 JSON 导出最多 10,000 条，记录较多时按日期分批导出。同一数据库事务内写入的事件共享一个 `correlation_id`。

审计日志默认长期保留。清理前验证备份并导出需留存的记录。在维护窗口连接目标库，例如用 `psql -X -v ON_ERROR_STOP=1 -v cutoff=2025-01-01T00:00:00Z`，按同一个固定 UTC 截止时间先预览计数，再在事务中删除。

```sql
SELECT count(*) FROM audit_events WHERE created_at < :'cutoff'::timestamptz;

BEGIN;
DELETE FROM audit_events WHERE created_at < :'cutoff'::timestamptz;
```

删除数量符合预期时执行 `COMMIT;`，否则执行 `ROLLBACK;`。
