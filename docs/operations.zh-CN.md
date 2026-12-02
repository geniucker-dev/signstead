# 实例运维

[首页](../README.zh-CN.md) · [English](operations.md) · 简体中文

## 升级到统一应用模型

推送 `v*` 版本标签（例如 `git tag v0.1.0 && git push origin v0.1.0`）后，CI 会运行测试，将 `linux/amd64` 和 `linux/arm64` 双架构镜像发布到 Docker Hub，再将发布任务加入队列。发布任务会刷新远端 Git 标签、更新适用的浮动镜像标签，并根据提交历史自动生成发布说明和创建 GitHub Release。版本标签使用 `vMAJOR.MINOR.PATCH`，可附加符合 SemVer 的预发布后缀。为兼容 Docker 标签，请省略 `+build` 元数据。最高正式版本会更新 `geniucker/signstead:latest`，并标记为 GitHub Latest Release。可在 GitHub Actions 中手动运行旧标签来补发对应镜像并创建或更新 Release，`:latest` 和归属更高版本的浮动标签会保留。每次推送到 `main` 都会更新 `geniucker/signstead:edge`。

生产环境建议使用默认的 `latest` 标签，或在 `.env` 中固定正式版本，例如 `SIGNSTEAD_IMAGE=geniucker/signstead:0.1.0`。如需使用开发构建（包括首个正式版发布前），可在 `.env` 中设置 `SIGNSTEAD_IMAGE=geniucker/signstead:edge`。

升级 Signstead 时，如果已固定版本或摘要，先更新 `.env` 中的 `SIGNSTEAD_IMAGE`，再执行 `docker compose pull signstead && docker compose up -d signstead`。仍使用从源码构建的旧 Compose 配置的部署，需先更新 `compose.yaml`。

对于已应用迁移 0023 的部署，迁移 0024 在同一个事务内回填应用父记录、逐字复制原回调地址并核对数据。现有网站客户端保留 ID、凭据和准入分配。现有 MCP 资源和客户端保留 ID、凭据、权限及连接。

0025 可从已应用 0023 或 0024 的数据库平滑升级，保留成员账号、issuer、签名密钥、应用、授权以及 OIDC 和 MCP 运行态。已有成员保留普通成员角色。保留的历史审计事件会记录可确认的操作者类型和邮箱。旧受托控制台账号被移除，未领取的旧项目邀请被撤销，尚未使用的旧成员恢复链接被清除。升级后，实例台会标记缺少有效项目管理员的已启用项目。签发并接受新邀请后，从 `https://id.example1.com/admin` 管理该项目。

## 重置控制台管理员

如果实例管理员无法登录，请在交互式终端中运行以下命令，并将 `admin@example.org` 替换为现有实例管理员的邮箱：

```sh
docker compose exec signstead signstead recovery reset-console admin@example.org
```

私下打开有效期为 30 分钟的链接，为指定实例管理员重置密码。普通模式下，签发链接时会撤销此前的控制台会话及待接受的控制台邀请，并保留现有通行密钥。如果认证器丢失或疑似受损，在命令末尾追加 `--revoke-passkeys`，立即撤销现有通行密钥、控制台会话和待接受的控制台邀请，同时撤销该实例管理员签发的未消费项目管理员邀请和应急恢复链接。完成密码重置后再注册新的认证器。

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

执行任何命令前，请先按当前部署选择对应路径：

- **仍在使用单文件 v1 的 Compose 部署**：前往[Compose 首次从 v1 切换至 v2](#compose-首次从-v1-切换至-v2)。
- **已使用密钥目录的 Compose 部署（含通过显式 `-f` 切换至仅剩 v2）**：前往[已通过显式 `-f` 切换的部署（含仅剩 v2）](#已通过显式--f-切换的部署含仅剩-v2)。
- **直接（非 Compose）部署**：按下方通用 `signstead key` CLI 步骤操作。

初始 `SIGNSTEAD_KEK_FILE` 为版本 1。轮换时需挂载只读密钥目录并设置 `SIGNSTEAD_KEK_DIR`。每个 `VERSION.key` 文件包含恰好 32 字节随机数据。保持每个版本号与原始字节严格对应，并将源文件保存在离线备份中。

请在维护窗口操作。升级前停止 0016 之前的服务实例，并在重加密期间保持停止。为运维 CLI 挂载新旧两个版本的密钥，通过 `kek-status` 读取当前修订号（revision），然后对同一数据库执行 `rewrap`（例如在修订号 0 将版本 1 切换至版本 2）：

```sh
signstead key kek-status
signstead key rewrap 1 2 0
signstead key kek-status
```

`rewrap` 会在单个事务中更新加密的签名密钥、待处理的 DNS 验证值、通行密钥填充以及当前策略。如果执行失败或结果不确定，使用相同的源版本、目标版本和修订号重试。成功后，在当前转换仍有效时再次执行同一命令只会校验目标版本，不会重复写入；如果修订号已变化，旧命令会失败，此时需先读取新的修订号并确认当前版本再决定下一步操作。例如上述切换成功后，使用两个原始文件主动回退需执行 `signstead key rewrap 2 1 1`，后续再从 1 切到 2 则使用修订号 2。切勿在已注册的版本号下替换不同的字节内容。

使用目标版本密钥重启服务，检查就绪状态，登录一个依赖方网站，并确认所有待处理的 TXT 交接。验证完成后，从在线挂载中移除源版本密钥，备份数据库，并将匹配的活动 KEK 版本离线保存。0016 之后的首次启动或重加密时，已初始化的 0014 安装会保留原有的派生通行密钥填充，全新安装或从 0013 及更早版本直接升级则会生成一次独立填充；现有通行密钥凭据在该一次性变更中保持有效，后续重加密会保留该填充。

### Compose 首次从 v1 切换至 v2

如果当前 Compose 部署已在使用密钥目录（含仅剩 v2），请跳过本节，直接前往[已通过显式 `-f` 切换的部署（含仅剩 v2）](#已通过显式--f-切换的部署含仅剩-v2)。

以下两个 Compose 分支均要求宿主机已安装 Docker Compose（支持 `!reset`/`!override` 和 JSON 配置输出）、Bash、OpenSSL、Python 3（含 `os.link` 与 `os.unlink`）、GNU 兼容的 `stat -c` 以及 `mkdir`、`chmod`、`cat`、`wc`、`tr`、`cmp`。保持外层 `secrets` 目录私密（真实目录且无组/其他用户权限），并使用有权限读取这些文件的宿主机身份执行准备和离线备份（不要为通过检查而放宽正常的属主/属组权限）。如果上次中断遗留了 `secrets/database_url.new`、`secrets/signing_kek.new`、`secrets/kek/1.key.new` 或 `secrets/kek/2.key.new`，脚本会停止且不改动文件；在确认没有并发准备进程后，仅当确认该暂存路径是指向对应正式常规文件的硬链接时才可按确切路径删除并重试（保留任何无法确认的文件供核对）。

在原始 `secrets/signing_kek` 仍完整可用时，于部署目录执行：

```sh
bash scripts/prepare-secrets.sh prepare-kek-directory
```

离线保存两把 KEK 的副本。对于使用默认文件查找的原始服务配置，运行以下脚本生成持久的 `compose.override.yaml`（如果已存在覆盖文件、自定义 Compose 选择或自定义服务密钥列表，脚本会拒绝写入）：

```sh
bash scripts/prepare-secrets.sh write-kek-override
```

对于已定制的部署，请将变更合并到常规生效的 Compose 文件中：移除 `SIGNSTEAD_KEK_FILE`（或在覆盖文件中使用 `!reset null`）和旧版 `signing_kek` 密钥挂载，添加 `SIGNSTEAD_KEK_DIR=/run/signstead-kek`，并将 `./secrets/kek` 以只读方式绑定挂载到该路径。如果使用 `secrets: !override`，必须保留**所有**非 KEK 密钥及其 `source`、`target` 等选项。保留原有的项目名称、数据库卷、环境变量、网络和 `.env` 配置，并在继续前持久化完整的 Compose 文件选择。

先执行 `docker compose pull signstead` 拉取配置指定的镜像，确保其中包含 `signstead key check-files`。然后在使用持久项目配置的普通终端中，**先**运行无数据库的 `check-kek-directory 1 2`（以服务真实 UID 验证生效的 Compose 模型和密钥文件可读）；如果检查失败，保持旧服务继续运行：

```sh
bash scripts/prepare-secrets.sh check-kek-directory 1 2
```

`check-kek-directory 1 2` 成功后，停止本 Compose 项目的 `signstead` 服务：

```sh
docker compose stop signstead
```

逐个停止也使用同一数据库的其他旧 Signstead 实例，确认全部已停后再继续查询 `key kek-status`（该命令会在查询策略前执行迁移）：

```sh
docker compose run --rm --no-deps --pull never -T signstead key kek-status
```

如果 `key kek-status` 报告版本 1、修订号 0，执行重加密并重建 Signstead（如果结果不确定，先核对当前策略；若目标版本与下一修订号已就绪，直接继续重建而无需再次重加密）：

```sh
(
  set -e
  docker compose run --rm --no-deps --pull never -T signstead key rewrap 1 2 0
  docker compose up -d --no-deps --force-recreate signstead
)
```

在新的普通终端中，**先**运行[检查容器健康并配置 Caddy](quickstart.zh-CN.md#2-检查容器健康并配置-caddy)并验证一次原账号登录及待处理的 TXT 交接，**再**退役在线版本 1。核实两份离线原件、当前活动版本以及本次转换一致后，在删除两个明确的在线 v1 路径（`secrets/kek/1.key` 和 `secrets/signing_kek`）前再次运行 `check-kek-directory 1 2`，随后检查版本 2 并用常规命令重建服务，重复就绪和登录检查：

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 1 2
  rm -f -- secrets/kek/1.key secrets/signing_kek
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose up -d --no-deps --force-recreate signstead
)
```

版本 1 请随旧备份一起离线保留。

### 已通过显式 `-f` 切换的部署（含仅剩 v2）

不要运行 `prepare-kek-directory`、生成新密钥、取回 v1 或重新加密。先在已知有效的原 `-f` 与 `-p` 组合下记录当前活动版本（如果兼容的运行中服务报告了 `revision`，一并记录并比对；若无此字段，则记录当前活动版本、项目/卷身份以及就绪状态，待升级后再读取首个 `revision`——不要在 schema 不确定的旧库上调用新二进制）。

确认满足[Compose 首次从 v1 切换至 v2](#compose-首次从-v1-切换至-v2)中的宿主机工具与私有 `secrets` 目录前提。在 `.env` 中就地持久化原有的完整 Compose 文件列表、顺序和分隔符（例如 `COMPOSE_FILE=compose.yaml:compose.kek-dir.yaml`），如果此前通过 `-p` 指定过项目名称，同时在 `.env` 中持久化对应的 `COMPOSE_PROJECT_NAME`，保留原有项目名称、其他 `.env` 设置、自定义密钥 `target` 和数据库卷。

在使用该持久配置的全新普通终端中，先核对当前项目与数据库卷就是之前记录的那一组，再执行 `docker compose pull signstead` 拉取配置指定的镜像，以获取 `signstead key check-files`。先运行无数据库的 `check-kek-directory 2` 预检（检查失败会保持现有服务继续运行），再停止本 Compose 项目的 `signstead` 服务；任一步骤失败都不得继续：

```sh
(
  set -e
  bash scripts/prepare-secrets.sh check-kek-directory 2
  docker compose stop signstead
)
```

逐个停止也使用同一数据库的其他旧 Signstead 实例，确认全部已停后再继续重建服务：

```sh
docker compose up -d --no-deps --force-recreate signstead
```

检查内部就绪状态、确认活动密钥版本未变（若旧服务曾报告 `revision` 则比对旧值，否则记录迁移后的首个 `revision`），核对原项目、数据库卷与签发方，并完成一次新登录。离线版本 1 保持离线。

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
2. 在装有 Bash、匹配版本的 `signstead` 可执行文件（位于 `PATH` 或通过 `SIGNSTEAD_BIN` 导出绝对路径）、PostgreSQL 客户端工具（`psql`、`createdb`、`pg_restore`）、GPG、`mktemp` 与 `rm` 的宿主机上（运行容器内不含这些宿主机恢复工具），从匹配版本的源码或发行根目录运行（或在隔离目录中使用 `scripts/restore-database.sh` 的绝对路径），指向隔离 PostgreSQL 实例中的**新建**数据库。维护角色（`RESTORE_ADMIN_ROLE`）必须能连接 `postgres` 库、创建属主为 `PGUSER` 的数据库，并在 PostgreSQL 16+ 上能够 `SET ROLE` 到 `PGUSER`。

   在当前 shell 中赋值 `BACKUP_FILE` 和 `RESTORE_ADMIN_ROLE`，并导出以下变量使子进程可见：

   - **TCP**：执行 `export PGHOST PGPORT PGDATABASE PGUSER PGSSLMODE=verify-full PGSSLROOTCERT PGPASSFILE TMPDIR`（如未在 `PATH` 中，另行 `export SIGNSTEAD_BIN`）。`PGSSLROOTCERT` 须为可读 PEM CA 文件，`PGHOST` 为证书匹配的主机名或 IP，`PGPASSFILE` 为专用私有常规文件（权限 `0600`，LF 换行，字面 `:` 或 `\` 用 `\` 转义），仅包含 `RESTORE_ADMIN_ROLE` 在 `postgres` 库和 `PGUSER` 在 `PGDATABASE` 库的精确条目（避免通配行）。本次 TCP 恢复中，libpq 工具、`signstead --pg-env` 命令以及后续 `serve` 新建连接均只信任 `PGSSLROOTCERT` 文件内的 CA，并校验 `PGHOST`。
   - **Unix 套接字**：执行 `export PGHOST PGPORT PGDATABASE PGUSER TMPDIR`，将 `PGHOST` 设为绝对路径的套接字目录、`export PGSSLMODE=disable`（或不设），并 `unset PGPASSFILE PGSSLROOTCERT`，使用本机 peer 或 trust 认证。

   `TMPDIR` 须位于有足够空间容纳单个解密归档的私有受保护文件系统。恢复脚本会先将归档解密到私有临时目录并验证 `pg_restore` 可读取其清单，确认后再建库导入，并在正常退出或捕获信号时删除明文（强杀或宿主机崩溃可能遗留该私有临时目录）。

   取消设置 `DATABASE_URL` 与 `DATABASE_URL_FILE`（`--pg-env` 模式下 Signstead 会跳过 `.env`，并拒绝 `PGHOSTADDR`、`PGSERVICE`、`PGPASSWORD`、`PGCHANNELBINDING` 等不受支持的覆盖变量），然后在同一目标环境中执行恢复、迁移与运行时撤销：

   ```bash
   unset DATABASE_URL DATABASE_URL_FILE
   (
     set -e
     bash scripts/restore-database.sh "$BACKUP_FILE" "$RESTORE_ADMIN_ROLE"
     "${SIGNSTEAD_BIN:-signstead}" --pg-env migrate
     "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery revoke-runtime
   )
   ```

   目标库若已存在会直接停止建库。`scripts/restore-database.sh` 会创建新库；如果 `pg_restore` 在单事务中失败，本次归档导入会整体回滚，新建库本身保留（若连接中断导致提交结果不明，保持公网入口关闭并核实）。如需从头恢复，改用新的目标库名。`signstead --pg-env recovery revoke-runtime` 作用于整个选定数据库：它会清除恢复库中的 Signstead 会话、通行密钥流程状态、OIDC 请求、授权码、访问令牌与已保存的网站同意记录、MCP 请求、授权同意记录、MCP 授权码、访问令牌与刷新令牌以及待处理的认领和密码恢复凭据；撤销未接受的成员和管理员邀请（保留历史记录）；同时仅针对确实存在待验证状态的草稿或已暂停项目作废待验证的 TXT 和 HTTPS 探测，释放草稿的临时域名预留，并保留活跃绑定以及已暂停项目的冻结域名、签发方和验证方式（存在待验证状态的项目，即使备份中的证明尚未过期，也需从新的 TXT/探测步骤重新开始验证）。该命令会报告是否发生变更，并在实际变更时（包括仅域名变更）记录一条不含秘密数据的实例审计事件。如果失败或结果不确定，在所有 Signstead 进程保持停止的状态下重试；对已清理的数据库重试成功时会返回 `"changed":false`。

   仅在上述恢复、迁移和撤销块整体成功后，如需重置已有实例管理员密码，在同一 `--pg-env` 目标环境中导出隔离的 `SIGNSTEAD_ADMIN_HOST` 并设置 `ADMIN_EMAIL` 后交互执行（不要捕获输出，在 30 分钟内通过隔离 HTTPS 入口使用链接）：

   ```sh
   "${SIGNSTEAD_BIN:-signstead}" --pg-env recovery reset-console "$ADMIN_EMAIL"
   ```

3. 导出匹配的 KEK 路径（`SIGNSTEAD_KEK_DIR` 或原始版本 1 的 `SIGNSTEAD_KEK_FILE`，见[使用新 KEK 版本重加密存储](#使用新-kek-版本重加密存储)）、`SIGNSTEAD_ADMIN_HOST` 以及已配置的 `SIGNSTEAD_PROJECT_HOSTS` 或 `SIGNSTEAD_DOMAIN_DNS`（若构建后的前端不在 `frontend/dist`，另行导出 `SIGNSTEAD_UI_DIR`），并在**同一 `--pg-env` 目标环境**下于未占用的回环端口启动 Signstead：

   ```sh
   SIGNSTEAD_ADMIN_LISTEN=127.0.0.1:18080 SIGNSTEAD_AUTH_LISTEN=127.0.0.1:18081 \
     SIGNSTEAD_OPS_LISTEN=127.0.0.1:18082 "${SIGNSTEAD_BIN:-signstead}" --pg-env serve
   ```

   在另一个终端运行 `curl --fail http://127.0.0.1:18082/readyz`（Compose 部署见[检查容器健康并配置 Caddy](quickstart.zh-CN.md#2-检查容器健康并配置-caddy)）。验证保留的签发方和 JWKS，并通过使用原始确切主机名的私有 HTTPS 路由检查控制台与成员登录、OIDC 和 MCP。

4. 核对备份之后发生的变更：管理员角色、项目成员与权限、已停用账号、密码与通行密钥变更，以及轮换或吊销过的长效客户端、资源或签名密钥；无法核实的凭据或账号先锁定或重置。逐一核查各登录域名的当前控制权、最近的域名绑定与永久退役决定、DNS、TLS、HTTPS 路由和 CDN 映射。活跃项目恢复后保留原有绑定，无需重新认领；已暂停的自管域名项目由运维者手动核对路由与证书后直接恢复；已暂停或待验证的独立所有者项目则需重新完成所需 TXT 与 HTTPS 探测。核实接收人后重新签发所需邀请和恢复链接。
5. 重新开放公网入口前，与各依赖方网站协调。网站会话和业务 API 密钥独立于 Signstead，已签发的 ID 令牌在过期前仍可能通过验证。用户需要重新建立 MCP 连接并再次授予同意。

## 审计事件与保留策略

实例管理员可在**实例事件**查看实例级事件，并在实例台的项目**审计日志**查看该项目保留的事件。项目管理员在项目域的 `/admin` 查看本项目审计。支持按操作前缀、结果、起止 UTC 日期或关联 ID 筛选。JSON 导出最多包含 10,000 条匹配事件，提供当时记录的操作者和主体类型。离线策略事件还会包含公开的 `client_id/resource_id`。数据量更大时请缩小筛选范围。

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
