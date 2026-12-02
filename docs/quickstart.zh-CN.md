# 部署并登录第一个网站

[首页](../README.zh-CN.md) · [English](quickstart.md) · 简体中文

## 1. 配置 `.env` 并生成密钥

推送 `v*` 版本标签（例如 `git tag v0.1.0 && git push origin v0.1.0`）后，CI 会运行测试，将 `linux/amd64` 和 `linux/arm64` 双架构镜像发布到 Docker Hub，再将发布任务加入队列。发布任务会刷新远端 Git 标签、更新适用的浮动镜像标签，并根据提交历史自动生成发布说明和创建 GitHub Release。版本标签使用 `vMAJOR.MINOR.PATCH`，可附加符合 SemVer 的预发布后缀。为兼容 Docker 标签，请省略 `+build` 元数据。最高正式版本会更新 `geniucker/signstead:latest`，并标记为 GitHub Latest Release。可在 GitHub Actions 中手动运行旧标签来补发对应镜像并创建或更新 Release，`:latest` 和归属更高版本的浮动标签会保留。每次推送到 `main` 都会更新 `geniucker/signstead:edge`。

Compose 默认使用 `latest`，推荐在生产环境使用。如需使用开发构建（包括首个正式版发布前），可在 `.env` 中设置 `SIGNSTEAD_IMAGE=geniucker/signstead:edge`。如需固定发布版本或精确镜像，可将 `SIGNSTEAD_IMAGE` 设为版本标签或摘要引用（如 `geniucker/signstead@sha256:<digest>`）。

在部署服务器上克隆或解压项目，在包含 `compose.yaml` 的根目录创建 `.env` 并从该目录执行以下命令。

先将控制台主机名（`admin.example.org`）和项目登录主机名（`id.example1.com`）的 DNS A、AAAA 或 CNAME 记录指向部署入口，确保后续可签发可用的 HTTPS 证书。

在 `.env` 中设置 `SIGNSTEAD_ADMIN_HOST`：

```env
SIGNSTEAD_ADMIN_HOST=admin.example.org
```

`SIGNSTEAD_PROJECT_HOSTS` 为可选项（例如作为自管域名的逗号分隔建议列表）。仅当通过 DNS TXT 验证独立域名所有者提供的域名时，才需设置 `SIGNSTEAD_DOMAIN_DNS`（Signstead 可访问的可信递归解析器 `IP:TCP端口`，IPv6 用方括号括起来）。

两个应用端口默认仅绑定宿主机回环地址（`127.0.0.1`）：`SIGNSTEAD_ADMIN_PORT`（控制台宿主端口）默认为 `8080`，`SIGNSTEAD_AUTH_PORT`（项目登录宿主端口）默认为 `8081`。如果默认端口已被占用，可在 `.env` 中按需添加一组自选宿主端口：

```env
SIGNSTEAD_ADMIN_PORT=18080
SIGNSTEAD_AUTH_PORT=18081
```

确认宿主机已安装 Docker Compose（支持 `!reset`/`!override` 和 JSON 配置输出）、Bash、OpenSSL、Python 3（含 `os.link` 与 `os.unlink`）、GNU 兼容的 `stat -c` 以及 `mkdir`、`chmod`、`cat`、`wc`、`tr`，然后在仓库根目录初始化一次数据库凭据和密钥加密密钥（KEK）：

```sh
bash scripts/prepare-secrets.sh init
```

启动服务前，请先将 `secrets/signing_kek` 与恢复资料一起离线备份。保持 `secrets` 目录私密；如果已有的 `secrets` 目录是符号链接或存在组/其他用户权限，`init` 会直接拒绝且不会修改权限或写入文件。如果上次中断遗留了 `secrets/database_url.new` 或 `secrets/signing_kek.new`，`init` 会停止且不改动文件；在确认没有并发准备进程后，仅当确认该暂存路径是指向对应正式常规文件的硬链接时才可按确切路径删除并重试（保留任何无法确认的文件供核对）。

初始化成功并完成离线备份后，再启动服务：

```sh
docker compose up -d
```

如需从源码本地构建，运行 `docker build -t geniucker/signstead:local .`，并在启动 Compose 前于 `.env` 中设置 `SIGNSTEAD_IMAGE=geniucker/signstead:local`。

正常启动和升级会直接复用现有密钥，不要将首次启动与首次初始化并行执行。`init` 会接受完整可读的旧版目录布局而不做改动；如果 `secrets` 布局不完整，或者 `secrets` 目录不存在但所选 PostgreSQL 卷已存在，`init` 会直接停止而不会补齐缺失文件——此时请先恢复原始密钥再继续。

## 2. 检查容器健康并配置 Caddy

Signstead 在开启监听前会执行待应用的数据库迁移。通过容器回环地址上的 `8082` 端口检查存活与就绪状态：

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

在已有 `Caddyfile` 中加入以下两段站点配置，并将两个应用端口保持在宿主机回环地址上（控制台默认为 `8080`、项目登录默认为 `8081`；容器内的运维检查仍走 `8082`）。如果使用了上面的 `18080`/`18081` 示例，请将两处 `reverse_proxy` 对应改为 `127.0.0.1:18080` 和 `127.0.0.1:18081`。避免将含敏感信息的查询字符串写入日志，将 `admin.example.org` 和 `id.example1.com` 替换为你控制的主机名。Caddy 的 HTTP 上游默认保留 `Host`（见 [`reverse_proxy` 默认行为](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults)）。

```caddyfile
admin.example.org {
    reverse_proxy 127.0.0.1:8080
}

id.example1.com {
    reverse_proxy 127.0.0.1:8081
}
```

对于已有部署，修改 `.env` 中的端口后，在原项目目录沿用当前部署相同的 Compose 参数（如使用了显式 `-f` 覆盖文件或 `-p` 项目名则一并带上）运行 `docker compose up -d signstead` 使新的端口映射生效，并按现有方式重新加载改过的 Caddy 站点。对于使用 DNS TXT 的独立所有者域名，配置 Caddy 站点和验证 TXT 可以分别准备；TXT 验证成功后，Signstead 才会提供用于 HTTPS 激活的探测值。

## 3. 认领控制台

在终端运行引导命令，打开一次性 URL，填写管理员邮箱并设置、确认密码以完成控制台认领：

```sh
docker compose exec signstead signstead bootstrap-token
```

登录进入控制台后，即完成实例初始化。

## 4. 激活项目域名

每个项目使用你填写的确切登录主机名，例如第一个项目填 `id.example1.com`，第二个项目填 `id.example2.com`。第一个项目的签发方（issuer）是 `https://id.example1.com`。

- **自管域名（默认）**：由实例管理员在控制台创建并启用项目，直接填写自己的登录主机名（`id.example1.com`）并确认由自己控制且已配置好 HTTPS 路由与证书即可，无需 DNS TXT 或手工复制 HTTPS 探针（仍需在外部完成真实 DNS 指向、证书与反向代理配置）。
- **独立域名所有者**：按[自定义登录主机名](administration.zh-CN.md#自定义登录主机名)完成名称预留、TXT 发布与验证、HTTPS 探测和激活，然后继续下一步。

## 5. 邀请自己并登录第一个网站

1. 在实例台保留默认勾选的「启用后立即签发首个项目管理员邀请」。启用后，如果邀请由自己接受，选择「打开激活链接」。也可将链接私下交给受邀人。在项目登录域接受邀请后，进入 `https://id.example1.com/admin`。
2. 在「应用」中选择「添加应用 → 网页应用」，登记网站提供的确切 HTTPS 回调地址。如需在成员门户展示快捷入口，可填写「应用入口地址」。
3. 将显示的客户端 ID、仅显示一次的客户端密钥以及项目发现地址（`https://id.example1.com/.well-known/openid-configuration`）填入网站配置，使用带 `S256` 的授权码流程和 `client_secret_basic`。
4. 将该网站分配给自己的项目成员账号。
5. 从网站的登录入口发起登录，确认能够打开受保护页面。
6. 退出网站后，用新的隐私窗口直接打开受保护地址，确认会跳转登录或被拒绝访问。

实例操作请访问 `https://admin.example.org`，项目管理请访问 `https://id.example1.com/admin`。成员打开 `https://id.example1.com` 可查看账号资料、打开已配置入口地址的获准应用，并管理已保存的授权。

注册通行密钥时，打开**账号安全**并选择**添加通行密钥**。名称可以留空，由 Signstead 根据认证器或设备自动命名，之后可随时重命名。

接入 API 或 MCP 时，先在 **API 资源**中登记受保护的端点，再在**应用**中登记客户端并授予资源权限。从旧版本升级时，0026 迁移会保留原 ID 和现有连接。参阅[预注册 MCP 访问](integrations.zh-CN.md#预注册-mcp-访问)。
