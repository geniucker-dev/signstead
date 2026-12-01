# 部署并登录第一个网站

[首页](../README.zh-CN.md) · [English](quickstart.md) · 简体中文

## 1. 配置 `.env` 并生成密钥

当前 Compose 从源码构建。在部署服务器上克隆或解压项目，在包含 `compose.yaml` 的根目录创建 `.env` 并从该目录执行以下命令。

先将控制台主机名（`admin.example.org`）和预留的项目主机名（`id.example1.com`）的 DNS A、AAAA 或 CNAME 记录指向部署入口，确保后续可签发可用的 HTTPS 证书。

在 `.env` 中设置 `SIGNSTEAD_ADMIN_HOST` 和 `SIGNSTEAD_PROJECT_HOSTS`（多个项目主机名用英文逗号分隔）：

```env
SIGNSTEAD_ADMIN_HOST=admin.example.org
SIGNSTEAD_PROJECT_HOSTS=id.example1.com
```

两个应用端口默认仅绑定宿主机回环地址（`127.0.0.1`）：`SIGNSTEAD_ADMIN_PORT`（控制台宿主端口）默认为 `8080`，`SIGNSTEAD_AUTH_PORT`（项目登录宿主端口）默认为 `8081`。如果默认端口已被占用，可在 `.env` 中按需添加一组自选宿主端口：

```env
SIGNSTEAD_ADMIN_PORT=18080
SIGNSTEAD_AUTH_PORT=18081
```

部署者自己管理的域名可预先列入 `SIGNSTEAD_PROJECT_HOSTS` 直接确认；其他人提供的域名则由能修改 DNS 的人添加项目专属 TXT 记录来确认绑定。两种方式可同时使用，最后都需要完成 HTTPS 检查。如果打算使用 DNS TXT 验证自定义域名，同时在 `.env` 中将 `SIGNSTEAD_DOMAIN_DNS` 设为 Signstead 可访问的可信递归解析器 IP 地址和 TCP 端口（IPv6 地址用方括号括起来）。

确认宿主机已安装 Docker Compose（支持 `!reset`/`!override` 和 JSON 配置输出）、Bash、OpenSSL、Python 3（含 `os.link` 与 `os.unlink`）、GNU 兼容的 `stat -c` 以及 `mkdir`、`chmod`、`cat`、`wc`、`tr`，然后在仓库根目录初始化一次数据库凭据和密钥加密密钥（KEK）：

```sh
bash scripts/prepare-secrets.sh init
```

启动服务前，请先将 `secrets/signing_kek` 与恢复资料一起离线备份。保持 `secrets` 目录私密；如果已有的 `secrets` 目录是符号链接或存在组/其他用户权限，`init` 会直接拒绝且不会修改权限或写入文件。如果上次中断遗留了 `secrets/database_url.new` 或 `secrets/signing_kek.new`，`init` 会停止且不改动文件；在确认没有并发准备进程后，仅当确认该暂存路径是指向对应正式常规文件的硬链接时才可按确切路径删除并重试（保留任何无法确认的文件供核对）。

初始化成功并完成离线备份后，再启动服务：

```sh
docker compose up -d --build
```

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

对于已有部署，修改 `.env` 中的端口后，在原项目目录运行 `docker compose up -d signstead` 使新的端口映射生效，并按现有方式重新加载改过的 Caddy 站点。对于自定义项目域名，配置 Caddy 站点和验证 DNS TXT 可以分别准备；TXT 验证成功后，Signstead 才会提供用于 HTTPS 激活的探测值。

## 3. 认领控制台

在终端运行引导命令，打开一次性 URL，填写管理员邮箱和密码完成控制台认领：

```sh
docker compose exec signstead signstead bootstrap-token
```

登录进入控制台后，即完成实例初始化。

## 4. 激活项目域名

每个项目使用你填写的确切登录主机名，例如第一个项目填 `id.example1.com`，第二个项目填 `id.example2.com`。第一个项目的签发方（issuer）是 `https://id.example1.com`。

- **使用预留主机名**：在控制台创建项目并选择 `id.example1.com`。通过公网 HTTPS 访问探测地址，在浏览器中核对证书和确切主机名，复制探测响应值并提交到控制台以激活签发方。
- **使用自定义域名**：按[自定义登录主机名](administration.zh-CN.md#自定义登录主机名)完成名称预留、TXT 发布与验证、HTTPS 配置和激活，然后继续下一步。

## 5. 邀请自己并登录第一个网站

1. 在「成员与邀请」中输入自己的邮箱，生成并复制邀请链接（Signstead 不会自动发送邮件），然后在项目登录主机（`https://id.example1.com`）上打开链接接受邀请。
2. 在「应用」中登记网站提供的确切 HTTPS 回调 URL 和同源登录 URL，并确认信任该第一方网站。
3. 将显示的客户端 ID、仅显示一次的客户端密钥以及项目发现地址（`https://id.example1.com/.well-known/openid-configuration`）填入网站配置，使用带 `S256` 的授权码流程和 `client_secret_basic`。
4. 将该网站分配给自己的项目成员账号。
5. 从网站的登录入口发起登录，确认能够打开受保护页面。
6. 退出网站后，用新的隐私窗口直接打开受保护地址，确认会跳转登录或被拒绝访问。

打开 `https://admin.example.org` 可回到控制台。成员打开 `https://id.example1.com` 可查看自己的账号和获准访问的网站。
