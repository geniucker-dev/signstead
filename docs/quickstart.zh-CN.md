# 部署并登录第一个网站

[首页](../README.zh-CN.md) · [English](quickstart.md) · 简体中文

## 1. 配置 `.env` 并生成密钥

先将控制台主机名（`admin.example.org`）和预留的项目主机名（`id.example1.com`）的 DNS A、AAAA 或 CNAME 记录指向部署入口，确保后续可签发可用的 HTTPS 证书。

在 `.env` 中设置 `SIGNSTEAD_ADMIN_HOST` 和 `SIGNSTEAD_PROJECT_HOSTS`（多个项目主机名用英文逗号分隔）：

```env
SIGNSTEAD_ADMIN_HOST=admin.example.org
SIGNSTEAD_PROJECT_HOSTS=id.example1.com
```

仅将需要通过 DNS TXT 验证的域名排除在 `SIGNSTEAD_PROJECT_HOSTS` 之外，其他预留域名可以保留在列表中。如果打算使用 DNS TXT 验证自定义域名，同时在 `.env` 中将 `SIGNSTEAD_DOMAIN_DNS` 设为 Signstead 可访问的可信递归解析器 IP 地址和 TCP 端口（IPv6 地址用方括号括起来）。

安装 Docker Compose，然后在仓库根目录生成一次数据库凭据和密钥加密密钥（KEK）并启动服务。这些密钥只生成一次，重启或升级时切勿覆写，直接复用即可：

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

保持 `secrets` 目录私密。Compose 会将 `database_url` 和 `signing_kek` 以只读方式挂载给非 root 应用进程。请将 `signing_kek` 与恢复资料一起离线备份。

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

为每个确切的公网主机名配置 [HTTPS 入口](https://caddyserver.com/docs/caddyfile/options#strict_sni_host)，并将两个应用端口（控制台 `8080`、项目登录 `8081`）保持在回环地址上。避免将含敏感信息的查询字符串写入日志。将 `admin.example.org` 和 `id.example1.com` 替换为你控制的主机名。

```caddyfile
{
    servers {
        strict_sni_host on
    }
}

admin.example.org {
    reverse_proxy 127.0.0.1:8080 {
        header_up Host admin.example.org
    }
}

id.example1.com {
    reverse_proxy 127.0.0.1:8081 {
        header_up Host id.example1.com
    }
}
```

如果使用 DNS TXT 验证自定义项目域名，请等 TXT 验证通过后再在 Caddy 中启用该项目的 HTTPS 站点。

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
