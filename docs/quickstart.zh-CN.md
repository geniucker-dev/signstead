# 快速开始

[首页](../README.zh-CN.md) · [English](quickstart.md) · 简体中文

## 准备工作

- 安装 Docker Compose、Bash、OpenSSL 和 Python 3。
- 将两个域名解析到部署入口，例如控制台用 `admin.example.org`，首个项目用 `id.example1.com`。
- 准备 Caddy 或其他能为这两个域名提供 HTTPS 的反向代理。
- 准备一个支持 OIDC 的网站，用于验证登录。

## 1. 配置环境并初始化密钥

克隆仓库并复制环境变量模板。后续命令均在克隆后的目录中执行。

```sh
git clone https://github.com/geniucker-dev/signstead.git && cd signstead
cp .env.example .env
```

编辑 `.env`，将 `SIGNSTEAD_ADMIN_HOST` 设为控制台域名。Compose 默认使用 `geniucker/signstead:latest`，跟随最新正式版。如需使用 `main` 分支的开发构建，将 `SIGNSTEAD_IMAGE` 设为 `geniucker/signstead:edge`。

宿主机默认监听 `127.0.0.1:8080` 和 `127.0.0.1:8081`。端口冲突时，可在 `.env` 中设置对应的端口变量。`SIGNSTEAD_PROJECT_HOSTS` 可提供逗号分隔的主机名候选，`SIGNSTEAD_DOMAIN_DNS` 仅在验证外部所有者的域名时需要。

```sh
bash scripts/prepare-secrets.sh init
```

> [!IMPORTANT]
> 首次启动前，把 `secrets/signing_kek` 离线备份，并将 `secrets/` 的权限保持为 `0700`。已有数据库的密钥缺失时，从备份找回原件。

> [!NOTE]
> 初始化中断留下 `.new` 文件时，确认初始化进程已退出，且该文件与已发布文件互为硬链接，再删除残留并重试。

```sh
docker compose up -d
```

如需从源码构建，先运行 `docker build -t geniucker/signstead:local .`，再将 `SIGNSTEAD_IMAGE` 设为 `geniucker/signstead:local`。

## 2. 配置 Caddy 并检查服务

把两个站点加入 `Caddyfile`，替换为你的域名。若修改了宿主机端口，也要更新对应的代理地址。重新加载 Caddy 配置。

```caddyfile
admin.example.org {
    reverse_proxy 127.0.0.1:8080
}

id.example1.com {
    reverse_proxy 127.0.0.1:8081
}
```

Signstead 启动时自动执行待应用的数据库迁移。容器内的运维端口 `8082` 提供 `/healthz` 和 `/readyz`。两项检查成功时均返回 `204 No Content`。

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

## 3. 认领实例控制台

```sh
docker compose exec signstead signstead bootstrap-token
```

打开终端输出的一次性链接，填写首位实例管理员的邮箱并设置密码，然后登录控制台。

## 4. 创建项目并启用登录域名

在实例控制台创建项目，填入项目专用主机名 `id.example1.com`。其 OIDC Issuer 为 `https://id.example1.com`。

- **自管域名**适用于你直接管理 DNS 和 HTTPS 的域名。确认控制权、证书和代理路由后直接激活，无需添加 TXT 记录或提交探测值。
- **外部所有者的域名**按[自定义登录域名](administration.zh-CN.md#自定义登录域名)完成 TXT 验证和 HTTPS 探测。

## 5. 进入项目后台并接入网站

1. 激活时保留签发首位项目管理员邀请的选项。如果由你兼任项目管理员，直接打开邀请链接即可。也可将链接私下发给接任者。设置密码后，进入 `https://id.example1.com/admin`。
2. 选择 **应用 → 添加应用 → 网页应用**，登记精确的 HTTPS 回调地址。填写入口地址后，成员可从门户直接打开应用。
3. 将 Client ID、Client Secret 和发现地址 `https://id.example1.com/.well-known/openid-configuration` 填入网站配置。使用授权码流程、`S256` PKCE 和 `client_secret_basic`。Client Secret 使用服务端 KEK 加密保存，之后可在 `/admin` 验证身份后再次显示或复制（显示 30 秒后自动隐藏）。
4. 把应用分配给自己的项目账号，从网站发起 OIDC 登录，确认可以打开受保护页面。
5. 在网站退出后，用隐私窗口直接访问受保护的页面和数据接口，确认未登录访问会被拦截。

## 下一步

- 在成员门户的**账号安全**中添加通行密钥。名称留空即可按认证器或设备自动命名，之后可随时修改。[通行密钥与账号恢复](administration.zh-CN.md#通行密钥与账号恢复)
- [邀请成员并配置用户组](administration.zh-CN.md#成员与用户组)。
- [接入 MCP 服务和受保护的 API](integrations.zh-CN.md#mcp-与受保护的-api)。
