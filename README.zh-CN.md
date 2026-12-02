# Signstead

[English](README.md) · 简体中文

Signstead 是用 Rust 和 PostgreSQL 构建的自托管身份与授权服务。服务端以单个二进制运行，无需 Redis。管理员可在后台签发邀请和恢复链接，无需配置外部 SMTP 即可上线。

- 为网站、原生应用和命令行工具提供按项目隔离的 OIDC 登录，支持密码和通行密钥（Passkey）。
- 为 API 和 MCP 服务提供按权限范围授权的 OAuth 2.0 访问和令牌自省。
- 控制台与成员门户支持简体中文和英文。

## 实例与项目

| 服务入口 | 地址与默认宿主机端口 | 用途 |
| --- | --- | --- |
| 实例控制台 | `https://admin.example.org` · `127.0.0.1:8080` | 实例管理员创建项目、绑定和验证域名、启停项目，并处理管理员交接和应急恢复。 |
| 项目成员门户 | `https://id.example1.com` · `127.0.0.1:8081` | 成员在此登录、管理密码和通行密钥、查看活跃会话、打开已分配的应用以及解除授权连接。 |
| 项目后台 | `https://id.example1.com/admin` · 与成员门户共用监听端口 | 项目管理员查看总览，配置应用、API 资源与权限范围，管理成员、邀请与用户组，并查询审计日志。 |

每个项目都有独立的 HTTPS 登录主机名、OIDC Issuer、成员目录、通行密钥 RP ID 和 RS256 签名密钥。

## 快速开始

在部署目录设置控制台主机名并初始化密钥。

```sh
printf '%s\n' 'SIGNSTEAD_ADMIN_HOST=admin.example.org' > .env
bash scripts/prepare-secrets.sh init
```

先将 `secrets/signing_kek` 离线备份，并保持 `secrets/` 权限为 `0700`，再启动服务并生成控制台认领链接。

```sh
docker compose up -d
docker compose exec signstead signstead bootstrap-token
```

**按[快速开始](docs/quickstart.zh-CN.md)完成部署**，其中包含 DNS、HTTPS、密钥离线备份和首次网站登录的完整步骤。

## 文档导航

| 场景 | 指南 |
| --- | --- |
| 部署实例 | [配置 Caddy 并检查服务](docs/quickstart.zh-CN.md#2-配置-caddy-并检查服务) |
| 管理项目 | [验证登录域名](docs/administration.zh-CN.md#自定义登录域名) · [暂停或退役项目](docs/administration.zh-CN.md#暂停恢复与永久停用) · [交接项目管理员](docs/administration.zh-CN.md#管理员权限与项目交接) · [邀请或停用成员](docs/administration.zh-CN.md#成员与用户组) |
| 接入应用和服务 | [OIDC 网站](docs/integrations.zh-CN.md#第一方-oidc-网站) · [原生与命令行应用](docs/integrations.zh-CN.md#原生与命令行应用) · [New API rc.52](docs/integrations.zh-CN.md#new-api-rc52) · [MCP 与受保护的 API](docs/integrations.zh-CN.md#mcp-与受保护的-api) |
| 维护和恢复实例 | [版本与升级](docs/operations.zh-CN.md#版本与升级) · [轮换签名密钥](docs/operations.zh-CN.md#轮换项目签名密钥) · [轮换 KEK](docs/operations.zh-CN.md#使用新-kek-版本重加密存储) · [备份与隔离恢复](docs/operations.zh-CN.md#备份与隔离恢复) · [审计保留](docs/operations.zh-CN.md#审计事件与保留策略) |
| 查阅实现原理 | [系统架构与安全设计](docs/design.md#产品定位与隔离边界) |

## 本地开发与测试

```sh
cargo test --locked
(cd frontend && bun install --frozen-lockfile && bun test && bun run build)
```

如需运行数据库集成测试，将 `SIGNSTEAD_TEST_DATABASE_URL` 指向一次性 PostgreSQL 数据库，授予测试角色创建 schema 的权限，然后重新运行 Rust 测试。

浏览器测试需要 Bun、PostgreSQL 客户端工具、OpenSSL、`script` 和 Playwright Chromium。可传入测试文件路径，只运行指定套件。

```sh
(cd frontend && bun --bun x playwright install chromium --only-shell)
tests/run-e2e.sh
tests/run-e2e.sh e2e/applications.spec.mjs --workers=1
```

Linux 上的窗口焦点测试使用完整版 Chromium 和 Xvfb。

```sh
(cd frontend && bun --bun x playwright install chromium --no-shell)
for suite in console-focus authorization-native; do
  SIGNSTEAD_X11_FOCUS_DRIVER="$PWD/frontend/e2e/focus-window.py" \
    xvfb-run -a tests/run-e2e.sh "e2e/$suite.spec.mjs" --headed --workers=1 || exit 1
done
```

## 第三方许可证

| 组件 | 许可证与源码 |
| --- | --- |
| `webauthn-rs 0.6.2` | MPL-2.0 · [上游发布源码](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d) |
| `crypto-glue 0.2.3` | MPL-2.0 · [上游源码归档](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) |
| 随仓库分发的 SQLx 0.8.6 修改版 | `MIT OR Apache-2.0` · [sqlx-core](vendor/sqlx-core-0.8.6) · [sqlx-postgres](vendor/sqlx-postgres-0.8.6) |

SQLx 上游归档的校验和见 [patches/sqlx-0.8.6.sha256](patches/sqlx-0.8.6.sha256)。可用 [tests/check-sqlx-vendor.sh](tests/check-sqlx-vendor.sh) 对照缓存归档验证源码。
