# Signstead

[English](README.md) · 简体中文

Signstead 为 OIDC 应用提供按项目隔离的统一登录，为 API 和 MCP 服务提供 OAuth 授权。项目管理员在**应用**中管理 OAuth 客户端和回调地址，在 **API 资源**中管理受保护的服务、权限范围和成员准入。每个项目拥有独立的 HTTPS 登录域名、成员目录和签名密钥。

控制台与成员门户默认跟随浏览器语言，支持英语和简体中文，也可在语言菜单中锁定语言。

实例台负责项目域名、生命周期、首位管理员交接和应急访问。项目管理员通过项目账号登录 `https://id.example1.com/admin`。项目后台提供**总览**、**应用**、**API 资源**、**成员与邀请**、**用户组**和**审计日志**。

## 快速开始

要部署 Signstead 并完成首个网站登录，需要准备 Docker Compose、控制台主机名、项目登录主机名、HTTPS 入口以及一个待接入的网站。

- [部署并登录第一个网站](docs/quickstart.zh-CN.md)

## 常用任务

- **域名与生命周期**：[绑定或验证项目域名](docs/administration.zh-CN.md#自定义登录主机名) · [暂停或恢复项目](docs/administration.zh-CN.md#暂停或恢复项目)
- **管理员与成员**：[邀请管理员与交接项目](docs/administration.zh-CN.md#管理员与项目交接) · [邀请与停用成员](docs/administration.zh-CN.md#成员邀请与停用) · [通行密钥与账号恢复](docs/administration.zh-CN.md#通行密钥与账号恢复)
- **集成接入**：[接入 OIDC 网站](docs/integrations.zh-CN.md#第一方-oidc-网站) · [配置 New API rc.52](docs/integrations.zh-CN.md#new-api-rc52) · [配置预注册 MCP 访问](docs/integrations.zh-CN.md#预注册-mcp-访问)
- **实例运维**：[重置控制台管理员](docs/operations.zh-CN.md#重置控制台管理员) · [轮换项目签名密钥](docs/operations.zh-CN.md#轮换项目签名密钥) · [使用新 KEK 版本重加密存储](docs/operations.zh-CN.md#使用新-kek-版本重加密存储) · [备份与隔离恢复](docs/operations.zh-CN.md#从备份恢复实例) · [审计事件与保留策略](docs/operations.zh-CN.md#审计事件与保留策略)

## 本地验证

运行 Rust 测试并构建两个前端包：

```sh
cargo test --locked
(cd frontend && bun test && bun run build)
```

将 `SIGNSTEAD_TEST_DATABASE_URL` 指向测试角色可创建 schema 的临时 PostgreSQL 数据库，即可一并运行迁移和 OAuth 集成测试。测试会创建独立 schema、将带存量数据的 0023 经 0024、0025 升级至 0026，并调用控制台与项目路由。0026 保留已登记的客户端 ID、资源 ID、回调地址、密钥和现有连接，并允许一个客户端访问多个资源。

浏览器测试需要 Rust、Bun 1.4.3、PostgreSQL 命令行工具、OpenSSL 和 `script`。Bun 同时运行测试执行器和本地依赖方。先安装固定版本的 Playwright 浏览器，再在仓库目录运行测试：

```sh
(cd frontend && bun install --frozen-lockfile && bun --bun x playwright install chromium --only-shell)
for suite in website applications members keys client-secrets runtime-recovery account-security project-profile audit-events security-context domain-recovery operator-domain-binding operator-domain-upgrade; do
  CARGO_BUILD_JOBS=1 tests/run-e2e.sh "e2e/$suite.spec.mjs" --workers=1 || exit 1
done
```

两套原生窗口焦点测试需要完整的 Chromium、Xvfb 和 X11 焦点驱动。请使用以下命令分别运行。

```sh
(cd frontend && bun --bun x playwright install chromium --no-shell)
for suite in console-focus authorization-native; do
  SIGNSTEAD_X11_FOCUS_DRIVER="$PWD/frontend/e2e/focus-window.py" \
    CARGO_BUILD_JOBS=1 xvfb-run -a tests/run-e2e.sh "e2e/$suite.spec.mjs" --headed --workers=1 || exit 1
done
```

每个测试套件需单独调用，以使用全新实例。每次调用都会创建私有的临时 PostgreSQL 集群、测试 TLS 证书、两个项目主机以及基于临时 SQLite 数据库的本地 OIDC 依赖方；本地测试网站使用合成数据检查登录以及对受保护页面和数据接口的直接访问，独立于合成的 MCP 资源与测试客户端。仅运行网站套件时，直接执行 `tests/run-e2e.sh` 即可。恢复套件还需要 GnuPG：它会加密备份转储，恢复到第二个临时 PostgreSQL 集群，并在撤销运行时凭据后切换测试夹具到该库。如有需要，可在运行脚本中设置 `PG_BIN`、`BUN` 或 `SIGNSTEAD_TEST_*` 端口。

## 第三方许可

Signstead 使用基于 MPL-2.0 许可的 [webauthn-rs 0.6.2](https://docs.rs/crate/webauthn-rs/0.6.2)。该库及相关 WebAuthn crate 的发布源码位于 [上游仓库](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d)。传递依赖 [crypto-glue 0.2.3 源码包](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) 为 `Cargo.lock` 中固定的未修改版本，采用 [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/) 许可。所选 RustCrypto 后端使用现有的 Rust 镜像。

Signstead 还包含基于 `MIT OR Apache-2.0` 许可（可任选其一）修改的 SQLx 0.8.6 crate 副本（[`sqlx-core`](vendor/sqlx-core-0.8.6) 与 [`sqlx-postgres`](vendor/sqlx-postgres-0.8.6)），上游归档校验和记录在 [`patches/sqlx-0.8.6.sha256`](patches/sqlx-0.8.6.sha256)。维护者可使用 [`tests/check-sqlx-vendor.sh`](tests/check-sqlx-vendor.sh) 对照本地缓存 crate 复核该目录。
