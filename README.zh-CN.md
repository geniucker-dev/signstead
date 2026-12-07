# Signstead

[English](README.md) · 简体中文

Signstead 是基于 Rust 与 PostgreSQL 构建的自托管多租户身份认证与授权服务（OIDC / OAuth 2.0），以单个二进制运行，无 Redis 等额外组件依赖，内置简体中文与英文界面。

- **统一登录（OIDC）**：为 Web 网站、桌面/移动原生应用和命令行工具提供单点登录，支持密码与通行密钥（Passkey）。
- **服务与工具授权（OAuth 2.0 / MCP）**：为后端 API 与 MCP 服务提供细粒度的权限范围（Scope）控制、刷新令牌轮换、实时令牌自省、签名 JWT（`at+jwt`）资源访问令牌、RFC 7591 动态客户端注册，以及限定权限范围的个人访问令牌。
- **多租户强隔离**：每个项目作为一个独立租户，拥有专属的 HTTPS 登录域名、OIDC Issuer、成员目录、Passkey RP ID 和 RS256 签名密钥。

## 多租户架构

Signstead 将实例级基础设施管理与租户内日常管理分离在两类入口上：

- **全局控制台**（如 `https://admin.example.org`）：供实例管理员创建项目、绑定与验证项目登录域名、启停项目，以及办理项目管理员交接与应急恢复。
- **项目登录域**（如 `https://id.example1.com`）：每个租户项目的独立入口。成员在根路径登录、管理密码与通行密钥、创建或撤销个人访问令牌、打开已授权应用；项目管理员在 `/admin` 下管理本项目的成员、用户组、OAuth 应用、API 资源与审计日志。

## 文档

首次部署请直接阅读 **[快速开始](docs/quickstart.zh-CN.md)**，按步骤完成环境初始化、反向代理配置与首个网站登录。

| 主题 | 内容 |
| --- | --- |
| [快速开始](docs/quickstart.zh-CN.md) | Docker Compose 部署、Caddy 反向代理配置、控制台认领与首个网站接入 |
| [项目与成员管理](docs/administration.zh-CN.md) | [自定义登录域名](docs/administration.zh-CN.md#自定义登录域名) · [项目暂停与退役](docs/administration.zh-CN.md#暂停恢复与永久停用) · [管理员交接](docs/administration.zh-CN.md#管理员权限与项目交接) · [成员与用户组](docs/administration.zh-CN.md#成员与用户组) · [通行密钥与恢复](docs/administration.zh-CN.md#通行密钥与账号恢复) |
| [应用与服务接入](docs/integrations.zh-CN.md) | [OIDC 网站](docs/integrations.zh-CN.md#第一方-oidc-网站) · [原生与 CLI 应用](docs/integrations.zh-CN.md#原生与命令行应用) · [New API rc.52](docs/integrations.zh-CN.md#new-api-rc52) · [MCP 与受保护的 API](docs/integrations.zh-CN.md#mcp-与受保护的-api) |
| [实例运维](docs/operations.zh-CN.md) | [版本与升级](docs/operations.zh-CN.md#版本与升级) · [轮换签名密钥](docs/operations.zh-CN.md#轮换项目签名密钥) · [轮换 KEK](docs/operations.zh-CN.md#使用新-kek-版本重加密存储) · [备份与隔离恢复](docs/operations.zh-CN.md#备份与隔离恢复) · [审计保留](docs/operations.zh-CN.md#审计事件与保留策略) |
| [系统架构与安全设计](docs/design.md) | 租户隔离边界、域名状态机、实时权限计算、协议契约与运行时安全 |

## 本地开发与测试

```sh
cargo test --locked
(cd frontend && bun install --frozen-lockfile && bun test && bun run build)
```

如需运行数据库集成测试，将 `SIGNSTEAD_TEST_DATABASE_URL` 指向一次性 PostgreSQL 数据库，授予测试角色创建 schema 的权限，然后重新运行 Rust 测试。

浏览器测试需要 Bun、PostgreSQL 客户端工具、OpenSSL、`script` 和 Playwright Chromium。传入测试文件路径可单独运行指定套件；传入 `--all` 会只构建一次前端界面和 Rust 二进制，再在各自独立的临时实例中依次运行全部 E2E 套件。反复调试时可设置 `SIGNSTEAD_E2E_SKIP_BUILD=1`，直接复用已有的 `frontend/dist` 和 `target/debug/signstead` 构建产物。

```sh
(cd frontend && bun --bun x playwright install chromium --only-shell)
tests/run-e2e.sh
tests/run-e2e.sh e2e/applications.spec.mjs --workers=1
tests/run-e2e.sh --all
SIGNSTEAD_E2E_SKIP_BUILD=1 tests/run-e2e.sh e2e/applications.spec.mjs --workers=1
```

Linux 上的窗口焦点测试使用完整版 Chromium 和 Xvfb（环境具备这两项时，`tests/run-e2e.sh --all` 会自动在 Xvfb 下使用完整版 Chromium 运行这两个套件）。

```sh
(cd frontend && bun --bun x playwright install chromium --no-shell)
for suite in console-focus authorization-native; do
  SIGNSTEAD_X11_FOCUS_DRIVER="$PWD/frontend/e2e/focus-window.py" \
    xvfb-run -a tests/run-e2e.sh "e2e/$suite.spec.mjs" --headed --workers=1 || exit 1
done
```

## 许可证

Signstead 采用 [Mozilla Public License 2.0](LICENSE)（`MPL-2.0`）开源许可。

第三方组件沿用各自的许可证。

| 组件 | 许可证与源码 |
| --- | --- |
| `webauthn-rs 0.6.2` | MPL-2.0 · [上游发布源码](https://github.com/kanidm/webauthn-rs/tree/ed367d0316a946c86dd402404a9abbafbcc2165d) |
| `crypto-glue 0.2.3` | MPL-2.0 · [上游源码归档](https://static.crates.io/crates/crypto-glue/crypto-glue-0.2.3.crate) |
| 随仓库分发的 SQLx 0.8.6 修改版 | `MIT OR Apache-2.0` · [sqlx-core](vendor/sqlx-core-0.8.6) · [sqlx-postgres](vendor/sqlx-postgres-0.8.6) |

SQLx 上游归档的校验和见 [patches/sqlx-0.8.6.sha256](patches/sqlx-0.8.6.sha256)。将缓存归档所在目录传给 [tests/check-sqlx-vendor.sh](tests/check-sqlx-vendor.sh)，即可对照归档验证随仓库分发的源码。
