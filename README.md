# domainry-model

`domainry-model` 是 Domainry 编码平台的模型目录、策略和路由 Source Owner。它是固定监听 `31940` 的 HTTP 服务，没有 CLI，也不调用任何模型 Provider。

## 责任边界

- `ModelCatalog` 保存 Provider、模型名、非敏感参数、能力、上下文窗口和内部价格。
- `ModelPolicy` 按企业、组织、用户、角色和 Workspace 限定模型、Provider、协议和价格上限。
- `ModelRoute` 根据作用域和所需能力做确定性路由，并记录不含 Prompt 的路由事实。
- 需要 API 凭证的模型只保存 `credential.secret_id`，没有 Secret Value、API Key 或租约 Token；Codex 编程环境使用 ChatGPT 登录时不保存模型凭证引用。

Runtime 启动链路应当是：Control 请求模型路由 → Control 向 `domainry-secret` 签发绑定 Node 的短租约 → Node 兑换租约 → Node 把 Provider、模型、参数和凭据一次性注入 Runtime 内存。Model 服务不参与 Provider 请求，浏览器也不能获得 Secret Lease。

`RuntimeLaunchPolicy` 将外部 Coding Agent 路由与模型路由分开：Environment 冻结 Coding Agent Provider/模式，本服务只提供模型 Provider、模型、非敏感模型参数和 Secret Reference。Node 在启动边界兑换 `secrets`，但不会把模型 `params` 当成 Goose 顶层配置注入；外部 Coding Agent 只允许通过受控 Adapter 显式映射它支持的模型选项，避免 `GOOSE_MODE`、命令路径或搜索路径被模型参数改写。

## HTTP API

| Method | Path | 权限 | 用途 |
| --- | --- | --- | --- |
| `GET` | `/v1/models?tenant_id=...` | `read` | 模型目录 |
| `POST` | `/v1/models` | `write` | 创建模型 |
| `PUT` | `/v1/models/{id}` | `write` | 更新模型 |
| `POST` | `/v1/models/{id}/status` | `write` | 启用或禁用 |
| `GET` | `/v1/model-policies?tenant_id=...` | `read` | 策略列表 |
| `POST` | `/v1/model-policies` | `write` | 创建策略 |
| `PUT` | `/v1/model-policies/{id}` | `write` | 更新策略 |
| `POST` | `/v1/model-policies/{id}/status` | `write` | 启用或禁用 |
| `POST` | `/v1/model-routes/resolve` | `resolve` | 解析路由 |

所有写操作要求 `Idempotency-Key` 和乐观版本。路由没有匹配策略时默认拒绝，不存在隐式全企业放行。

数据默认保存在唯一的 `data/model.db` SQLite 数据库。调用方配置默认读取 `config/service-callers.json`，Token 文件必须至少 32 字符且不能向 group/others 开放。
