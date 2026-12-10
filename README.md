# praxis-llm-gateway

`praxis-llm-gateway` 是 Praxis Enterprise 的模型路由 Source Owner 和可信模型数据面。它负责按已验证的 Runtime Principal 解析精确 Route，在服务端使用 Provider Credential，调用模型 Provider，产生可信计量证据，并把结算写入可恢复的 Outbox。

## 当前可运行边界

当前 Binary 固定监听一个 HTTP 端口，注册：

- `GET /live`
- `GET /ready`
- `/api/model-management/v1/connections` 的查询、发布与精确 Revision 撤销
- `/api/model-management/v1/pricing-revisions` 的查询、发布与停用
- `/api/model-management/v1/routes` 的查询、发布与带 Expected Revision 的禁用
- `/api/llm/routes/{routeKey}/v1/{responses|chat/completions|messages}` 的 Runtime DPoP 模型数据面

管理面启动时必须通过发布版 `domainry-identity-sdk` 打开全局 `praxis-llm-gateway` Application Binding，完成 Discovery/Issuer/Audience 合同校验，并向 Identity 对账 `model.connection.manage`、`model.pricing.manage`、`model.route.manage` 三项权限定义；10 条 Human 管理路由还必须通过正式 `github.com/domainry/praxis-protocol/go/v9 v9.3.0` 的 `managementhttp` 注册表完整绑定。缺少 Identity Endpoint、Issuer、精确 Audience、服务凭据、允许的管理 Origin 或任一 Endpoint Policy 都拒绝启动。模型数据面还必须加载 Runtime/Service Identity Trust Bundle、Gateway Workload 私钥文件、Guard/Secret/Usage 精确 Endpoint、Canonical Public Origin 和唯一 Settlement Worker ID，任何一项缺失都拒绝启动。依赖静态 Caller Token、接受请求自报 `tenant_id` 的旧模型目录、策略、路由 Handler、SQLite Store、通用 Service 和旧 SDK 已从源码物理删除，不存在兼容入口。

## 目标调用链

```text
Runtime Principal + Asserted Workspace + Exact Route Revision
  → Control 校验 Tenant + User + Runtime + Workspace 权威绑定
  → 严格校验 Method/Path/Header/Body
  → 计算可信 Request Meter
  → 逐项 Context Admission（Guard fail closed）
  → Usage Admit
  → Durable Request Ledger Begin
  → Secret 按 Gateway Service Principal + Tenant + Route + Connection + Purpose 服务端用密
  → Provider Transport 透明转发
  → Durable Completion Evidence
  → Settlement Outbox
```

第一阶段只支持可以可信计量的三类协议：

- OpenAI Responses：`POST /v1/responses`
- OpenAI Chat Completions：`POST /v1/chat/completions`
- Anthropic Messages：`POST /v1/messages`

## 已建立的领域安全边界

- Invoke 输入不包含 `tenant_id`、`user_id` 或 Provider Credential；租户和用户范围只能从已验证的 Runtime Principal 派生。
- Runtime 提交的 Workspace ID 不是授权事实。Gateway 在 Route、Usage、Secret 和 Provider 之前，使用当前 Tenant 的短期 Service Principal 调用 Control；Control 再以自己的 Workspace/Runtime 存储校验同一 Tenant、User、Runtime 和 Ready Workspace 的精确绑定。调用体不允许携带 Tenant，Control 也拒绝浏览器、转发和自报身份 Header；绑定失败统一 fail closed。
- Route 必须精确绑定 Tenant、Route Key/Revision、Protocol、Connection Key/Revision、Pricing Revision、Secret Grant 和 Purpose；Runtime Authorization Revision 属于调用者身份快照，不冒充 Gateway Service Principal 的授权版本。
- Route、Provider Connection Revision 和 Pricing Revision 已进入同一个 Host Database 边界。解析只接受已认证 Runtime Principal 的 Tenant，使用一条带三处 Tenant 关联条件的 JOIN 读取已发布 Route、Active Connection Revision 和已发布 Pricing Revision；不存在请求自报 Tenant、跨租户回退或跨租户 Secret 引用。Connection 只保存同租户 Secret ID/Grant ID 引用，不保存 Credential Value。Secret Source Owner 会在实际 Use 时再次校验同一 Tenant、Grant、Route Key/Revision、Connection Key/Revision 和 Purpose，并从 Gateway 自己的 Service Principal 固定 Service Authorization Revision。
- 配置读写端使用 Source-owned 函数式用例与动作级 Port：管理命令和列表查询都没有 `tenant_id` 字段，只能从已认证 Management Principal 派生 Tenant；SQL 列表查询再次携带精确 Tenant Predicate，Handler 还会拒绝 Binding 返回的跨 Tenant 或非法记录。管理列表使用最大 200 条的 Keyset 分页：Connection 以 `(connection_key, connection_revision)` 复合游标稳定翻页，Pricing/Route 以各自主键游标翻页，并多取一条生成显式不透明 Next Cursor，不使用 OFFSET 或静默截断。Connection/Pricing Revision 是不可原地改写的发布记录；已存在的资源只有同一 Idempotency Key、Actor、授权版本和完整命令摘要可以精确重放，换 Key 或内容即冲突。Connection、Pricing 和 Route 均有独立单调数值 `revision`，不再把业务 `connection_revision`、`pricing_revision` 或 `route_revision` 冒充并发版本。Route 首次创建要求 `If-Match: "0"`；Route 更新/禁用、Connection 撤销和 Pricing 停用要求强 `If-Match` 精确匹配当前数值版本，并在事务中以 Tenant + Resource + Revision 做 CAS。成功响应返回新 `revision` 和强 `ETag`，浏览器可通过受控 CORS Expose Header 读取；事务内还会确认精确 Connection/Pricing Revision 属于同一 Tenant。每个 Mutation ID 同时绑定 Endpoint Operation、Tenant、Human Subject、Authorization Revision、Expected Revision 和完整命令摘要；真正重放不重复写状态或 Audit，换 Actor、授权版本、Expected Revision 或 Payload 会冲突。Connection Revision 可单向撤销，Pricing Revision 可单向停用，Route 可用新业务 Revision 禁用；Resolver 立即拒绝 Revoked/Retired/Disabled 依赖，旧 Connection/Pricing Revision 不能重新激活或重新发布。成功配置动作、Receipt 和低敏 Audit 在同一事务提交，Audit 只包含 Principal/Scope/Revision/Secret 与 Grant 引用/Purpose/稳定结果，不包含 Credential、Token、Prompt 或请求响应正文。
- 正式管理 HTTP 面使用共享 `managementhttp` 执行唯一 Bearer Header、Exact-Origin/Preflight、Query/Body/Idempotency/Expected-Version 边界和安全响应头，再进入 Identity Human Principal、`must_change_password` 门禁、逐路由精确 Capability 和所有写动作在线 Reauthorization；在线决定必须回绑同一 User、Object、Action 和 Authorization Revision。请求不能携带 Tenant/User/Authorization Revision/Forwarded 等身份头，Bearer 请求夹带 Cookie 会拒绝，管理 DTO 不提供 Secret Value/Token 字段。所有写动作要求 Exact-Origin 和 Idempotency Key；会改变已有状态的四个接口额外要求单个强引号十进制 `If-Match`，拒绝弱 ETag、裸数字、前导零、重复头和溢出版本。发布 Connection/Pricing/Route 与禁用 Route 使用严格 JSON，Connection Revoke/Pricing Retire 明确为无 Body Action并拒绝 Content-Type/Body。GET 只接受 `limit/cursor`；CORS 不反射 Origin、不允许 `null`/后缀匹配且不启用 Credential。每个 Endpoint Policy 还声明 `tenant + user + endpoint` 范围的固定窗口额度：读操作每分钟 120 次、写操作每分钟 30 次；Limiter 使用 Host Database 时间、可串行化写事务和 Revision CAS，多副本共享状态，不相信 IP、Forwarded Header 或进程内 Map。能力校验失败不会消耗额度；额度耗尽返回稳定 429/`Retry-After`，Identity/数据库异常 fail closed。认证、授权、限流、CORS、身份头和跨租户 Binding 拒绝会写入独立低敏安全审计，只保存稳定 Policy/Reason、Principal Scope、Origin Digest 和时间，不保存原始 Origin、IP、Cookie、Token、Credential、Prompt、Output 或请求响应正文。
- 管理 DTO 的 Provider/Key/Revision 使用 `OpaqueID`，Currency/Protocol/Auth/Purpose 使用封闭 `Enum`，Upstream 使用仅 HTTPS 的结构化 `URL`，Provider Model 使用 `PlainText` 后再走领域 ASCII 标识符合同；不使用全局 XSS 正则或静默改写。模型调用、Prompt、代码、Tool Result 和 Provider Payload 属于独立 Runtime 数据面，不进入管理字段策略或 XSS 清洗。JSON 响应统一 `no-store`、`nosniff`、`default-src 'none'`，错误只返回稳定码，不能反射管理 Payload 或 Identity/Provider 原始错误。
- Usage 拒绝发生在 Secret 使用和 Provider 调用之前；Ledger Begin 发生在外部副作用之前。
- Context Admission 发生在 Usage Admit、Ledger Begin、Secret Use 和 Provider 调用之前。Gateway 从 OpenAI Responses、OpenAI Chat Completions 与 Anthropic Messages 的协议结构中提取文本 Tool Result，为当前 Tenant 使用自身 Workload Key 换取精确 `praxis-llm-guard / guard_context:evaluate` 短期权限，并把 Runtime、Workspace、Request、Route Revision、Context ID、Source 与 SHA-256 Digest 一并回绑。Guard 不可用、拒绝、响应绑定变化、未知工具输出类型或图片/文件等尚无可信提取器的上下文全部 fail closed；Context 原文只在本次有界请求中发往 Guard，不进入 Gateway 数据库、日志、Audit、Metric、Trace 或错误响应。
- Secret HTTP Adapter 已进入 Binary：它为当前 Tenant 使用 Gateway Workload Key 换取固定 Audience `praxis-secret`、唯一 Grant `secret_value.use`、最长五分钟的 Service Token。请求体发送已验证 Runtime Principal 的 User/Runtime、本次已由 Control 授权的 Workspace，以及 Grant/Secret、Route Key/Revision、Connection Key/Revision 和 Purpose，但不发送 Tenant 或 Runtime Authorization Revision；Secret 使用自己的 Workload Identity 再向 Control 复核同一四维绑定，User-private Grant 还必须匹配 Owner User。Adapter 固定配置的 Secret Origin，单次解析并钉住地址，生产只允许 HTTPS；开发 HTTP 只允许 Loopback 或显式配置且精确匹配、只解析到私网地址的 Docker 服务主机，不读取代理、不跟随 Redirect，并只接受有界、无 Content-Encoding、无参数的 `application/octet-stream`。
- Usage HTTP Client 已进入 Binary：Admit 与 Settlement 分别为当前 Tenant 换取固定 Audience `praxis-llm-usage`、唯一 `usage.admit`/`usage.settle` Grant 的短期 Gateway Service Token；Tenant 只进入签名 Token Exchange，不进入 HTTP Body。Admit 只发送 User/Runtime、Route/Connection/Pricing/Provider/Model 和输出上限，Settlement 只发送可信计量与路由事实；两者都不发送 Prompt、模型请求/响应正文、Secret、Provider Token、Account、Balance 或 Runtime Authorization Revision。Client 固定配置的 Usage Origin，单次解析并钉住地址，不读代理、不跟随 Redirect，只接受有界、无 Content-Encoding、无参数且无未知/重复字段的 JSON；响应必须回绑同一 Request ID 和有效 Admission Digest/Settlement Receipt。原始错误 Body 和 Token 不进入返回错误或 Outbox Error Class。
- Source-owned HTTP Adapter 已注册到 Binary，只接受唯一的 `Authorization: DPoP`、唯一 DPoP Proof、无 Query 的固定 Route Path、显式 Content-Length 和稳定 Request ID。Runtime Access Token 与 DPoP 由 Praxis Runtime Identity 本地 JWKS 验证，并绑定配置的 Canonical HTTPS URI；防重放键只以 SHA-256 摘要进入共享 Host Database，跨副本原子消费且到期清理。身份 Header 在认证后从请求移除，其他 `Authorization`、`x-api-key`、Cookie、Forwarded 和 Hop-by-Hop Header 在 Route/Usage/Secret 前拒绝，不能走私给 Provider。
- Provider Credential 使用可清零的脱敏值表达，Transport 返回后立即清理；Completion Evidence 不包含 Prompt、请求体、模型输出、Secret 或 Provider 原始错误。Transport 还会拒绝成功 JSON 正文、Provider Request-ID 或 SSE 原始事件直接回显 Credential，并跨 OpenAI/Anthropic 文本 Delta 检测被拆分的精确 Credential；这是纵深防护，不替代 Provider 信任、每租户/连接独立 Credential 和及时轮换。
- 上游 URL 只允许 HTTPS/443；Provider Transport 不读取代理环境、不跟随 Redirect，DNS 结果逐个拒绝私网、Metadata 和特殊地址，并把实际连接固定到已验证的公网 IP，避免二次解析造成 DNS Rebinding。
- Request Meter 严格解析协议顶层字段，拒绝重复字段、歧义 Token Limit、非整数/非正数 Limit、错误 Path 和尾随 JSON；缺失、重复、带参数或非 JSON Content-Type 在 Route Lookup、Usage 和 Secret Use 之前拒绝。
- Route 必须同时声明单次输出、每分钟请求、同时在途和单次调用时长上限。输出上限在 Admit 前校验；速率和并发由共享 Host Database 中的 Tenant+Route 固定窗口与短期执行租约协调，使用数据库时间和可串行化写事务/CAS，不能退化成单进程 Limiter。执行租约不是额度 Reservation，不扣费、不冻结余额，崩溃后只通过到期恢复。
- Credential 失败记录为 `reached_provider=false + not_reached`；取消、超时、非 2xx、响应损坏和其他已尝试 Provider 的失败记录为 `reached_provider=true + usage_source=unavailable`，并使用稳定错误分类。完成事实暂时无法持久化时返回 `settlement_pending`，不能把未结算请求伪装成成功。
- Provider 前在同一事务写入单次 Invocation Attempt 和 `awaiting_completion` Outbox；完成事实再原子激活为可投递 Settlement。Request ID 只在 Tenant 内唯一，Attempt、Completion、Outbox、Claim 和 Worker Ack 全程使用 `tenant_id + request_id` 复合范围；不同 Tenant 可以安全复用相同 ID，同 Tenant 的相同 ID 不能二次调用 Provider。崩溃遗留的 in-flight 记录不会被自动重放。
- Gateway 不保存 Usage Account/Balance/Policy 副本，也不接收或持久化 Scope Proof/Grant Token；Invocation Attempt 只保存 Usage 签发的 `AdmissionDigest`，账户和策略事实仍由 Usage 独占。
- Settlement Outbox 使用 Worker Lease、过期重领、精确 Worker 确认和稳定错误分类；投递核心把 Attempt+Completion 映射为完整 Usage Evidence，支持成功确认、指数退避重试和不可重试死信。重试表只保存稳定错误分类，不保存 Usage 原始错误、响应正文或 Credential。
- Settlement Worker Runner 已进入同一 Binary，使用部署注入的唯一 Worker ID、租约、满批连续排空、空闲轮询、Dispatch/数据库临时失败有界退避和 Context 停机收敛；Runner 只记录固定低敏失败消息，不把 Usage/Identity 原始错误、Bearer Token 或响应正文写入日志。
- 三类协议均支持有界 SSE 转发：Transport 按完整事件同步写入调用方 Sink，不建立无界队列；Sink 阻塞会自然向 Provider 施加背压，调用方取消会取消上游请求。只有 OpenAI Responses `response.completed`、Chat `[DONE]` 或 Anthropic `message_stop` 才确认 `stream_completed`；缺终止事件、超限事件、读写中断分别收敛为稳定流中断 Evidence。Chat 流必须请求 `stream_options.include_usage=true`；Responses 从 `response.completed.response.usage`、Anthropic 从 `message_start/message_delta` 获取 Usage。Provider SSE Error 原文不会转发、记录或进入错误结果。
- Binary 已使用统一 Host Database、Checksum/Dirty Migration Ledger 和单一数据库句柄；开发 SQLite，连接合同支持 PostgreSQL、MySQL 和 TiDB。
- 新 Handler 使用 `Invoke` 与 `DispatchSettlements` 两个函数式用例及动作级 Typed Port；静态架构门禁禁止 Handler 导入 HTTP、SQL、ORM、Runtime Binding 或恢复通用 Service/Manager/Repository 对象图。

## 尚未完成

- 本次生产组合根、Service/Runtime Identity、SQL DPoP 防重放和 Control/Guard/Secret/Usage 调用链只完成了源码装配与最小编译，尚未进入 Stage B 的统一测试、真实数据库矩阵、攻击用例、故障恢复和端到端 Runtime 调用验收，不能据此宣称产品版本已发布。
- Gateway Workload Key 当前由部署系统以只读私钥文件注入；生产还要完成每个 Tenant 的公钥注册/轮换流程、Trust Bundle 原子刷新与进程安全重载。本地 Docker 已使用按依赖分别配置的精确开发主机名，只允许解析到私网地址，生产携带任何开发主机配置都会拒绝启动；它不是任意内网 HTTP 白名单。
- Human 管理面仍使用 Domainry Identity SDK 的管理服务凭据；它不进入模型调用、Secret Use 或 Usage 数据面，但后续仍应收敛为独立最小权限的管理工作负载身份。
- 生产 KMS/客户预置 Secret Backend、真实 Provider 沙箱和 Runtime 端到端调用链仍需统一验收。

因此当前状态是“模型调用生产代码链已经接线，可发布源码检查点，但尚未完成最终验证与产品版本发布门禁”，不能表述为 `praxis-llm-gateway` 已交付。

## 验证

既有 Stage A 代码在本次改造前已有单元、Race、Vet、Build 与真实 PostgreSQL/MySQL/TiDB 合同记录；本次新增生产接线目前只执行了 `go test -run '^$' ./...` 作为包与测试源码的语法/类型检查，没有执行测试用例。完整回归、数据库矩阵、DPoP 并发重放、Service Token 负例、Secret/Usage 端到端、故障恢复和攻击测试统一留到 Stage B，避免把开发期局部检查误报成最终验收。

新增生产配置包括：`PRAXIS_IDENTITY_RUNTIME_ISSUER`、`PRAXIS_IDENTITY_TRUST_BUNDLE_FILE`、`PRAXIS_LLM_GATEWAY_WORKLOAD_KEY_ID`、`PRAXIS_LLM_GATEWAY_WORKLOAD_PRIVATE_KEY_FILE`、`PRAXIS_CONTROL_SERVICE_ENDPOINT`、`PRAXIS_LLM_GUARD_ENDPOINT`、`PRAXIS_SECRET_ENDPOINT`、`PRAXIS_LLM_USAGE_ENDPOINT`、`PRAXIS_LLM_GATEWAY_PUBLIC_ORIGIN` 和每实例唯一的 `PRAXIS_LLM_GATEWAY_SETTLEMENT_WORKER_ID`。私钥与 Trust Bundle 只能通过只读安全文件注入，不能放进环境变量、镜像层、日志或浏览器。本地 Docker 开发还要显式设置 `PRAXIS_LLM_GATEWAY_DEVELOPMENT_IDENTITY_HOST`、`PRAXIS_LLM_GATEWAY_DEVELOPMENT_CONTROL_HOST`、`PRAXIS_LLM_GATEWAY_DEVELOPMENT_GUARD_HOST`、`PRAXIS_LLM_GATEWAY_DEVELOPMENT_SECRET_HOST`、`PRAXIS_LLM_GATEWAY_DEVELOPMENT_USAGE_HOST`、`PRAXIS_LLM_GATEWAY_DEVELOPMENT_PUBLIC_HOST`；这些参数在生产模式下非法。
