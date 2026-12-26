# key-account-bind

CLIProxyAPI 原生插件：把下游 API key 绑定到指定上游凭证（auth 文件/channel 账号），实现**按密钥隔离账号**。

## 为什么有它

官方商店的 `cpa-key-policy` 依赖宿主把 frontend-auth metadata 转发进 scheduler options——CLIProxyAPI v7.2.146（含 7.2.107~146 及 main）没有这条链路，其账号隔离静默失效（调度退回全池）。本插件不依赖任何宿主转发：scheduler.pick 时直接从宿主传来的**原始下游请求头**（`Options.Headers`）自解析 key，闭环完成隔离。

## 工作原理

```
下游请求 ──> CPA 原生 api-keys 认证（不变）
              │
              ▼
        scheduler.pick(Options.Headers=原始请求头, Candidates=本provider候选)
              │
              ▼
   提取下游 key → 查绑定表 → 候选过滤(allow glob)
              │
     ┌────────┴─────────┐
     ▼                  ▼
  有匹配候选         无匹配候选
  选优先级最高      返回错误 → 宿主硬失败
  （不会泄漏到       （绝不回落到别的账号）
   未授权账号）
```

- 绑定的 key：只落在 allow 列表匹配的 auth ID 上；没有可用候选时请求**硬失败**（`auth_not_bound`），不降级、不回退。
- 未绑定的 key（含管理员自己的）：按 `unbound` 策略，`passthrough` 交给宿主原生调度（默认），或 `deny` 一律拒绝。
- 失败重试、冷却、多 provider 混合路由均兼容：每次重选都会再次过插件过滤。
- 允许集内支持 CPA 同名策略：`round-robin`（默认）、`weighted-round-robin`、`fill-first`；优先级、ID 排序、平滑加权和候选缩小时的游标恢复按 CPA 原生算法实现。

## 配置（plugins.configs.key-account-bind）

```yaml
plugins:
  enabled: true
  dir: /plugins
  configs:
    key-account-bind:
      enabled: true
      bindings:                       # 紧凑格式（CPAMC 面板可直接编辑）
        - "sk-tenant-a=openai-compatible:chan-a:*"   # key=允许的authID glob，逗号分隔
        - "sk-tenant-b=codex-bob*.json,claude-main*.json"
      unbound: passthrough            # passthrough | deny
      strategy: round-robin           # round-robin | weighted-round-robin | fill-first
      proxy_required: false           # true 时只允许账号文件存在有效 proxy_url
```

也支持完整对象格式（两种可混用，效果相同）：

```yaml
      bindings:
        - key: sk-tenant-a            # 必须同时存在于原生 api-keys
          allow:
            - "openai-compatible:chan-a:*"
```

- `allow` 用 `path.Match` glob 匹配候选的 auth ID：OAuth 账号 = auth 文件名；openai-compatibility = `openai-compatibility:<channel>:<hash>`（channel 名可通配）。
- 绑定的 key 认证走 header（`Authorization: Bearer` / `X-Api-Key` / `x-goog-api-key` 等）。**query 参数传 key 的客户端（`?key=`）调度器看不到**，会按未绑定处理——这类客户端请用 `passthrough` 或改用 header。
- `proxy_required: true` 会在绑定规则过滤后继续筛选账号级代理。`proxy_url` 为空、`direct` 或 `none` 的账号会被排除。宿主无法提供账号文件状态时插件会拒绝本次调度，避免回落到无代理账号。
- 需要让所有已认证 Key 共用“已分配代理”的动态池时，可以使用 `bindings: []`、`unbound: passthrough` 和 `proxy_required: true`。此模式由插件在代理账号子集内完成选择，不会把完整候选集交回宿主。
- 修改配置即热生效（宿主 config watcher 触发 plugin.reconfigure）。

## 在管理面板里改配置

插件在 CPAMC「插件启停与配置」页声明了可视化字段：`bindings` 数组（紧凑字符串格式，面板里直接增删行）、`unbound` 下拉框、`strategy` 下拉框，以及 `proxy_required` 开关。保存即写回 config.yaml 并热生效。

### 从 v0.3.x 在线升级

v0.4.0 保留插件 ID `key-account-bind` 和原有配置格式。旧配置没有 `proxy_required` 时默认关闭，原有绑定、拒绝和轮换行为保持不变。升级过程使用 CPA 的插件热重载，CPA 服务保持运行，已经进入上游调用的请求继续使用旧实例完成，调度阶段恰好遇到切换的请求会自动等待并重试到新实例。

升级时请保留旧动态库文件，使用带版本号的新文件名触发真正的实例切换。下面的文件名适用于 Linux，其他系统只需替换动态库扩展名。

1. 备份当前动态库和 `config.yaml`。
2. 将新文件原子复制到插件目录，例如先写入 `key-account-bind-v0.4.0.so.uploading`，完成后再改名为 `key-account-bind-v0.4.0.so`。不要覆盖正在使用的同名文件。
3. 在管理面板保存一次该插件配置，或者把 `plugins.configs.key-account-bind.store.version` 更新为 `0.4.0`。这会让配置 watcher 调用 CPA 的热重载流程。
4. 等待日志出现新版本注册成功和 `plugin hot reloaded`，确认面板出现 `proxy_required` 开关。热重载失败时 CPA 会保留旧实例继续服务。
5. 先保持 `proxy_required: false` 做一次请求验证，再改为 `true`。宿主版本需要提供 `host.auth.list` 和 `host.auth.get` 才能开启代理筛选。
6. 观察一段时间后再清理旧动态库。需要回滚时把 `store.version` 改回旧版本，CPA 会按相同流程切回旧实例。

这套流程不需要停止 CPA，也不需要让客户重新连接。插件只参与 `scheduler.pick`，所以切换窗口不会中断已经选定账号的上游请求。

严格按 Key 隔离并要求账号有代理时：

```yaml
bindings:
  - "sk-tenant-a=claude-team-a-*.json"
unbound: deny
strategy: round-robin
proxy_required: true
```

所有已认证 Key 共用已分配代理账号时：

```yaml
bindings: []
unbound: passthrough
strategy: round-robin
proxy_required: true
```

开启 `proxy_required` 后，如果仍配置了显式 `bindings`，客户端必须通过请求头传递 Key。插件无法从 query 参数或没有身份信息的内部请求中安全执行绑定，会直接返回 `key_not_visible`。

## 注意事项

1. **绑定 key 不得依赖 query 传参认证**（见上）。
2. **与其他 scheduler 类插件互斥**：宿主只把第一个注册的 scheduler 插件接入调度链。先卸载 cpa-key-policy 之类再启用本插件。
3. 绑定 key 仍必须存在于原生 `api-keys`——本插件不负责认证，只负责调度隔离。两层正交，原生认证失败照样 401。
4. 当前 CPA 插件 ABI 不能把“过滤后的候选集”交回原生调度器，因此 `strategy` 由插件独立配置；请与全局 `routing.strategy` 保持一致。省略时默认 `round-robin`。
5. `proxy_required` 通过宿主 `host.auth.list` / `host.auth.get` 读取账号文件状态，只在该开关开启时启用。读取失败会失败关闭，不会放行无代理账号。宿主不支持这些回调时，开启该开关会拒绝调度，关闭该开关仍保持旧版行为。
6. 原有按 Key 绑定功能兼容 CLIProxyAPI v7.2.x（在 v7.2.146 实测）。`proxy_required` 应在提供 `host.auth.list` / `host.auth.get` 的宿主版本上启用，并先按下文步骤做一次验证。

## 安装

GitHub Releases 按官方商店规范发布 zip：`key-account-bind_<version>_<goos>_<goarch>.zip`，解压后把动态库放进 CPA 的 `plugins/` 目录：

- Linux: `key-account-bind.so`
- macOS: `key-account-bind.dylib`
- Windows: `key-account-bind.dll`

从源码构建：

```sh
CGO_ENABLED=1 go build -buildmode=c-shared -o key-account-bind.so .
```

## 验收记录（2026-08-31，v7.2.146 实测）

- key-a 绑定 chan-a ×5 请求 → 上游全部 `upstream-a-SECRET`
- key-b 绑定 chan-b ×5 请求 → 上游全部 `upstream-b-SECRET`
- 绑定指向不存在 ID → 硬失败 `key-account-bind: no eligible credential`，未泄漏到另一账号；其他 key 不受影响
- `X-Api-Key`、小写 `bearer`、大写 key 值等 header 形态均正确识别
- 未绑定 key passthrough 正常走原生调度
- 配置热重载（改 yaml 免重启生效）
