# raccoon2api-hub

商汤小浣熊（Raccoon / 办公小浣熊）→ **OpenAI + Anthropic 兼容网关**。单进程多线程，**只依赖 Python 3.9+ 标准库**，零第三方包。

从 [niyouqianma/workbuddy2api-hub](https://github.com/niyouqianma/workbuddy2api-hub) 的 `wb_raccoon.py` 独立抽出，并吸收了 GitHub 上 27 个同类小浣熊反代项目里被反复验证的做法（见文末「吸收来源」）。

---

## 快速开始

```bash
python3 raccoon2api.py --admin-password 你的管理口令 --api-key sk-你的key
# 面板：http://127.0.0.1:8788/
```

局域网可见：`python3 raccoon2api.py --lan --admin-password ... --api-key ...`

Docker：

```bash
RACCOON_ADMIN_PASSWORD=你的管理口令 RACCOON_API_KEY=sk-xxx docker compose up -d
# 数据落在 ./data
```

首次使用：打开面板 → 「添加」→ 选一种方式导入账号 → 「设置」里确认「启用」。

---

## 接口

### OpenAI 兼容面（`Authorization: Bearer <API Key>`）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/models` | 目录来自上游 `model_catalog`；生图别名一并列出 |
| POST | `/v1/chat/completions` | `stream: true/false`；工具调用、思考内容（`reasoning_content`）透传 |
| POST | `/v1/images/generations` | 上游只回 b64；`model` 会被上游忽略，可用 `gpt-image-1` / `dall-e-3` 等别名 |
| POST | `/v1/images/edits` | multipart/form-data 或 JSON |

### Anthropic 兼容面（同一把 Key，纯翻译层）

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/messages` | `stream: true/false`；system / tools / tool_use / tool_result / thinking / stop_sequences 全量翻译 |
| POST | `/v1/messages/count_tokens` | 上游无此端点，本地估算 |

流式翻译保证以 `message_stop` 收尾；上游报错时回非流式错误体以保留状态码。

### 管理面

`GET /`（面板）、`POST /admin/login` `/admin/logout`、`GET /admin/state`（含 `upstream_http` 上游 DNS/connect/TLS/TTFB/正文打点与连接池统计） `/admin/accounts` `/admin/desktop/scan` `/admin/usage`、
`POST /admin/settings` `/admin/test` `/admin/keepalive` `/admin/credits/refresh` `/admin/models/refresh` `/admin/desktop/import`、
`POST /admin/accounts/{import,oauth/start,oauth/poll,oauth/callback,enable,disable,delete,test,note,tasks,credits,checkin,set-all,proxy,clear-cooldown,bind-device,group,weight,reserve-credits,disabled-models,claim-ticket}`、
`GET /auth/callback`（OAuth 浏览器环回）、`GET /health`。

鉴权三种：面板会话 Cookie、`Authorization: Bearer <管理口令>`、未设口令时仅环回可访问。

---

## 环境变量

| 变量 | 默认 | 作用 |
|---|---|---|
| `RACCOON_API_KEY` | 空 | `/v1/*` 的 Bearer Key；**留空则免鉴权，公网部署务必设置** |
| `RACCOON_ADMIN_PASSWORD` | 空 | 管理面板口令；留空时管理面仅本机可访问 |
| `RACCOON_DATA_DIR` | `./data` | 数据根目录（也兼容 `ACCOUNTS_DIR`） |
| `RACCOON_HOST` / `RACCOON_PORT` | `127.0.0.1` / `8788` | 监听地址 |
| `RACCOON_MAX_PAYLOAD_BYTES` | 16 MiB | 请求体上限（按实际读取字节数计，chunked 也拦得住） |
| `RACCOON_MAX_IMAGE_PAYLOAD_BYTES` | 24 MiB | 生图/改图请求体上限 |
| `RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES` | 12 MiB | 改图所有输入图（解码后）总字节上限，超限 400；防多图改图内存放大 |
| `RACCOON_MAX_CONCURRENT_CHAT` | 32 | 网关侧并发闸门（信号量） |
| `RACCOON_MAX_HANDLERS` | 96 | 同时在处理的连接上限（超限直接 503 + Connection: close，防慢连接堆线程） |
| `RACCOON_PUBLIC_ORIGIN` | 空 | Stay 用户脚本里 `GATEWAY` 的固定来源（如 `https://raccoon.example.com`）；设置后不信任请求 Host/X-Forwarded-Proto |
| `RACCOON_CHAT_DEADLINE_SECONDS` | 360 | 单个对话请求的总墙钟预算（建连/首帧 + 换号/退避 + 读完流式正文）；到点以 `RaccoonTimeout`(504) 收尾，默认 360 > `body_timeout_seconds` 默认 300 使正文超时重开可达，长思考流可调大 |
| `RACCOON_UPSTREAM_POOL` | `1` | 上游 keep-alive 连接池开关（`0`/`false`/`no`/`off` 回退逐请求新建连接）；按 `(proxy, scheme, host, port)` 复用，SSE 与 `Connection: close` 响应读完即弃；直连、SOCKS5、HTTP 代理均支持 |
| `RACCOON_UPSTREAM_POOL_IDLE_SECONDS` | `60` | 池内空闲连接回收秒数（最小 1）；过期/被对端关闭的连接在下次借用前丢弃重建 |
| `RACCOON_UPSTREAM_POOL_MAX_IDLE` | `4` | 每个 `(proxy, scheme, host, port)` 键最多保留的空闲连接数 |
| `RACCOON_KEEPALIVE_INTERVAL` | 1800s | 保活续期间隔（必须 ≤ `refresh_skew_seconds`） |
| `RACCOON_CREDITS_INTERVAL` | 3600s | 积分刷新间隔 |
| `RACCOON_CHECKIN_INTERVAL` | 21600s | 签到兜底间隔（仅 `credits_auto_claim=true` 时生效） |
| `RACCOON_SANITIZE` | `1` | 客户端身份/计费指纹清洗；`0` 关闭 |
| `RACCOON_DEBUG` | `0` | 客户端调试日志（含被白名单丢弃的字段） |
| `RACCOON_ACCESS_LOG` | `0` | 访问日志 |
| `RACCOON_QUIET` | `0` | 关闭网关自身日志 |
| `WB_RACCOON_ORIGIN` / `_LLM_BASE` / `_AUTH_BASE` / `_POINTS_BASE` / `_POINTS_V2_BASE` | 官方基址 | 上游地址覆盖（测试用） |
| `WB_RACCOON_USER_AGENT` | 桌面端 Electron UA | **管理面**（目录/积分/绑定等）UA 覆盖；chat 走官方 SDK 指纹，不受此变量影响 |
| `WB_RACCOON_HOURLY_LIMIT` | `0` | 单号滚动 1h 成功调用预算覆盖（0=关，上限 50），见 `hourly_limit` |

数据目录内容：`settings.json`（设置）、`raccoon/<uid>.json`（账号凭据，0600）、`raccoon/state.json`（池状态）、`usage.jsonl`（请求流水）。

---

## 账号导入（面板「添加」）

1. **浏览器授权登录**：发起授权 → 浏览器登录 → 回调自动落库（环回 `state` 匹配）。
2. **粘贴凭据**：`auth.json` / 账号 JSON / 授权码 / 回调链接 / 裸 `access_token` 都认。
3. **桌面端导入**：扫描本机小浣熊客户端的 `auth.json` 并导入。

> 桌面端导入的账号**默认不续期**（与官方客户端共用一份 refresh_token 会互相顶掉）。要续期就在设置里打开「允许续期桌面端导入账号」，或重新导入。

---

## 设置项（`settings.json` → `raccoon`，面板「设置」可改）

| 分组 | 键 | 默认 | 说明 |
|---|---|---|---|
| 开关 | `enabled` | false | 网关总开关 |
| 开关 | `images_enabled` | true | 生图/改图 |
| 开关 | `credits_auto_claim` | **true** | 自动探活每日积分（跟随上游默认；号多怕撞风控就在面板关掉，手动「签到」仍可用）。**上游 2026-12-09 起每日赠送改为 prepare + daily-claim（带阿里云验证码），但 web 客户端常被无验证码放行：到账记录比探测晚几秒落库，网关探到槽位后等 3 秒重读流水，真正领不到时才在面板标「待人工领取」** |
| 开关 | `refresh_desktop_imports` | false | 允许续期桌面端导入账号 |
| 模型 | `strict_models` | true | 目录非空时拒绝未知模型（上游会静默回落默认模型并回 200） |
| 模型 | `model_aliases` | `{}` | 别名映射，支持 `claude-*` 前缀通配 |
| 模型 | `include_upstream_hidden` | true | 列出上游 `visible:false` 的模型 |
| 模型 | `models_ttl_seconds` | 600 | 目录缓存 |
| 出站 | `strip_temperature` | true | 不外发 temperature（上游思考模型只接受 1） |
| 出站 | `min_output_tokens` | 2048 | `max_tokens` 下限（思考 token 计入额度） |
| 出站 | `compact_min_max_tokens` | 32768 | 上下文压缩（compaction）请求的 `max_tokens` 下限，0 = 关闭；只调大不改 messages/tools，上游回范围错时按其上限压回 |
| 稳定性 | `compact_hallucination_guard` | true | 伪压缩幻觉守卫：非压缩请求里模型自发吐出的 `<analysis>…<summary>…` 硬剥离（草稿归位 `reasoning_content`）、闭合 `<thinking>` 归位、历史 assistant 伪压缩块脱毒；压缩请求与显式要 `<analysis>` 的请求自动跳过。**不做重抽** |
| 出站 | `chat_extra_fields` | `[]` | 白名单外额外放行的顶层字段 |
| 稳定性 | `loop_guard` | true | 思考复读守卫 |
| 稳定性 | `reasoning_escalation` | true | 正文空 + `finish=length` 时抬到 8192 重试一次 |
| 稳定性 | `restrict_ttl_seconds` / `restrict_jitter_seconds` | 14400 / 600 | 无业务码的泛化风控措辞与 `200114`（无权访问模型服务）用这对兜底 TTL；识别 `200108` → 12h、`200109` → 4h 固定整号停手。`restricted_until` 写 `state.json`（跨重启），冷却期内 keepalive/签到/积分/目录刷新全停手；面板「解冷却」或 `clear_cooldown` 才手工清 |
| 生图 | `image_limiter_retries` / `image_limiter_wait_seconds` | 3 / 2 | 限流原地重试 |
| 生图 | `image_timeout_retries` | 2 | 超时同号重试（不换号） |
| 生图 | `image_cost_points` | 0 | 单张图预估积分；>0 时余额不够就**当场拒**（不发起上游调用）；留 0 则在首次生图成功后用余额差值自动校准 |
| 池 | `max_concurrent` | 2 | 单账号并发 |
| 池 | `hourly_limit` | **0** | 单号滚动 1 小时**成功**上游调用预算（0=关，上限 50；`WB_RACCOON_HOURLY_LIMIT` 可覆盖）。达限该号跳过，全池达限回 429；纯内存计数，重启归零。**默认关闭**：2026-12-19 实测 40 会误拦正常用量（14 分钟 80 成功即撞限）；12-18 单号 1h 曾 360 成功无 200109，上游「约 50 次」阈值与本机不符，需要时再显式启用 |
| 池 | `busy_wait_seconds` | 10 | 并发满时等待 |
| 池 | `soft_cooldown_seconds` / `soft_cooldown_max_seconds` | 60 / 600 | 软限流冷却（指数） |
| 池 | `err_cooldown_seconds` / `err_threshold` | 600 / 3 | 错误冷却与阈值 |
| 池 | `credit_cooldown_seconds` | 43200 | 欠费冷却 |
| 池 | `auth_cooldown_seconds` / `auth_cooldown_max_seconds` | 60 / 1800 | 认证失败冷却 |
| 池 | `refresh_skew_seconds` | 21600 | 提前续期窗口 |
| 超时 | `timeout_seconds` / `stream_timeout_seconds` / `image_timeout_seconds` | 30 / 600 / 300 | 这三项是 socket / 单次读超时；对话流式正文另受 `RACCOON_CHAT_DEADLINE_SECONDS` 的请求总预算约束（到点 504 RaccoonTimeout 收尾） |
| 流式 | `stream_heartbeat_seconds` | 15 | 上游静默超过 N 秒补一条 SSE 注释保活帧 `: keep-alive`（0 = 关闭）；只在首帧之后发，不切断 JSON 行 |
| 流式 | `body_timeout_seconds` | 300 | 上游正文超时：流式是首帧后相邻数据空闲上限，非流式是读完正文的总预算（0 = 关闭，回落到 `stream_timeout_seconds`）；**无正文超时先同账号重试一次、再换账号一次**，usage 打 `auto_retry`，面板显示「自动重试」 |
| 告警 | `alert_webhook_url` | 空 | 账号级风控/封禁（200108/200109/200114）推送到 webhook，留空关闭 |
| 告警 | `alert_webhook_kind` | `json` | 载荷格式：`json`（原文）/ `feishu` / `wecom` |
| 告警 | `alert_dedup_seconds` | 1800 | 同一 uid 同一事件的去重窗口 |
| 其他 | `client_version` / `chat_client_version` / `callback_base` / `client_dirs` | — | 管理面客户端版本号（默认 `v1.3.2`）/ 对话 chat 客户端版本号（默认 `v1.3.9`）、OAuth 回调基址、桌面端额外扫描目录 |

另有三组顶层键：`proxy_slots`（出口代理槽，每账号可绑一个；支持 `http://` / `https://` / `socks5://` / `socks5h://`；`max_accounts` 为该槽最多绑定多少个启用账号，0=不限）、`model_reasoning_efforts`（按模型配思考档位：`{"模型": {"effort": "high", "override": false}}`）、`checkin_delay_min/max`（批量签到的账号间随机延时）。示例见 `settings.example.json`。

---

## 测试

```bash
python3 tests/run_all.py        # 全量（532 个用例）
python3 tests/test_units.py     # 纯单元（出站规整/错误分类/模型解析/复读守卫/Anthropic 翻译）
python3 tests/test_gateway.py   # 端到端（假上游 + 进程内网关）
```

`tests/_fake_raccoon.py` 是一个完整的假上游（目录、对话 SSE、生图、OAuth、刷新、IAM、设备绑定、积分、签到），可注入首帧错误、`max_tokens` 范围错、空正文+`length`、账号级风控等场景。

---

## 目录结构

```
raccoon2api.py        网关（HTTP 面、鉴权、路由、流式转发、面板托管）
raccoon_client.py     上游客户端门面（显式 __all__ 重导出全部既有名字）
raccoon_errors.py     异常类型（零依赖）
raccoon_base.py       常量/默认值/通用工具
raccoon_http.py       HTTP opener/transport 与错误精准分类
raccoon_config.py     配置读写与账号文件读写
raccoon_pool.py       账号与账号池
raccoon_auth.py       续期 / IAM / 用户资料 / 可信设备
raccoon_oauth.py      登录、凭证导入、桌面端扫描
raccoon_catalog.py    模型目录
raccoon_stream.py     对话构建 / SSE 读取 / 流式包装 / open_chat
raccoon_image.py      生图 / 改图
raccoon_points.py     积分 / 流水 / 每日签到
raccoon_admin.py      概览 / 健康检查 / 管理操作
raccoon_msg_norm.py   消息/工具/角色规整
raccoon_settings.py   settings.json 原子读写、代理槽、思考档位
raccoon_sanitize.py   客户端身份/计费指纹清洗
raccoon_media.py      图片输入解析与改图 multipart
raccoon_anthropic.py  Anthropic Messages ⇄ OpenAI 纯翻译层
raccoon_loopguard.py  思考复读守卫
raccoon_sse.py        SSE Frame 统一解析模型
raccoon_scheduler.py  保活 / 积分 / 签到定时任务
panel.html            管理面板（单文件、零外链）
tests/                测试套件与假上游
```

---

## 吸收来源

调研覆盖 27 个仓库（`rsfree/xhx2api`、`ShourGG/xhx-manager`、`misakano7545/xiaohuanxiong2api-panel`、`JustCnc/raccoon2api`、`flying-dragon-ai/pi-provider-xhx`、`XcodeFish/opencode-cn-ai-auth`、`xxcyou3/raccoon2api-vercel`、`BlackTor-tor/raccoon-proxy-desktop`、`Squemadylan/AI-Gateway`、`Buddy2api`、`haoxinyu1/xiaohuanxiong2api`、`mickeu/raccoon-gateway` 等）。落地的做法：

| 做法 | 来源 | 本项目落点 |
|---|---|---|
| 错误分类 → 账号惩罚，「宁可漏判不可误伤」 | rsfree、misakano7545、JustCnc | `_classify_error` / `_classify_stream_text`，新增 `restricted` 类 |
| 内容/策略拒答独立成类，不惩罚账号 | niyou（`918724a4`，81011 审核拒答） | `RaccoonRejected` + `rejected` 判定：403 带审核措辞（`content blocked` / `moderation` / `内容审核` / `敏感内容` / `81011` 等）且不像登录态失效时，不强刷 token、不重放、不换号、不冷却；回客户端 403，异常与用量只记固定诊断文案 + 上游 code。**未知 403 仍按原逻辑走 session_dead** |
| 首帧 peek + 流内错误不换号 | niyou、rsfree、JustCnc | 客户端 SSE 首帧预读 |
| 思考吃光额度 → 抬 `max_tokens` 重试 | rsfree、ShourGG、niyou | `min_output_tokens` + 网关重试（流式/非流式各一次） |
| temperature 一律不外发 | rsfree（线上 57% 失败来自这一条）、niyou | `strip_temperature` |
| 会话粘性 + 稳定 Session/Turn ID | rsfree、JustCnc、xiuchuan666、ShourGG；Session/Turn 形状 2027-01-02 起按官方插件 0.1.50 与 1.3.9 MITM 校正（见下表后段） | `session_key_for` 仍管池内会话亲和；chat 头为 UUID 形状 `Session-ID`（uid + 首条 user 哈希派生）+ `<session>-turn-<user 消息数>` `Turn-ID`（同一轮工具步骤共用）；主对话不发 `X-RACCOON-Call-Kind` |
| 单飞刷新 + refresh 轮换原子落盘 | JustCnc、haoxinyu1、niyou | `_ensure_token` / `_atomic_write` |
| 选号排序键 + 软容量 | niyou、xxcyou3、ShourGG、rsfree | `RaccoonPool.pick` |
| 未知模型直接拒绝 | JustCnc、haoxinyu1、rsfree | `resolve_model` + `strict_models` |
| 出站字段白名单 | JustCnc（未知字段回 500 而不是 400） | `CHAT_FIELD_ALLOWLIST` + `_apply_field_allowlist` |
| 思考控制只走 `extra_body.thinking` | XcodeFish、misakano7545、xiuchuan666 | `_normalize_thinking`（`reasoning_effort` / `enable_thinking` / 顶层 `thinking` 统一翻译） |
| `max_tokens` 范围从错误里读、只夹一次 | flying-dragon-ai、niyou、ShourGG | `_clamp_max_tokens` |
| 账号级风控分档 + 整号停手 | flying-dragon-ai、ShourGG；niyou #171 修正 | `RaccoonRestricted` + `note_restriction`：200108 12h / 200109 4h，`restricted_until` 写 `state.json`；无业务码仍回落 `restrict_ttl_seconds` + jitter。冷却期内 keepalive/签到/积分/目录刷新不触网（旧「只放内存」做法已被 #171 取代） |
| `200114` 账号级模型服务被拒分流 | magpie-community/plugins 0.1.44–0.1.45（#2917）、Johorion 0.2.30、wdvipa（2026-12-23~25）；#2969 / yetone/magpie#11334（12-25 修正） | `_classify_error` / `_classify_stream_text` 新增 `model_denied`：HTTP 403、HTTP 200 业务信封、流式首帧或续期响应带 `200114` /「无权访问模型服务」→ `RaccoonRestricted(code="200114")`，不按 `session_dead` 强刷 token / 重放；**`open_chat` 按 `model_denied_cooldown_seconds`（默认 1800s）写 `cool_until` 软冷却**，不再写 4h `restricted_until` 把同号仍可用的 v1 非流式/控制面一起停掉（`#11334` 实证 v2 200114 而 v1 全 200），对话/生图换号 |
| 空 body 403 单独归 `edge_denied`（不进 session_dead） | Agent2Providers#84、codearts2api-panel#27（12-25）、magpie-community/plugins#2969（12-25） | 火山 WAF 拦机房出口 IP 回 `Content-Length: 0` + `X-TT-System-Error: 3` 的 403，同 token 直连仍 200；`_classify_error` 在 `session_dead` 前判空 body 403 → `edge_denied` → `RaccoonBusy(code="UPSTREAM_EDGE_DENIED")`；`open_chat` 走 `edge_cooldown_seconds`（默认 60s）软冷却，不刷 token、不记认证失败，错误消息附 `X-TT-System-Error` 便于排障。未知非空 403 仍按 `session_dead` |
| 余额不足业务码先于 5xx 判断 | free-llm-router、Johorion（12-28 巡检） | `_classify_error` 把 `_quota_signal`（`1000007`/`14018`）与 `_limiter_signal` 提到 502/504/5xx 之前：502 裹挟余额不足不再按网关错误重试罚号；401/403 原有语义保持（401+200113 仍是 session_dead） |
| chat 200901 原地 `/iam/confirm` 重放一次 | free-llm-router `src/providers/raccoon.ts:1287–1295,1380–1385`、Johorion 0.2.29 | `open_chat` 内层重试捕获 `RaccoonServerError(code="200901")` → `confirm_iam`（同 token、按 token 摘要去重缓存 300s 单飞）→ 原 token 原地重放一次；不刷 refresh、不换号；对照 `get_user_info` 原有逻辑补齐 chat 路径 |
| 每日签到判据补强（账单失败不猜、setting_info 核业务日、v2 bills 回退） | niyou PR #180（`6805137`，12-19 合入）、magpie-community/plugins#1833/#3043（12-02 / 12-27）、liaoshaohua123/dsh-raccoon、官方插件 `index.mjs:1515–1600` | ① `_checkin_account` 删掉 `bal["daily"] > 0` 兜底：`daily_points` 是近 7 天未用完的每日池余量，账单报错时会把今天没领误判成已到账并写 `checked_in` 锁死全天；② 只读 `GET /api/web/office/v3/setting_info` 的 `daily_point_claim`：必须 `enabled` 且 `business_date_timestamp` 对应北京今日才信 `claimed` → `already`，`claimable` 当日直接报 `manual`（省掉无效 prepare + 5s 等待），业务日非今日判 `pending`；`probe_daily_claim` 同样校验 `prepare.business_date` 非今日回 `not_yet`；③ `fetch_income_bills` v1 失败时回退 `/points/v2/bills?type=income`（`cursor` 分页最多 5 页，仅 bills，不动 `POINTS_BASE`/`balance`） |
| 侧车/滑块判定收紧与错误码细分 | magpie#3043 / #1833、官方前端模块 71697 状态机、5115qwq PR#2、codearts2api-panel#24/#26 | 侧车 `classify_probe` 与滑块 `_decide_claim_outcome` 统一：`claimed` 必须 `enabled` 且业务日为今日（`business_date_timestamp`）；`credit` 只取账单实到账或响应真实 `granted_points`，无账单佐证记 0 并注明「金额未经账单确认」，不再拿待领面额/硬编码 300 兜底；`1000203/1000207` → `token_expired`（重新 prepare）、`1000202/1000206` → `retryable`、`1000205` 仍 `processing`；滑块上下文补 `office_identity=personal` cookie（缺它网页未登录、必 1000201），遇到 `/agreement` / `#agreement-consent` 返回 `needs_terms` 提示人工同意，**不自动勾选/提交**；侧车/滑块 bills v1 非 200 时回退 v2 |
| 按接单账号目录改写模型与 `-p` 后缀映射 | magpie-community/plugins 0.1.39/0.1.40（官方 `modelFor` / `listedModels`）、free-llm-router | 付费号目录模型带 `-p` 后缀、免费号不带，上游对目录外模型静默回默认模型回 200。`model_for_account`：精确命中 → bare↔`-p` 孪生 → 目录未知放行 / 两种拼写都无返回 None；`open_chat` 每次选中账号后把 `req_body["model"]` 改成该号目录拼写；`pool.pick` 去掉 `capable or candidates` 盲兜底（无号支持时 400 `model_not_found`）；`resolve_model` 接受 bare/`-p` 孪生；混合付费/免费池 `/v1/models` 按去后缀 id 只列一次，单一种类保持上游原样 |
| 代理槽 `{uid}`/`{session}` 粘性会话模板 | niyou `2185fa3`（v2.8.8+） | `raccoon_settings.resolve_proxy_url` / `sticky_session_token`（`sha256("wb-sticky:"+uid)[:12]`）：只替换 `@` 前 userinfo 段的占位符（同时兼容旧存储的 `%7Buid%7D` 编码形态），不动 scheme/host/port、不泄露真实 uid；`apply_proxy_slots` 按账号 uid 解析；`normalize_proxy_url` 保留模板占位符不转义 |
| 面板账号行展示脱敏手机号 | 官方 magpie 插件 `accountPhoneOf`、niyou open issue #255 | `get_user_info` 提取 `phone` 并本地脱敏（`138****8000`，已脱敏原样保留）存入 `auth["phone"]`；`RaccoonAccount.view()` 返回 `phone`，面板 `.who .id` 行展示 uid · 手机号 |
| 设备绑定走 `/devices_current_bind` | flying-dragon-ai、BlackTor | `bind_device`（`100002` 已绑定算成功） |
| 生图/改图完整实现 + 限流原地重试 | rsfree、niyou | `generate_image` / `edit_image` + `_post_image` 重试 |
| 生图派发前预算预检（硬下限） | niyou（`9608508`，`remain - cost >= reserve`） | `_image_cost_block` + `_learn_image_cost` |
| 进程内 60 秒环形桶 RPM/TPM/并发 | niyou（v2.6.0 `_LiveUsage`） | `_LiveUsage` + `/admin/usage` 的 `live` 字段 |
| 协议层只做翻译 | ShourGG | `raccoon_anthropic.py`（纯函数，可单测） |
| 思考复读守卫 | rsfree | `raccoon_loopguard.py` |
| 请求体按实际读取限流 | ShourGG | `_read_body`（chunked / 伪造长度都拦） |
| 模型别名前缀通配、不做 tier 回退 | misakano7545、XcodeFish | `model_aliases` |
| 流式不设总超时 | Buddy2api、haoxinyu1、misakano7545 | 流式独立 socket 超时 |
| SSE 注释保活帧（静默期防中间层断流） | ShourGG（`17df3bc`，`: keep-alive\n\n` + 行边界保护） | `stream_heartbeat_seconds` + `_HeartbeatRaw` |
| 隐藏模型默认列出 | rsfree、xxhhlk | `include_upstream_hidden` |
| 目录是唯一事实源 | xxhhlk 的反例 | 兜底条目打 `fallback` / `unverified` |
| 不假装成功 / 不编造金额 / 不误伤账号 | rsfree、XcodeFish、Buddy2api | 未知模型 400；积分只展示不换算百分比；风控只停放不封禁 |
| 自动签到默认开启、账号间错峰 | niyou（默认 true，日上限 3 次/间隔 1h）、mickeu、xiuchuan666；6ed5eed（v2.8.1）跳过冷却号 | `credits_auto_claim` 默认 true，沿用 `checkin_delay_min/max` 账号间随机延时（niyou 原实现是裸循环连签）；自动签到跳过 `cool_until` 未到期的账号，不消耗其当日重试额度 |
| 签到只在 08:00 后跑、失败 3 分钟补一轮 | mickeu（`d8efbef`，凌晨上游账单未同步） | `CHECKIN_EARLIEST_HOUR=8`：凌晨不调度也不消耗当天重试额度（**定时任务与自动签到两条路径都受约束**，面板单账号「签到」是人工操作不受限）；`manual` 不打 `checked_in` 标记，白天重试可自愈 |
| 每日积分 v2 协议探测（`prepare` → `daily-claim`） | mickeu（`0fdcb4d`，Go + WebView 过验证码） | `probe_daily_claim`：只探第一步拿 `claim_token`，判「待人工领取」并在面板给领取入口；不猜验证码、不逐号硬撞 |
| 半自动领取：官方页面人工过验证码 + 自动回读确认 | niyou（#182 浏览器实测的入口与按钮；维护者 12-19 拒绝自动拖滑块） | `CLAIM_PAGE` 指向官方 `/work/home`（「领取积分」按钮页，页面在浏览器会话内自己 prepare + daily-claim）；面板「领取」先用一次性票据（`POST /admin/accounts/claim-ticket`，300s、单次、绑 uid）打开 `/work/home#rc_ticket=…`，配合 Stay / 油猴用户脚本（`GET /claim/stay.user.js`，面板「账号」页一键复制 / 下载；同一份脚本也在 [justin0406/Scripts](https://github.com/justin0406/Scripts)）：脚本在官方页自动读票据，经 `GET /claim/bm/<ticket>`（CORS 只允许 `https://xiaohuanxiong.com`）换该账号 access_token 并写入 `xhx_token`/`raccoon_token` cookie 后刷新（免手动登录；浏览器禁止从本域直接给官方域写 cookie）；并启动 20s/60s/3min 回读（切回页面也会触发），到账以 `daily_grant` 流水为准。网关不代领、不碰验证码 |
| 管理面 UA 对齐桌面端 | ShourGG（v1.2.7）、niyou（`64d5d2a`，#122/#111） | 管理接口/目录/积分仍用默认桌面端 Electron UA（`RaccoonDesktop/1.3.2 Chrome/130.0.6723.118 Electron/33.2.0`，`WB_RACCOON_USER_AGENT` 可覆盖；`client_version` 只控制管理面 `x-client-version`）；chat 走下方 SDK 指纹（`chat_client_version` 单独控制） |
| 客户端版本 v1.3.2 与控制面设备 ID | niyou（`c729e368` / #160）、rsfree（`46b6c3e1`）；#171 收回 chat 设备 ID；6ed5eed（v2.8.1）恢复控制面设备头 | `DEFAULT_CLIENT_VERSION = v1.3.2`；绑定/心跳沿用显式请求头；`_auth_headers` 对目录/积分/签到/生图等控制面请求附带已绑定的 `X-Client-Device-ID`；chat SDK 路径在 `_client_chat_once` 明确剥离该头 |
| 完整 SDK 指纹 + 官方会话头 | niyou（#171 / `601d870`，v2.7.9）起手；2027-01-02 按 1.3.9 MITM 与官方插件 0.1.50 校正（见下表新增行） | `_sdk_client_headers`：`AsyncOpenAI/Python 2.8.0` + `X-Stainless-*` + `X-Client-OS-Version` + `x-client-*`；`_conversation_session_id` 生成 UUID 形状会话 id、`_conversation_turn_id` 生成 `<session>-turn-<user 数>`；chat 不带 `X-Client-Device-ID`、不带 `X-RACCOON-Call-Kind`，`Accept: application/json`。管理面 UA 不受影响 |
| 单号 1h 成功调用预算（默认关） | niyou（#171 `hourly.go` 语义）；本机 12-19 修正 | `hourly_limit` 默认 **0**、上限 50；`recent_successes` 只记成功调用并滚 1h；`pick` 硬门，全池达限回 429 且不派发。`test_account` 等管理动作不计数，计数内存态重启归零。**默认关闭**：40 上限上线后 14 分钟误拦 80 次成功，已退回按需启用 |
| 上下文超限单列 | rsfree（`b2bd67bb` / v0.1.91） | `_context_limit_signal` + `RaccoonContextLimit`：HTTP 与流内错误帧都识别，固定文案回 400 `context_length_exceeded`，不换号、不冷却、不回显上游阈值/请求 id；不做选号前的窗口预检（本地无可靠模型窗口） |
| 明确审核码归内容拦截 | rsfree（`4043e17b` / `b3e5ac22`） | `_content_filter_signal`：敏感词（`COMMON_SENSITIVE_WORDS` / `100041`）与图片审核（`new_sensitive`、`1026`+审核措辞）与状态码无关地按拒答处理，账号不罚、不重放、不回显被拒正文；没有审核码的 400 仍是 `client` |
| 思考档位 `raccoon_thinking_level` 透传 | rsfree（`70ec873`，2026-12-15 实测） | 白名单放行该顶层字段（`off` / `level_1`…`level_5`，其余值本地丢弃）；只在客户端显式传时发，**不做默认注入最高档**；v1 非流式实测无效，只对流式（v2）有效；Anthropic 面不带此字段 |
| 标准思考档位映射与模型能力声明 | niyou（`eb33938` / #179，v2.7.9；`d28856d`，v2.8.0 边界修复） | `_standard_effort` / `_normalize_thinking` 将 `reasoning_effort`、`reasoningEffort`、`reasoning.effort` 和标准 `thinking` / `enable_thinking` 映射为 `raccoon_thinking_level`（`low→level_1`、`medium→level_3`、`high→level_4/level_5`、`max→level_5`，保留显式 `level_2/level_4`）。`fetch_models` 把目录里的 `canDisableThinking` / `rawLevels` 写入 `raccoon/provider-catalog.json`；同一模型同时具备 `level_4` 与 `level_5` 时 `high→level_4`，其余仍 `high→level_5`；官方不可关闭思考的 7 个模型（目录声明优先）收到 `off`/`none`/禁用时回落到目录最低非关闭档（无目录值兜底 `level_1`）。`/v1/models` 只声明上游 `params.raccoon_thinking`，缺省不补默认档位。档位实际生效仍取决于上游模型，未发真实推理请求复验。 |
| 会话失效 200009 与 Kimi-K3 采样约束 | niyou（`6244944`，v2.8.1「12 月上游对齐」） | `_session_dead_signal` 认业务码 `200009`（流内错误按 `session_dead` 处理）；`_apply_raccoon_sampling_constraints` 仅在客户端显式发送且为数值时，把 Kimi-K3 系列的 `top_p→0.95`、`presence_penalty→0`、`frequency_penalty→0` 预修正，不注入缺省字段、不改其它模型。审核码 `100041`/`1026` 等本地已由 `_content_filter_signal` 按拒答处理（沿用既有 403 `rejected` 出口，不改上游 `content_blocked` 命名）。 |
| 代理槽支持 SOCKS5 / SOCKS5H | niyou（`574c901` / #99，纯标准库 RFC 1928/1929） | `raccoon_socks5.py` + `_opener`，`socks5://` / `socks5h://` 含账号密码与远端 DNS |
| 账号级治理字段 | niyou（v2.5.3） | `group` / `weight`(1..100，乘进选号权重) / `reserve_credits`（触线停派） / `disabled_models`（模型级禁用），随 `state.json` 落盘，面板行内可改，导入 JSON 也认 |
| 非流式走同源 `/llm/v1` | rsfree（`41afa37`，2026-12-15 实测；本机复验） | `_chat_url`：请求体 `stream != true` 且基址以 `/v2` 结尾时改打 `/llm/v1/chat/completions`（绕开 v2 的 200109 锁、不扣积分）；v1 的 SSE 是坏的，流式仍走 v2；非 `/v2` 基址不猜路径 |
| 正文超时两段重试 | niyou（`#103` / `1c9d57eb3`） | `body_timeout_seconds` + `_reopen_chat`（先同号再换号）+ usage `auto_retry`；流式只在「还没吐过正文」时重开 |
| 封禁/风控 webhook 告警 | jushenzhidao（`f0b2eeaf`，封号长退避 + 告警） | `alert_webhook_url` / `_kind` / `_dedup_seconds`，按 uid+事件去重，异步发送不阻塞请求 |
| 签到判据以流水为准 | xiuchuan666（`b10fc1a8` / E-041）、DaBinBinah（`d7cbd36` / v0.1.3） | `_check_daily_grant` 改看 `created_at`（`grant_at` 是账期零点）；`granted:false` 双义，需回查 `type=income` 流水才定案；`points > 0` 才算实到账（0/缺失的 `daily_grant` 行不计） |
| 余额不足认业务码 | rsfree（`14c8547` / v0.1.58） | `_quota_signal` 认业务码 `1000007`（HTTP 400「积分余额不足」），消息被转译/省略时也不漏判 `plan_limit` |
| 业务码细分：未授权 / 服务错误 / 短限流 | Johorion 0.2.26–0.2.27、soapwong 0.1.5、5115qwq 0.1.5、nircikt 0.4.22（2026-12-17~22） | `_session_dead_signal` 认 `200001` / `200003` / `200009`；`_service_error_signal` 把 `200901–200905` 归 `server`（不踢号）；`_limiter_signal` 认 `200113`（「短时间内使用量较高」）走普通 429 退避而非风控/参数错；HTTP 200 业务信封按码分类并保留 `code`（`get_user_info` 与 chat 的 `200901` 均会原地 `/iam/confirm` 重放一次） |
| 续期请求带被替换的 access token | Johorion 0.2.26 / soapwong 0.1.5（转述官方 1.3.3 `accountRequests.request('refresh', {refresh_token}, token(accessToken))`） | `_refresh_once` 在 body `refresh_token` 之外附 `Authorization: Bearer <当前 access_token>`；续期信封只有 `200001` / `200003` / `200009` 判登录过期，`200901–200905` 按服务错误、`200113` 按限流、未知业务码不再一律踢号 |
| `client_version` / `chat_client_version` 必须是可打印 ASCII | niyou（`f7e9a7b`，v2.8.8+） | `save_config` 在 `enabled=true` 时校验 `client_version` 与 `chat_client_version` 全为 32..126；非 ASCII（如全角点）拒绝落盘，避免发请求时 `UnicodeEncodeError`。存量写坏版本号仍允许 `{"enabled": false}` 自救关闭 |
| 代理槽 `max_accounts` 账号上限 | niyou（`9a2544a`，PR #261 / v2.9.0） | 槽位新增 `max_accounts`（0=不限，上限 10000）；只统计绑定该槽且未停用的账号。`set_proxy_slot`（启用态改绑）、`enable` 超限抛 `RaccoonSlotFullError`（400）；`set_all(enabled=true)` 跳过满额槽并返回 `skipped_full`/提示。面板代理槽可编辑上限 |
| Anthropic 面 `stop_reason` 纠正 | niyou（`b6318da`，v2.9.3，2026-12-28） | 上游 `finish_reason=stop` 却已产出工具调用时，`from_chat_response`（非流式）与 `translate_stream`（流式收尾）把 `stop_reason` 从 `end_turn` 改为 `tool_use`，避免 Claude Code 等按 `stop_reason` 判断是否执行工具的客户端漏执行；纯文本 `stop` 仍为 `end_turn` |
| 流式 `tool_calls` 增量省略空 `function.name` | niyou（PR #276 / `0af4708`，v2.9.4，2026-12-29） | `RaccoonStream.__iter__` 在输出 delta 前删掉 `tool_calls[].function.name == ""` 的空占位与空 `tool_calls` 列表，保留有效工具名、下标、id 与参数分片，避免客户端用空 name 覆盖已收到的工具名；OpenAI 与 Anthropic 流式共用该迭代器 |
| 旋转 `refresh_token` 单次使用 + 结果未知保护 | niyou（PR #277 / `0af4708`，v2.9.4；PR #282 身份一致性语义，open） | `_refresh_once` 改走 `_http(..., single_use=True)`：专用新建连接（不复用/不重试/不跟随 3xx/`Connection: close`），建连阶段失败抛 `UpstreamNotSent`（未发出，可重试不标记）；发出后超时/断连、5xx、3xx、非 JSON、缺 `access_token` 或身份不符时把 `sha256(refresh_token)` 写入账号文件 `refresh_uncertain_digest`，`_ensure_token` 对同一枚 RT 不再自动重提（旧 access token 未过期则继续用，过期/显式 force 才报 `REFRESH_UNCERTAIN`）；续期返回的 `uid` 字段或 JWT uid 与账号不符时拒绝落盘；`update_tokens` / 重新登录换新 RT 自动解除；`view()` 暴露 `refresh_uncertain`，keepalive 归类为 `uncertain`；`_session_dead_signal` 补齐 session/refresh token 失效措辞 |
| 循环 `$ref` 工具 schema 截断并原号重放一次 | 官方 Magpie `raccoon` 0.1.47（PR #3084 / `714b3641`，关闭 #3066；2026-12-30） | `raccoon_msg_norm.uncycle_cyclic_tools`：只对 `$ref` 自指/互指成环（支持 `#` 根、`#/$defs/...` JSON Pointer `~0`/`~1`/URI 解码）的工具展开最多 4 层并按节点预算（`DEEP_NODES` 1000 / `REF_NODES` 20000）截断（截断处只留 `type`，array 补空 `items`），非循环工具不重写；`open_chat` 收到含 `cyclic $ref` 的 400 且请求体确有改写时同账号原地重放一次（保持模型/`raccoon_thinking_level`/`max_tokens`，不换号不冷却），截断后无环可再截天然限一次；成功一次后按上送模型记入有界 LRU（128）`CYCLELESS`，后续请求先预截断。OpenAI/Anthropic、流式/非流式共用 |
| `1000208` 领取服务繁忙归可重试 | liaoshaohua123/dsh-raccoon、L0NE-6/Raccoon-Daily（2026-12-30 巡检交叉印证） | `tools/claim_slider/raccoon_claim_slider.py` 的 `_decide_claim_outcome` 把 `1000208` 与 `1000202/1000206` 同列为 `retryable`（不是验证码失败也不是票据过期）；账单实到账/已 claimed 仍优先判已到账 |
| 会话身份与 chat 指纹对齐桌面端 1.3.9（MITM） | nircikt 0.4.27/0.4.28（`98517c7b` / `e51e8ad9`，2027-01-01 桌面端 1.3.9 MITM seq 309/310/320/335 基线）、官方 Magpie `raccoon` 0.1.50（#1569 / `cec32dee`）、交叉参考 plugins PR #2650（open，未吸收其任务设备头形态） | ① `X-RACCOON-Call-Kind` 不再发本地独有的 `main`（官方插件用 `session_turn`、1.3.9 MITM 主对话不带，取省略）；`Session-ID` 改 UUID 形状（uid + 首条 user 摘要哈希生成 v4 UUID，跨重启稳定、无内存状态）；`Turn-ID` 改 `<session>-turn-<user 消息数>`（同一用户轮的工具步骤共享，新 user 才递增）。② `_sdk_client_headers` 固定 `X-Stainless-OS: Windows`、`X-Stainless-Arch: other:amd64`（消除 Linux 容器 `Stainless-OS: Linux` 配 `desktop-windows-x64` 的矛盾），chat 独立默认 `chat_client_version=v1.3.9`（管理面 `client_version=v1.3.2` 不动），补 `X-Stainless-Raw-Response: true`，`X-Stainless-Read-Timeout` 对齐官方 `1200.0`。③ `X-RACCOON-Title` 只发可打印 ASCII ≤32（去 CJK 的 `%XX` 编码；上游对非法 Title 回 502 `Header 'X-RACCOON-Title' has invalid value`），优先客户端 `title`、否则首条 user 文本，非 ASCII 回退 `Box-Agent`；chat 与生图路径共用 `_safe_header_title` |

明确**没有**照搬的：

- 共享官方客户端的 refresh_token（refresh 是单次语义，会互相顶掉）→ 桌面端导入账号默认不续期。
- 管理面客户端版本默认上调：官方自动更新清单 Win `latest.yml` 1.3.9（12-30）、`mac/latest-mac.yml` 1.3.8（12-29）；但管理面 `USER_AGENT` 在导入期按 `DEFAULT_CLIENT_VERSION` 固定生成、Chrome/Electron 段仍是旧值，只改 `client_version` 会造成 `x-client-version` 与 UA 版本分裂，且控制面头线上零风控 → **管理面默认仍 `v1.3.2`**，需要时用 `client_version` / `WB_RACCOON_USER_AGENT` 覆盖。**chat 路径不受此约束**（走 `AsyncOpenAI` SDK UA），已单独按 MITM 基线把 `chat_client_version` 默认升到 `v1.3.9`（如需回退用 `chat_client_version` 覆盖）。PR #2650 的任务形态（带 `x-client-device-id`/`X-Org-Code`、`Title: Box-Agent`）未合并、免 200109 仅个案观察，本轮不吸收。
- 首帧前 prefill 心跳（xingluo `9ccb9be`，10s 无首包后每 15s 发 `: keep-alive`）→ 与「首帧预读后再决定 HTTP 状态码」冲突，暂不做；现有心跳仍只在首帧之后发。
- 第三方自建验证码控件 / 独立注入 captcha SDK / 官方客户端 CDP 抓 `captcha_param` 桥接（5115qwq v0.1.5、Johorion、Bring5、J-Heibang v0.18.49）→ 本仓仍由 `sidecar/claim` 打开官方页面、在页面回调内提交；`1000201` 保留同一实例等待、`1000204`/`1000205` 终态处理与 `HeadlessChrome` UA 替换已在 `tools/claim_slider` 中。
- 把 v1 当主通道（BlackTor 与 ShourGG 结论相反，风控随时间变化）→ 只对非流式切 v1，流式仍走 v2。
- 硬编码 vision 黑名单（三份实测互相矛盾）→ 不写死任何一边。
- 内容审核误报恢复阶梯（ShourGG）→ 破坏性层级会改语义，暂不做。
- 进程内 httpx transport（ShourGG）→ 坚持零依赖标准库。
- 单实例内存态当全局状态（xxcyou3、ShourGG）→ 单实例部署下接受软约束，多实例需自行加共享态。

---

## 许可

MIT，见 [LICENSE](LICENSE)。上游 [niyouqianma/workbuddy2api-hub](https://github.com/niyouqianma/workbuddy2api-hub) 同为 MIT。
