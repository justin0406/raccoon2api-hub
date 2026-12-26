# Raccoon daily-claim sidecar（cst-hk）

独立于网关的每日积分领取容器：**cst-hk 跑浏览器**（2C/1974MB，Docker 26.1.5 + Compose v5.8.1，2026-12-22 安装），**aliyun-hk 只做账号只读副本同步与网关**。

- 镜像：`ghcr.io/justin0406/raccoon2api-hub-claim:latest`（linux/amd64，Python 3.11 + Playwright 1.60 + Chromium）
- 代码：`claim_sidecar.py`（HTTP `127.0.0.1:8793`：`/health`、`/status`、`POST /claim`；只读 `/data/raccoon`，状态在 `/state`，串行、单号失败记录后继续下一个账号）+ `tools/claim_slider/raccoon_claim_slider.py`（官方页面 UI，`captcha_param` 只在页面回调内提交）
- cst-hk 目录 `/root/raccoon-claim/`：`compose.yml`（本目录 `compose.yml`）、`accounts/`（10001:10001 / 700，同步来的凭据副本）、`state/`（state.json、失败截图、原型日志）
- 默认每天 **08:05（Asia/Shanghai）** 自动跑一轮（`CLAIM_SCHEDULE_WINDOW_MINUTES=10`）；`CLAIM_BROWSER_CHANNEL=chromium`（完整 Chromium 新无头）
- aliyun-hk 侧：`/root/raccoon2api/sync-claim-accounts.sh` + root cron `50 7 * * *`（cron 已 `active`），通过 `/root/.ssh/id_ed25519_cst_hk`（cst-hk `authorized_keys` 带 `from="47.83.16.159"`）用 tar-over-ssh 覆盖同步账号 JSON（`state.json` / `provider-catalog.json` 除外），不写网关数据目录

## 常用命令

```bash
# aliyun-hk：立即同步账号副本（cron 每天 07:50 自动跑）
ssh aliyun-hk '/root/raccoon2api/sync-claim-accounts.sh'

# cst-hk：状态 / 健康 / 日志（设置了 CLAIM_TOKEN 后 /status 也要带 X-Claim-Token）
ssh cst-hk 'curl -s -H "X-Claim-Token: <CLAIM_TOKEN>" http://127.0.0.1:8793/status; docker logs --tail 30 raccoon-claim'

# cst-hk：只探测，不启动浏览器
ssh cst-hk 'curl -s -X POST http://127.0.0.1:8793/claim -H "X-Claim-Token: <CLAIM_TOKEN>" -H "Content-Type: application/json" -d "{\"dry_run\":true}"'

# cst-hk：手动触发单账号（force=true 忽略当日已处理记录，谨慎用）
ssh cst-hk 'curl -s -m 180 -X POST http://127.0.0.1:8793/claim -H "X-Claim-Token: <CLAIM_TOKEN>" -H "Content-Type: application/json" -d "{\"uid\":\"8457879\",\"force\":true}"'

# cst-hk：更新 compose / 镜像
ssh cst-hk 'cd /root/raccoon-claim && docker compose pull && docker compose up -d'
```

## 升级侧车（2026-12-23 版：CLAIM_TOKEN 鉴权 / status 鉴权 / CLAIM_BIND 默认回环）

新镜像已由 CI 推到 `ghcr.io/justin0406/raccoon2api-hub-claim:latest`（cst-hk 无 watchtower，
不会自动升级，需要手动 `docker compose pull && docker compose up -d`）。升级前先把 compose 改好：

1. 生成一个随机 token（例如 `openssl rand -hex 24`），只写进 cst-hk 的
   `/root/raccoon-claim/compose.yml` 的 `environment: CLAIM_TOKEN: "<值>"`
   （**不要**提交真实值到仓库；容器内仍必须保留 `CLAIM_BIND: 0.0.0.0`，宿主端口仍只发布
   `127.0.0.1:8793`）。
2. `cd /root/raccoon-claim && docker compose pull && docker compose up -d`。
3. 手动 `/claim` 与 `/status` 要带 `X-Claim-Token: <值>`；`/health` 仍无鉴权供 healthcheck。
   每日 08:05 的定时自动领取不走 HTTP，**不受** `CLAIM_TOKEN` 影响；未设 token 时 `/claim`
   关闭、`/status` 仅允许回环来源。
4. 账号同步脚本的新版在同步失败时会写远端 `.sync-failed` 标记（侧车据此延后本轮定时任务）。
   需把本目录 `sync-accounts.sh` 部署到 aliyun-hk 的 `/root/raccoon2api/sync-claim-accounts.sh`
   （旧版不会写标记）。

## 2026-12-26：单号失败不再刹车（v0.1.1）

当天 08:05 定时轮：`8364375` 三次滑块均 `1000201 captcha_invalid`，旧版 `stopped_after_failure`
让 `8457879` 完全没被尝试（两号当日都保持 `claimable`、各待领 300）。改为单号失败（`captcha` /
`auth_required` / `超时` / 脚本错误）只记 `failures` 并继续下一个账号；`outcome` 仍为 `completed`，
批次级异常与看门狗（`watchdog_timeout`）仍会中止剩余账号。`/health` 的 `version` 升为 `0.1.1`。

## 2026-12-22 实测记录

1. **aliyun-hk 不可行（已回滚）**：407MB RAM + 1GB swap 与网关同机时，Chromium 启动后宿主机 swap/IO 拖死，load 平均 12–15、网关 healthcheck 短暂 unhealthy、SSH 卡顿，160s/260s 两次都未到点击；已 `docker rm -f` + 删镜像 + 恢复服务器 compose，网关无残留。
2. **cst-hk 首次（bundled headless shell）**：`8457879` 官方页面正常 prepare/滑块，但 3 次拖动均客户端拒绝（只出现点击后的首次 `1000201`，未触发 verify 回调），96s 结束，宿主机稳定（load 0.28，内存峰值 ~67MB）。
3. **cst-hk 改用完整 Chromium（`CLAIM_BROWSER_CHANNEL=chromium`）**：`8457879` force 重试 **1 次拖动即成功**：prepare 200 → 首次无痕 `1000201` → drag #1（57 步 279.5px）→ `daily-claim` 200 `code:0 status:claimed granted_points:300`，余额 4170 → **4470**，`bill_points_today=300`；总耗时 **30.6s**，容器峰值 **519MiB/900MiB**，宿主机 load 0.19、可用内存 1.6GB。
4. 同日两账号：`8364375` 已于 07:21 由本机原型（经 aliyun-hk 出口）领取 +300；`8457879` 由 cst-hk sidecar 领取 +300；cron 同步脚本已用 cron 最小环境实测。
5. 已知：cst-hk 出口 `70.39.206.152`（香港）与 aliyun-hk 出口 `47.83.16.159` 不同；headless shell 在首次测试被滑块客户端拒绝，**不要**移除 `CLAIM_BROWSER_CHANNEL=chromium`。样本仅 2 账号 1 天，长期通过率待观察。
