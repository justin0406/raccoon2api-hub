# Raccoon daily-claim sidecar（cst-hk）

独立于网关的每日积分领取容器：**cst-hk 跑浏览器**（2C/1974MB，Docker 26.1.5 + Compose v5.8.1，2026-12-22 安装），**aliyun-hk 只做账号只读副本同步与网关**。

- 镜像：`ghcr.io/justin0406/raccoon2api-hub-claim:latest`（linux/amd64，Python 3.11 + Playwright 1.60 + Chromium）
- 代码：`claim_sidecar.py`（HTTP `127.0.0.1:8793`：`/health`、`/status`、`POST /claim`；只读 `/data/raccoon`，状态在 `/state`，串行、单账号失败即停）+ `tools/claim_slider/raccoon_claim_slider.py`（官方页面 UI，`captcha_param` 只在页面回调内提交）
- cst-hk 目录 `/root/raccoon-claim/`：`compose.yml`（本目录 `compose.yml`）、`accounts/`（10001:10001 / 700，同步来的凭据副本）、`state/`（state.json、失败截图、原型日志）
- 默认每天 **08:05（Asia/Shanghai）** 自动跑一轮（`CLAIM_SCHEDULE_WINDOW_MINUTES=10`）；`CLAIM_BROWSER_CHANNEL=chromium`（完整 Chromium 新无头）
- aliyun-hk 侧：`/root/raccoon2api/sync-claim-accounts.sh` + root cron `50 7 * * *`（cron 已 `active`），通过 `/root/.ssh/id_ed25519_cst_hk`（cst-hk `authorized_keys` 带 `from="47.83.16.159"`）用 tar-over-ssh 覆盖同步账号 JSON（`state.json` / `provider-catalog.json` 除外），不写网关数据目录

## 常用命令

```bash
# aliyun-hk：立即同步账号副本（cron 每天 07:50 自动跑）
ssh aliyun-hk '/root/raccoon2api/sync-claim-accounts.sh'

# cst-hk：状态 / 健康 / 日志
ssh cst-hk 'curl -s http://127.0.0.1:8793/status; docker logs --tail 30 raccoon-claim'

# cst-hk：只探测，不启动浏览器
ssh cst-hk 'curl -s -X POST http://127.0.0.1:8793/claim -H "Content-Type: application/json" -d "{\"dry_run\":true}"'

# cst-hk：手动触发单账号（force=true 忽略当日已处理记录，谨慎用）
ssh cst-hk 'curl -s -m 180 -X POST http://127.0.0.1:8793/claim -H "Content-Type: application/json" -d "{\"uid\":\"8457879\",\"force\":true}"'

# cst-hk：更新 compose / 镜像
ssh cst-hk 'cd /root/raccoon-claim && docker compose pull && docker compose up -d'
```

## 2026-12-22 实测记录

1. **aliyun-hk 不可行（已回滚）**：407MB RAM + 1GB swap 与网关同机时，Chromium 启动后宿主机 swap/IO 拖死，load 平均 12–15、网关 healthcheck 短暂 unhealthy、SSH 卡顿，160s/260s 两次都未到点击；已 `docker rm -f` + 删镜像 + 恢复服务器 compose，网关无残留。
2. **cst-hk 首次（bundled headless shell）**：`8457879` 官方页面正常 prepare/滑块，但 3 次拖动均客户端拒绝（只出现点击后的首次 `1000201`，未触发 verify 回调），96s 结束，宿主机稳定（load 0.28，内存峰值 ~67MB）。
3. **cst-hk 改用完整 Chromium（`CLAIM_BROWSER_CHANNEL=chromium`）**：`8457879` force 重试 **1 次拖动即成功**：prepare 200 → 首次无痕 `1000201` → drag #1（57 步 279.5px）→ `daily-claim` 200 `code:0 status:claimed granted_points:300`，余额 4170 → **4470**，`bill_points_today=300`；总耗时 **30.6s**，容器峰值 **519MiB/900MiB**，宿主机 load 0.19、可用内存 1.6GB。
4. 同日两账号：`8364375` 已于 07:21 由本机原型（经 aliyun-hk 出口）领取 +300；`8457879` 由 cst-hk sidecar 领取 +300；cron 同步脚本已用 cron 最小环境实测。
5. 已知：cst-hk 出口 `70.39.206.152`（香港）与 aliyun-hk 出口 `47.83.16.159` 不同；headless shell 在首次测试被滑块客户端拒绝，**不要**移除 `CLAIM_BROWSER_CHANNEL=chromium`。样本仅 2 账号 1 天，长期通过率待观察。
