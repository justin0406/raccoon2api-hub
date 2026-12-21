# Raccoon daily-claim sidecar

独立容器，与 `raccoon2api` 并排运行在 aliyun-hk（镜像 `ghcr.io/justin0406/raccoon2api-hub-claim:latest`，仅 linux/amd64）。

- 只读挂载 `./data/raccoon:/data/raccoon:ro`，绝不写网关数据目录；状态/截图在自己 volume `./sidecar-state:/state`
- 默认每天 **08:05（北京时间）** 自动跑一轮（窗口 20 分钟；`CLAIM_AUTO=0` 关闭）
- 只对 `setting_info` 为 `claimable` 且当日未处理过的账号启动 Chromium；已领取/不可领直接跳过；单个账号失败即停止本轮（安全刹车）
- 浏览器流程复用 `tools/claim_slider/raccoon_claim_slider.py`（官方页面 UI，`captcha_param` 只在页面回调内提交）
- 宿主机只监听 `127.0.0.1:8793`：`GET /health`、`GET /status`、`POST /claim`（JSON：`{"uid":"...","force":false,"dry_run":false}`，不传 uid 则全部）
- 资源保护：`mem_limit 300m` / `memswap_limit 1100m` / `oom_score_adj 500`，OOM 时优先牺牲 sidecar 而不是网关

```bash
# 只探测，不启动浏览器
curl -s -X POST http://127.0.0.1:8793/claim -H 'Content-Type: application/json' -d '{"dry_run":true}'
# 手动触发单账号
curl -s -X POST http://127.0.0.1:8793/claim -H 'Content-Type: application/json' -d '{"uid":"8457879"}'
# 状态 / 日志
curl -s http://127.0.0.1:8793/status
docker logs --tail 50 raccoon-claim
```
