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

## 资源要求与 aliyun-hk 结论（2026-12-22 实测）

- **至少 1GB 内存 / 2 核**；`python:3.11-slim` + Playwright Chromium 镜像约 1.82GB。**默认不写入 `deploy/compose.yml`，不要部署到 407MB 的 aliyun-hk 网关机**。
- aliyun-hk（407MB RAM + 1GB swap，与网关同机）实测：侧车 dry-run 探测正常，但真实领取启动 Chromium 后宿主机被 swap/IO 拖住，`browser.close()` 可卡住数分钟，260s 子进程超时仍未执行到点击，期间网关 Docker healthcheck 短暂变 unhealthy、SSH 卡顿。已回滚：移除容器/镜像并恢复服务器 compose，网关恢复正常；第二轮账号 `8457879` 未扣未领（仍 claimable）。
- `--fast-exit` + 进程组清理 + `mem_limit 300m / cpus 1.0` 已加入原型与侧车镜像，但**仍不建议在 407MB 机器上运行**；请迁到 ≥1GB 的独立机器（如 cst-hk 2C/1974MB，需装 Docker），并同步账号只读副本/触发。
