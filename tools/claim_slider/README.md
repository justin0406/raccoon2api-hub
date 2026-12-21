# Raccoon 每日积分：官方页面 + 拟人滑块原型（实验）

独立实验脚本，**不进入网关运行路径 / Docker 镜像 / 依赖**（`Dockerfile` 只拷贝顶层 `*.py` 与 `panel.html`）。

依赖：Python Playwright + Chromium

```bash
python3 -m playwright install chromium
```

## 用法

```bash
# 只查状态，不点击（推荐先跑）
python3 tools/claim_slider/raccoon_claim_slider.py \
  --account-file /path/to/<uid>.json --status-only

# 查看 /work/home 页面上可见的「领取积分」入口（不点击）
python3 tools/claim_slider/raccoon_claim_slider.py \
  --account-file /path/to/<uid>.json --inspect

# 真实领取一次（默认 headless Chromium；单账号；最多 3 次拖动 / 2 次刷新，40s 预算）
python3 tools/claim_slider/raccoon_claim_slider.py \
  --account-file /path/to/<uid>.json \
  --result-file /tmp/claim-result.json --debug-dir /tmp/claim-debug

# 可选：经 SSH SOCKS 让浏览器出口与 aliyun-hk 服务器一致
#   ssh -f -N -D 127.0.0.1:18923 aliyun-hk
#   ... --proxy socks5://127.0.0.1:18923
```

输入凭据优先级：`--account-file`（`access_token`/`token`）→ `--token-file` → stdin JSON → `RACCOON_TOKEN`；token 不会打印到 stdout/stderr/结果文件。

## 流程（全部走官方页面）

1. 给 `xiaohuanxiong.com` 加 `xhx_token` / `raccoon_token` cookie，打开 `/work/home`；
2. 用 `setting_info` + `/points/v1/bills`（`daily_grant`、`points>0`、北京时间今日）做领取前后对账；
3. 点击页面自己的「领取积分」，由官方 JS 执行 `prepare` → 阿里云 CAPTCHA V2（`SceneId=1pkmy0x3`、`prefix=hk1r5l`）→ `daily-claim`；
4. 官方滑块出现时，以 `page.mouse` 逐点拟人拖动（约 56–68 步 / 0.85–1.2s / cos 缓动 / 纵向 sin 抖动 / 抬前停顿）；`1000201` 时保留同一流程等待重试或点 `#aliyunCaptcha-sliding-refresh`，全程有界；
5. `captcha_param` 只在页面 `captchaVerifyCallback` 内提交，不抽取、不落盘、不外传；不接第三方打码；
6. 输出单行 JSON（outcome / drags / claim_responses 摘要 / 余额 / 账单对账）；失败截图可选。

## 2026-12-22 首轮实测

- 账号 `8364375`（aliyun-hk 出口 `47.83.16.159`，经 SSH SOCKS 隧道；macOS 本机 Playwright 1.60 + Chromium 148 `channel="chromium"` 新无头；UA 去掉 `HeadlessChrome/`）
- `prepare` code=0 → 首次无痕 `1000201 captcha_invalid` → 滑块出现 → drag #1（63 步，279.5px）→ `daily-claim` HTTP 200 `code=0, status=claimed, granted_points=300`；余额 3764 → 4064
- 流水约 7–12s 后落库：`biz_type=daily_grant, points=300, created_at=2026-12-22T07:21:43+08:00, expire_at=2026-12-28T23:59:59+08:00`
- 样本仅 1 个账号 1 次；不代表通过率，不用于批量领取。
