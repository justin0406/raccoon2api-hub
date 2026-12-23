#!/bin/sh
# Push read-only account credential copies from aliyun-hk to the cst-hk claim sidecar.
# Install on aliyun-hk as /root/raccoon2api/sync-claim-accounts.sh, cron:
#   50 7 * * * /root/raccoon2api/sync-claim-accounts.sh >> /root/raccoon2api/sync-claim-accounts.log 2>&1
# Never log tokens; only file names and timestamps.
#
# 失败时在远端账号目录留一个 `.sync-failed` 标记：侧车看到就延后本轮定时任务，
# 而不是拿旧凭据把当天的槽位消耗掉（一次同步失败 = 当天全部账号漏领且无告警）。
# 部署（2026-12-23 升级）：把本文件放到 aliyun-hk 的
# /root/raccoon2api/sync-claim-accounts.sh（chmod 0755）；旧版不会写 .sync-failed。
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

KEY="${CLAIM_SYNC_KEY:-/root/.ssh/id_ed25519_cst_hk}"
REMOTE_HOST="${CLAIM_REMOTE_HOST:-70.39.206.152}"
REMOTE_PORT="${CLAIM_REMOTE_PORT:-65522}"
REMOTE_DIR="${CLAIM_REMOTE_DIR:-/root/raccoon-claim/accounts}"
SRC_DIR="${CLAIM_SRC_DIR:-/root/raccoon2api/data/raccoon}"
MARKER="${REMOTE_DIR}/.sync-failed"
SSH_OPTS="-i $KEY -p $REMOTE_PORT -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"

write_marker() {
  # 尽力而为：连不上远端时只能靠日志和退出码告警
  if ssh $SSH_OPTS "root@${REMOTE_HOST}" "date -u +%FT%TZ > '${MARKER}'" >/dev/null 2>&1; then
    echo "[$(date '+%F %T')] remote sync-failed marker written: ${MARKER}"
  else
    echo "[$(date '+%F %T')] could not write remote sync-failed marker" >&2
  fi
}

echo "[$(date '+%F %T %Z')] sync start -> ${REMOTE_HOST}:${REMOTE_DIR}"
cd "$SRC_DIR"
FILES=""
for f in *.json; do
  case "$f" in
    state.json|provider-catalog.json) continue ;;
  esac
  [ -f "$f" ] || continue
  FILES="$FILES $f"
done
if [ -z "$FILES" ]; then
  echo "[$(date '+%F %T')] no account json files found in $SRC_DIR" >&2
  write_marker
  exit 1
fi
echo "[$(date '+%F %T')] pushing files:${FILES}"
# shellcheck disable=SC2086
if tar -cf - $FILES | ssh $SSH_OPTS "root@${REMOTE_HOST}" "
  set -eu
  rm -rf '${REMOTE_DIR}.incoming'
  mkdir -p '${REMOTE_DIR}.incoming'
  tar -xf - -C '${REMOTE_DIR}.incoming'
  chown -R 10001:10001 '${REMOTE_DIR}.incoming'
  chmod 600 '${REMOTE_DIR}.incoming'/*.json
  mkdir -p '${REMOTE_DIR}'
  find '${REMOTE_DIR}' -maxdepth 1 -name '*.json' -delete
  mv '${REMOTE_DIR}.incoming'/*.json '${REMOTE_DIR}/'
  rmdir '${REMOTE_DIR}.incoming'
  chown 10001:10001 '${REMOTE_DIR}'
  chmod 700 '${REMOTE_DIR}'
  rm -f '${MARKER}'
  ls -1 '${REMOTE_DIR}'/*.json | wc -l
"; then
  echo "[$(date '+%F %T %Z')] sync done"
else
  echo "[$(date '+%F %T %Z')] sync FAILED" >&2
  write_marker
  exit 1
fi
