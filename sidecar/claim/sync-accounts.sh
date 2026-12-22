#!/bin/sh
# Push read-only account credential copies from aliyun-hk to the cst-hk claim sidecar.
# Install on aliyun-hk as /root/raccoon2api/sync-claim-accounts.sh, cron:
#   50 7 * * * /root/raccoon2api/sync-claim-accounts.sh >> /root/raccoon2api/sync-claim-accounts.log 2>&1
# Never log tokens; only file names and timestamps.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

KEY="${CLAIM_SYNC_KEY:-/root/.ssh/id_ed25519_cst_hk}"
REMOTE_HOST="${CLAIM_REMOTE_HOST:-70.39.206.152}"
REMOTE_PORT="${CLAIM_REMOTE_PORT:-65522}"
REMOTE_DIR="${CLAIM_REMOTE_DIR:-/root/raccoon-claim/accounts}"
SRC_DIR="${CLAIM_SRC_DIR:-/root/raccoon2api/data/raccoon}"
SSH_OPTS="-i $KEY -p $REMOTE_PORT -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"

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
  exit 1
fi
echo "[$(date '+%F %T')] pushing files:${FILES}"
# shellcheck disable=SC2086
tar -cf - $FILES | ssh $SSH_OPTS "root@${REMOTE_HOST}" "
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
  ls -1 '${REMOTE_DIR}'/*.json | wc -l
"
echo "[$(date '+%F %T %Z')] sync done"
