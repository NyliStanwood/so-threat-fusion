#!/usr/bin/env bash
# Copy the pipeline code from this PC to Kali, from scratch every time, and optionally run a command there.
# Runs on the PC (Git Bash), not in Kali. The copy goes to ~/so-dev on Kali: that folder is DELETED first,
# so never edit or keep anything in it. Downloads and test results live in ~/lab-data and are not touched.
#
#   bash .claude/agents/sync-to-kali.sh                                           # copy only
#   bash .claude/agents/sync-to-kali.sh python data-fusion-pipeline/tests/run.py unit     # copy, then run it in ~/so-dev
#   bash .claude/agents/sync-to-kali.sh PIPELINE_IT=1 python data-fusion-pipeline/tests/run.py integration
#
# One-time setup (on the PC): a key used only for Kali
#   ssh-keygen -t ed25519 -f ~/.ssh/kali_lab -N ""
#   ssh -p 2223 kali@127.0.0.1 'mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys' < ~/.ssh/kali_lab.pub
set -euo pipefail

KALI_SSH="${KALI_SSH:-kali@127.0.0.1}"        # env
KALI_PORT="${KALI_PORT:-2223}"                # env. The forward made by 5.kali-vbox-create.sh
KALI_KEY="${KALI_KEY:-$HOME/.ssh/kali_lab}"   # env
REMOTE_DIR="so-dev"                           # in Kali's home. Fixed on purpose: it's deleted on every run
FOLDERS=(data-fusion-pipeline docs/data-sources labs)  # what the code and its tests read

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
die() { echo "ERROR: $*" >&2; exit 1; }

[ -f "$KALI_KEY" ] || die "no key at $KALI_KEY: do the one-time setup at the top of this script."
opts=(-i "$KALI_KEY" -o BatchMode=yes -o ConnectTimeout=10)
ssh -p "$KALI_PORT" "${opts[@]}" "$KALI_SSH" true \
  || die "can't log in to $KALI_SSH on port $KALI_PORT. Is Kali running, and is the key installed?"

# A clean local copy first, so that __pycache__ folders aren't sent
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$REMOTE_DIR"
for f in "${FOLDERS[@]}"; do
  if [ ! -e "$REPO/$f" ]; then echo "Skipped (not in the repo yet): $f"; continue; fi
  mkdir -p "$stage/$REMOTE_DIR/$(dirname "$f")"
  cp -R "$REPO/$f" "$stage/$REMOTE_DIR/$f"
done
find "$stage" -type d -name __pycache__ -prune -exec rm -rf {} +

ssh -p "$KALI_PORT" "${opts[@]}" "$KALI_SSH" "rm -rf ~/$REMOTE_DIR"
( cd "$stage" && scp -q -r -P "$KALI_PORT" "${opts[@]}" "$REMOTE_DIR" "$KALI_SSH:" )
echo "Copied to $KALI_SSH:~/$REMOTE_DIR"

if [ "$#" -gt 0 ]; then
  ssh -p "$KALI_PORT" "${opts[@]}" "$KALI_SSH" "cd ~/$REMOTE_DIR && $*"
fi
