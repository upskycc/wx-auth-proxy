#!/usr/bin/env bash
# 运行授权代理：程序会自动查找当前目录的 config.yaml / config.yml / config.json，
# 找不到才退回环境变量（.env）
set -euo pipefail
cd "$(dirname "$0")"

if [ -f .env ]; then
  set -a
  source .env
  set +a
fi

exec go run .