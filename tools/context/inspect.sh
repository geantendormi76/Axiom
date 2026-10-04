#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "用法: $0 <文件路径1> [文件路径2 ...]"
  exit 1
fi

echo "===== [CODE INSPECTION DUMP START] ====="
for target in "$@"; do
  if [ -f "$target" ]; then
    printf '%s\n' "--- FILE: $target ---"
    cat -- "$target"
    printf '\n'
  elif [ -d "$target" ]; then
    printf '%s\n' "--- DIRECTORY LISTING: $target ---"
    find "$target" -maxdepth 2 -not -path '*/.*' -print
    printf '\n'
  else
    printf '%s\n' "--- WARNING: 路径不存在: $target ---" >&2
  fi
done
echo "===== [CODE INSPECTION DUMP END] ====="
