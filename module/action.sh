#!/system/bin/sh
# KernelSU module action: sync allow list from shanhai xiezhi.
# Clicking the action button in KernelSU Manager runs this as root.
# The zygisk hook reads allow_apps.list once at app start, so target
# apps must be restarted after syncing for the change to take effect.

SRC=/data/adb/shanhai/xiezhi/allow_apps.list
DST_DIR=/data/adb/modules/shanhai_hosts_bypass
DST="$DST_DIR/allow_apps.list"
TMP="$DST_DIR/.allow_apps.list.new"

echo "=== 山海放行名单 -> DNS 绕过模块 ==="

if [ ! -s "$SRC" ]; then
  echo "错误：山海名单不存在或为空：$SRC"
  exit 1
fi

# 去掉空行与注释行；模块侧 load_allow_list() 会 trim 尾部 CR/空格
if ! grep -v '^[[:space:]]*#' "$SRC" | grep -v '^[[:space:]]*$' > "$TMP"; then
  echo "错误：读取山海名单失败"
  rm -f "$TMP"
  exit 1
fi

if [ ! -s "$TMP" ]; then
  echo "错误：过滤后名单为空，未改动"
  rm -f "$TMP"
  exit 1
fi

cnt=$(wc -l < "$TMP")
echo "从山海读取 $cnt 个包名："
cat "$TMP"

# 备份 + 原子替换
cp "$DST" "$DST.bak" 2>/dev/null
mv -f "$TMP" "$DST"
chown root:root "$DST" 2>/dev/null
chmod 0644 "$DST" 2>/dev/null

echo ""
echo "已同步到 $DST（旧版备份为 allow_apps.list.bak）"
echo "注意：名单在 app 启动时读取，请重启目标 app 后生效。"
exit 0
