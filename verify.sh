#!/bin/sh
# 验证 shanhai-hosts-bypass Zygisk 模块是否生效。
# 在手机的 root shell 里运行（adb shell / KernelSU shell）。
#
# 关键：hook 只在放行 app 进程地址空间内生效，所以不能用 nsenter 新进程测 DNS。
# 主判据是模块自己的 logcat：BYPASS host=<域名> -> <真实IP>。
set -e
PKG=com.dshzrw.pop

echo "=== 1. 模块是否启用 ==="
/data/adb/ksud module list 2>/dev/null | grep -i shanhai_hosts_bypass || echo "未找到模块"
echo

echo "=== 2. 清空并抓取模块日志 ==="
logcat -c 2>/dev/null || true
echo "请先打开 $PKG 并让它加载广告，然后等几秒再按回车..."
read -r dummy
echo
echo "--- SHBypass logcat ---"
logcat -d -s SHBypass 2>/dev/null | tail -40 || echo "无 logcat"
echo

echo "=== 3. 判据 ==="
echo "看 'getaddrinfo hooked' → hook 已装到 com.dshzrw.pop"
echo "看 'BYPASS host=xxx -> <真实公网IP>' → 广告域名已解析出真实 IP（生效）"
echo "若只有 'allow app=...' 无后续 → companion 连接或 hook 失败"
echo "若完全没有日志 → app 未在放行名单 / 模块未启用 / 需重启 app"
