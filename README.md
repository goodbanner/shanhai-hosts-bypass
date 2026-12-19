# shanhai-hosts-bypass

让山海 xiezhi 放行名单里的 App 真正绕过 hosts 广告污染的 Zygisk 模块。

## 为什么需要它

山海 xiezhi 把污染 hosts（76726 行）**全局 bind 挂载**到 `/system/etc/hosts`。Android 的 DNS 解析走 `getaddrinfo() → binder → netd`，netd 读的是全局污染 hosts，因此：

- 在 App 自己的 mount ns 里 `umount /system/etc/hosts` **无效**（App 文件变干净了，但 netd 仍返回 127.0.0.1）——已实测证伪。
- xiezhi 的 `allow_apps.list` 只豁免 HTTPDNS 防火墙，不影响 hosts 域名拦截。

真正有效的做法：**在放行 App 进程内 inline hook `getaddrinfo()`，把域名解析交给一个 root companion 进程用裸 UDP DNS 查询**，拿到真实 A 记录返回给 App。App 自己（untrusted_app uid）直连 UDP 53 / DoH 会被 netd 的 eBPF 按 uid 拦截，所以必须由 root companion 代查。

## 架构

```
放行 App 进程                          Zygisk root companion
  getaddrinfo("doubleclick.net")  --socket-->  裸 UDP DNS 查询 8.8.8.8:53
        |                                           |
        <--- 真实 A 记录 173.194.x.x --------------  |
  build_ai() 返回给 App                        (root 权限，不受 eBPF 限制)
```

- Zygisk module (`REGISTER_ZYGISK_MODULE`)：`preAppSpecialize` 读包名、命中放行名单后建立 3 条 companion 连接池（`connectCompanion()` → `dup()` → `exemptFd()`，绕过 Zygisk Next 的自动关闭）；`postAppSpecialize` 用 shadowhook inline hook libc `android_getaddrinfofornetcontext()`——这是 `getaddrinfo()`、`android_getaddrinfofornet()` 和 Java `InetAddress` 的公共汇聚点。
- Root companion (`REGISTER_ZYGISK_COMPANION`)：请求 = `u32 序号 + hostname\0`；返回固定 72 字节帧 = `u32 序号 + u32 记录数 + 16×IPv4`，App 侧按序号匹配，避免半帧/陈旧响应错位。
- 绝不调用 `setOption(DLCLOSE_MODULE_LIBRARY)`（hook 代理在本 .so 内）。

## 安装

1. 从 GitHub Actions 的 artifact 下载 `shanhai-hosts-bypass.zip`。
2. KernelSU → 模块 → 从本地安装 → 选该 zip。
3. 重启。
4. 确认启用：`ksud module list | grep shanhai_hosts_bypass`。

## 配置放行名单

`/data/adb/modules/shanhai_hosts_bypass/allow_apps.list`，每行一个包名，`#` 开头为注释，支持 `.suffix` 后缀匹配。默认已含 `com.dshzrw.pop`。修改后**重启对应 App**（或重启手机）生效。

### 自动跟随山海放行名单（v12a 起）

DNS daemon `dnsd` 用 inotify 监听 `/data/adb/shanhai/xiezhi` 目录：山海里增删放行 App 后，模块名单会自动同步并热重载（无需重启手机）。机制是事件触发、与 socket 共用同一个阻塞 `poll(-1)`，空闲时零 CPU、无唤醒锁，**不新增进程、不轮询、无额外耗电**。同步后仍需重启目标 App 才能按新名单接管 hook。

手动兜底：KernelSU 模块页面点本模块的「动作」按钮执行 `action.sh`，可立即同步一次。inotify 不可用时自动回退到该手动方式。

## 验证

见 `verify.sh`。核心判据是 logcat：

```
logcat -d -s SHBypass
```

预期看到：

```
I/SHBypass: allow app=com.dshzrw.pop
I/SHBypass: companion fd pool ready count=3 app=com.dshzrw.pop
I/SHBypass: HOOK_READY android_getaddrinfofornetcontext orig=0x... fdalive=3
I/SHBypass: BYPASS #1 host=doubleclick.net -> 173.194.203.113,173.194.203.101 (count=2)
```

若 `BYPASS` 行返回的是真实公网 IP 而非 `0.0.0.0/127.0.0.1`，即生效。

## 构建

GitHub Actions 自动构建（NDK r26d，arm64-v8a）。本地构建需 NDK：

```
ANDROID_NDK=/path/to/ndk ./module/build.sh
```

## 兼容性与风险

- 仅 arm64-v8a；需要 Zygisk Next（zygisksu）。
- 只处理 IPv4 A 记录；IPv6-only 的 `getaddrinfo` 请求回落到原实现。
- companion 查询有超时（每 DNS 700ms，App 侧绝对 deadline 2500ms），任一条连接失败会退役并切换到池内下一条；全部失败才回落原实现（可能仍被污染），不会卡死 App。
- hook 仅作用于放行名单包名的进程，其他 App 不受影响。
