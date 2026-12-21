# shanhai-hosts-bypass

让山海 `xiezhi` 放行名单里的 App 真正绕过 hosts 广告污染的 KernelSU/Zygisk 模块。

**当前版本：v1.6-v12b（versionCode 8）**。放行名单默认包含 `com.dshzrw.pop`。

---

## 一、要解决什么问题

山海 `xiezhi` 把一份被污染的 hosts（约 76723 行，大量广告域名指向 `0.0.0.0`）**全局 bind 挂载**到 `/system/etc/hosts`。

Android 的 `getaddrinfo()` 由 bionic 通过 `/dev/socket/dnsproxyd` 交给 **netd** 解析，而 netd 读的正是这份全局 hosts。因此：

- 在 App 自己的 mount namespace 里 `umount /system/etc/hosts` **无效**——App 看到的文件干净了，但 netd 仍返回污染结果。已实测证伪。
- `xiezhi_ctl.sh` 里对放行名单做的修改**只豁免 HTTPDNS 防火墙**（iptables 链 `SHANHAI_HTTPDNS` 的 uid RETURN），与 hosts 域名拦截无关；其中的 `allowapp_umount_pkg()` 只匹配 overlay 挂载，与本机实际的 bind 挂载对不上。**结论：该修改不能让 `com.dshzrw.pop` 免 hosts 挂载。**

真正有效的做法：在放行 App 进程内 hook DNS 解析函数，把域名交给一个 root daemon 用裸 UDP 查询公共 DNS，拿到真实 A 记录返回给 App。

---

## 二、架构（v12 起，与旧版完全不同）

```
放行 App 进程 (untrusted_app)              root DNS daemon (u:r:ksu:s0)
  android_getaddrinfofornetcontext()  --AF_UNIX-->  裸 UDP DNS 查询
        |  (shadowhook inline hook)      shbypass_dns_v12   223.5.5.5 /
        |                                (abstract socket)  114.114.114.114 / 8.8.8.8
        <--- 真实 A 记录 173.194.x.x ----------|              |
  build_ai() 构造 addrinfo 返回给 App          |  (SO_PEERCRED 按 UID 放行)
```

### 为什么是这套架构（v12 的关键决策）

| 问题 | v12 的解法 |
|---|---|
| App 进程不能直连 UDP/53（设备 eBPF 按 uid 拦截） | 由 root daemon 代查；daemon 继承 KSU `u:r:ksu:s0` label，不受拦截 |
| 旧版 companion fd 的 SELinux 标签是 `u:r:zygote:s0`，`untrusted_app` 无权限读写 `zygote:unix_stream_socket`，IPC 必然失败 | **彻底放弃 companion fd**。hook 在 App 进程内（post-specialize 之后）**自己创建** AF_UNIX socket，天然带 `untrusted_app` label |
| 新增 sepolicy 会影响全局 | 利用设备**已有的、启用的**规则 `allow untrusted_app_all ksu unix_stream_socket {connectto read write ...}`；socket 用 abstract namespace（无文件系统节点，保留 ksu type）。不加任何全局 sepolicy，其它 App 不受影响 |
| 非放行 App 连上来怎么办 | daemon 用 `SO_PEERCRED` 取真实 UID，只有白名单 UID 才返回记录；其它 App 得到 `count=0`，无副作用 |
| 连接失败后永久失效（v5 的老 bug） | fd 惰性创建，失败后下一次 hook 命中重试，不永久置 `-1` |
| 一个客户端卡住阻塞所有 App | daemon 每个连接一个 detached 线程，配接收超时回收 |

### hook 覆盖范围

hook 点是 `android_getaddrinfofornetcontext()`——它是 `getaddrinfo()`、`android_getaddrinfofornet()` 和 **Java `InetAddress`** 三条路径的共同汇聚点。所以 App 自身代码和它内嵌的 SDK 发起的 DNS 查询都能覆盖。

bionic ABI（已核对 arm64）：该函数的结果指针是**第 5 个参数（x4）**，签名 `(node, service, hints, netctx, res)`。

### IPC 协议

- socket 名：`shbypass_dns_v12`（abstract namespace）
- 请求：`u32 序号 + hostname\0`
- 响应：固定 **72 字节** = `u32 序号 + u32 记录数 + 16×IPv4`
- 固定长度 + 序号回显，避免半帧/陈旧响应错位
- App 侧总超时 2500ms；daemon 每轮 3 个 DNS 服务器各 700ms 超时

---

## 三、安装

1. 从 GitHub Actions 的 artifact 下载构建产物 `shanhai-hosts-bypass.zip`（解压后得到可刷入的模块 zip）。
2. KernelSU → 模块 → 从本地安装 → 选中该 zip。
3. 重启手机（Zygisk 模块只在 zygote 启动时加载一次）。
4. 确认启用：`ksud module list | grep shanhai_hosts_bypass`。
5. 确认 daemon：`ps -A | grep dnsd`（应看到 `u:r:ksu:s0` 的 `dnsd`）。

> 注意：磁盘上换了 `.so` 但没重启 zygote，运行的仍是旧版。`force-stop` / 冷启动 App **不会**重新加载 Zygisk 模块，只有重启（或软重启触发 zygote 重启）才会。这是之前多轮"装了新版还是不行"的根因。

---

## 四、放行名单与自动同步

模块名单文件：`/data/adb/modules/shanhai_hosts_bypass/allow_apps.list`
每行一个包名，`#` 开头为注释，支持 `.suffix` 后缀匹配。默认已含 `com.dshzrw.pop`。

### 自动跟随山海放行名单（v12a 起）

`dnsd` 用 **inotify 监听山海名单的父目录** `/data/adb/shanhai/xiezhi`（监听目录而非文件，才能捕获编辑器的原子替换/rename-over）。文件变化时：

1. 读源 → 过滤空行和 `#` 注释（与 `action.sh` 逻辑一致）
2. 内容相同则跳过，避免无谓写入/mtime 抖动
3. 备份到 `allow_apps.list.autobak`（与手动 `action.sh` 的 `.bak` 区分，避免并发冲突）
4. 写 `.sync.tmp` 再 `rename` 原子替换
5. 热重载 UID 白名单

机制是**事件触发**：inotify fd 与 socket 共用同一个阻塞 `poll(-1)`，空闲零 CPU、无唤醒锁、不新增进程、不轮询——**无明显额外耗电**（实测空闲 8 秒 jiffies 增量 0，无 wake lock，内存约 4.1MB）。启动时也会 reconcile 一次。inotify 初始化失败不致命，回退到手动方式。

**同步后仍需重启目标 App**，因为 Zygisk hook 在 App 启动时读一次名单。

### 手动兜底

KernelSU 模块页面点本模块的「动作」按钮执行 `action.sh`：从山海名单同步一次到模块名单（备份为 `allow_apps.list.bak`）。inotify 不可用时使用。

---

## 五、验证

在手机 root shell 里运行 `verify.sh`，或手动抓日志：

```
logcat -v time -s SHBypass:*
```

打开放行 App 让它加载广告，预期看到：

```
I/SHBypass: allow app=com.dshzrw.pop (will hook in app process)
I/SHBypass: HOOK_READY android_getaddrinfofornetcontext orig=0x...
I/SHBypass: connected to dns daemon fd=N
I/SHBypass: HOOK hit #1 node=doubleclick.net
I/SHBypass: BYPASS #1 host=doubleclick.net -> 173.194.203.113,173.194.203.101 (count=2)
```

daemon 侧（logcat 同一 tag）：

```
I/SHBypass: dnsd ready abstract=shbypass_dns_v12 (threaded, inotify=on)
I/SHBypass: uid=10043 host=doubleclick.net -> count=2
I/SHBypass: auto-sync: synced N bytes from shanhai allow list
```

**验收标准：`BYPASS` 行返回真实公网 IP，而不是 `0.0.0.0` / `127.0.0.1`。** 只看到 `HOOK_READY` 或 `HOOK hit` 不算成功。

辅助：
- `allow_apps.list` 与山海名单逐行比对
- 非放行 App 的查询应看到 `denied DNS request from non-allowlisted uid=N`

---

## 六、构建

GitHub Actions 自动构建（NDK r26d，arm64-v8a，CMake）。由于仓库使用 SHA256 git object 格式，`actions/checkout` 不兼容，CI 通过 codeload tarball 拉取源码。

本地构建需 Android NDK：

```
ANDROID_NDK=/path/to/ndk ./module/build.sh
```

产物：`module/zygisk/arm64-v8a.so`（Zygisk 模块）+ `module/dnsd`（root daemon）。

---

## 七、兼容性与风险

- 仅 **arm64-v8a**；需要 **Zygisk Next**（zygisksu）。
- 只处理 IPv4 A 记录；IPv6-only 的 `getaddrinfo` 请求回落到原实现（可能仍被污染）。
- 依赖设备已有的 `allow untrusted_app_all ksu unix_stream_socket` sepolicy 规则；没有该规则的设备上 hook 会连不上 daemon，自动回落原 resolver（不会卡死 App）。
- DNS 查询失败时回落原实现，不保证一定拿到真实 IP，但不会导致 App 崩溃或 ANR（App 侧绝对超时 2500ms）。
- hook 仅作用于放行名单包名的进程，其他 App **不受影响**。
- 放行 App 保留模块 `.so`（hook 代理代码在本 `.so` 内）；非放行 App 与 system_server 在 `postAppSpecialize` 调用 `setOption(DLCLOSE_MODULE_LIBRARY)`，让框架在 specialize 后把模块库从进程卸载，避免 /proc/<pid>/maps 里残留匿名可执行映射（Hunter 会把它报成 suspicious execution procedure）。

---

## 八、版本历史

| 版本 | 内容 | 状态 |
|---|---|---|
| v5 | 仅 hook `getaddrinfo`，companion fd + 单 mutex IPC | 曾加载运行，但有 IPC fd 永久失效、DNS 报文缺 ARCOUNT 字节等 bug |
| v6–v9 | 修 ARCOUNT、帧同步、companion fd dup、fd 池 + 固定响应帧 | **从未被真正加载**（zygote 未重启，跑的一直是 v5） |
| v10–v11 | 修 companion fd 生命周期/SELinux 校验 | 仍失败：companion fd 标签 `zygote:s0`，`untrusted_app` 无权限读写 |
| v12 | 彻底改为 App 内自建 socket + 独立 root daemon + SO_PEERCRED UID 放行 | **重启验收通过**：放行 App 广告域名全部真实 IP，其它 App 不受影响 |
| v12a | 加 inotify 自动同步山海放行名单（零轮询零额外耗电） | 端到端验证通过（增删名单 2 秒内自动同步），无需重启手机 |
| v12b | 非放行 App 调 `setOption(DLCLOSE_MODULE_LIBRARY)` 卸载模块库，Hunter 不再看到本模块映射 | **设备验证通过**：用户反馈 Hunter 的两个错误均消失（2026-12-21） |
| v13 | `preAppSpecialize` 清 Bionic `getmntent` TLS（mntent_buf/mntent_strings），避免 fork 继承历史挂载记录触发 Duck bit8 | **设备验证通过**：用户反馈重启后 Duck bit8 错误消失（2026-12-21） |

历史根因分析见 [`通盘检讨报告.md`](通盘检讨报告.md)。
