# sing-box-profile

全平台本地 sing-box 订阅增强服务与命令行工具，通过纯 Python（3.9+，无第三方依赖）为上游订阅按需注入内置 Tailscale endpoint、内网 DNS 与直连路由，以及绕过 `fakeip` 的真实 IP 解析规则。

## 文件说明

| 文件 | 作用 |
| --- | --- |
| `sing_box_profile.py` | 主程序，提供 `enhance`、`serve`、`install-service`、`uninstall-service` 子命令 |
| `settings.example.json` | 配置文件模板，复制到本地并重命名为 `settings.json` 使用 |
| `test_sing_box_profile.py` | 单元测试，运行 `python -m unittest` 验证 |
| `settings.json` | 本机配置文件（不入库），每次请求自动热加载 |
| `subscription-url.txt` / `*.url` | 存放各订阅的原始 HTTP(S) 地址（不入库，也兼容 `[url](url)` 形式） |
| `auth-key.txt` | 可选，存放 Tailscale auth key（不入库） |

## 补丁模块

所有补丁均可在 `settings.json` 中独立开关，重复执行保持幂等。

| 模块 | 改动内容 | 规则位置 |
| --- | --- | --- |
| `tailscale` | 新增 `ts-ep` endpoint 与 `DNS-TS`；从 TUN `route_exclude_address` 移除 Tailscale 网段（`100.64.0.0/10`，TUN 含 IPv6 时追加 `fd7a:115c:a1e0::/48`） | `dns.rules` 首部（`ts.net` -> `DNS-TS`，位于 `fakeip` 之前）；`route.rules` 位于前导 `sniff`/`resolve` 之后、上游私网与分流规则之前 |
| `internal_dns` | 新增 `LOCAL-INTERNAL-DNS`（UDP，上游 `direct` 为空出站时省略 `detour` 以兼容 sing-box 1.12+），解析时 `disable_cache: true` | `dns.rules` 位于 `fakeip` 之前；`route.rules` 位于最后一条 `sniff` 规则之后并转发至 `Direct` |
| `real_ip_proxy` | 复用或创建直连 DNS（自动跳过 `fakeip`、`LOCAL-INTERNAL-DNS` 与 `tailscale` 类型） | `dns.rules` 位于 `fakeip` 之前，保持原有代理出站路由不变 |
| `profiles.<name>.local_direct` | 让私网、`100.64.0.0/10` 和 IPv6 本地地址绕过 TUN，保留虚拟网卡所在地址段。默认关闭，启用内置 Tailscale 时不生效 | 优先处理 53 端口 DNS，再直连私网。上游未指定嗅探超时时使用 300 毫秒 |
| `android_direct` | 按 Android 包名直连，指定的 TCP 域名继续匹配上游规则 | 在常规 UDP 拒绝规则之前处理 UDP，在域名嗅探之后处理 TCP |

Android 客户端需要先让目标应用进入 VPN。使用 SFA 分应用代理时需关闭托管模式（自动排除中国应用），改用手动排除名单，否则应用安装或更新后会被自动重新加入系统包。共享 UID 的应用应一起从客户端绕过名单中移除，并将所有共享包名填入顶层 `android_direct.packages`。可通过 `pm list packages --uid 1000` 核对系统包。将 `android_direct.except_domains` 设为 `["www.google.com"]` 可让 ColorOS 的 Google 检测请求沿用上游分流。这里按完整域名匹配，适用于全部订阅。未配置包名时默认关闭。系统 DNS 仍使用上游的 DNS 规则。

`domain_suffix` 同时匹配根域名与所有子域名。

此外，生成配置时会自动修正 `urltest` 出站的启动校验：sing-box 1.14 要求生效的 `interval` 不得大于 `idle_timeout`（缺省分别为 `3m` / `30m`）。当上游给出的 `interval` 更大时（例如只写了 `interval: 43200m` 而省略 `idle_timeout`），会将其 `idle_timeout` 抬高到与 `interval` 一致，`interval` 保持不变；合法的值和无法解析的时长字符串不受影响。

## 配置示例

复制 `settings.example.json` 为 `settings.json`。顶层放置全局默认值，所有订阅统一定义在 `profiles` 中（每项用 `url` 或 `url_file` 指定来源，按需覆盖顶层 `user_agent`、`check`、`tailscale`、`internal_dns`、`real_ip_proxy`）。

### 个人设备（开启 Tailscale，支持多条订阅切换）

```json
{
  "default_profile": "main",
  "tailscale": {
    "enabled": true,
    "state_directory": "tailscale"
  },
  "internal_dns": {
    "enabled": false
  },
  "real_ip_proxy": {
    "enabled": true,
    "domain_suffix": ["awswaf.com"]
  },
  "profiles": {
    "main": {
      "url_file": "subscription-url.txt"
    },
    "backup": {
      "url_file": "backup.url",
      "user_agent": "sing-box/1.14.0"
    }
  }
}
```

### 内网设备（开启内网 DNS，按需开关 Tailscale）

```json
{
  "default_profile": "main",
  "tailscale": {
    "enabled": false
  },
  "internal_dns": {
    "enabled": true,
    "server": "192.168.1.1",
    "domain_suffix": ["lab.example", "office.example"]
  },
  "real_ip_proxy": {
    "enabled": true,
    "domain_suffix": ["awswaf.com"]
  },
  "profiles": {
    "main": {
      "url_file": "subscription-url.txt"
    }
  }
}
```

修改 `settings.json` 中除 `listen` 和 `port` 之外的字段（包括增删 `profiles`）后无需重启服务，下次客户端刷新订阅即生效。

## 安装与自启

1. 将仓库拉取到本地目录（Windows 路径中不要包含双引号）。
2. 创建 `subscription-url.txt`（POSIX 建议设为 `chmod 600`），并从 `settings.example.json` 复制生成 `settings.json`。
3. 注册并启动当前用户的开机自启服务：

   ```sh
   python3 sing_box_profile.py install-service --force
   ```

   Windows 使用 `python` 命令运行同一指令。各平台对应的后台服务机制如下：

   | 平台 | 自启方式 | 默认服务名 | 日志位置 |
   | --- | --- | --- | --- |
   | Windows | Task Scheduler（`pythonw.exe` 无窗口运行） | `sing-box-profile-sync` | `%LOCALAPPDATA%\sing-box-profile-sync\sync.log` |
   | macOS | LaunchAgent（`~/Library/LaunchAgents/`） | `com.sing-box-profile.sync` | `~/.cache/sing-box-profile-sync/sync.log` |
   | Linux | `systemd --user` | `sing-box-profile-sync` | `${XDG_CACHE_HOME:-~/.cache}/sing-box-profile-sync/sync.log` |
   | Android（Root） | KernelSU / Magisk `/data/adb/service.d/` | `sing-box-profile-sync` | `/data/adb/sing-box-profile-sync/sync.log` |
   | Android（Termux） | Termux:Boot（`~/.termux/boot/`） | `sing-box-profile-sync` | `~/.cache/sing-box-profile-sync/sync.log` |

   在 Android（Root）环境检测到已安装 `io.nekohasekai.sfa` 时，`install-service` 默认一并生成 `/data/adb/service.d/sing-box-autostart.sh` 并禁用 SFA 自带的 `BootReceiver`（避免冷启动时触发 `workingDir` 未初始化异常）。开机或软重启后，该脚本等待系统就绪及本地订阅端口监听，仅在 `settings.db` 中 `started_by_user` 为开启且 VPN 未连接（`sessionId=sing-box` 不存在）时清理残留的 `sing-box` `iptables`/`ip6tables` 链并拉起 `io.nekohasekai.sfa/.bg.VPNService`，日志写入 `/data/adb/sing-box-profile-sync/autostart.log`。传入 `--no-sfa-autostart` 可跳过此步；执行 `uninstall-service` 会移除该脚本并恢复 `BootReceiver`。

4. 卸载自启服务（保留 `settings.json`、订阅文件及客户端内的 Tailscale 状态）：

   ```sh
   python3 sing_box_profile.py uninstall-service
   ```

5. 在 sing-box 客户端（SFM、SFA、sing-box Desktop 等）中添加远程订阅：默认配置填 `http://127.0.0.1:18080/` 或 `http://127.0.0.1:18080/config.json`，指定多条订阅时填 `http://127.0.0.1:18080/<name>`（或 `/<name>.json`）。

## 首次登录 Tailscale

启用内置 `tailscale` endpoint 时，先退出系统中的独立 Tailscale 客户端，防止两个 TUN 冲突。sing-box 内核需编译包含 `with_tailscale` 特性。

- **交互式授权**：临时将客户端订阅地址设为 `http://127.0.0.1:18080/?log=info` 并连接，从客户端日志中打开 Tailscale 登录链接完成授权。节点身份保存在 `state_directory` 后，将地址改回 `http://127.0.0.1:18080/`。多条订阅共用同一 `state_directory`，切换订阅无需重新登录。
- **Auth Key 授权**：在 Tailscale 控制台生成 auth key，写入 `auth-key.txt` 或 `settings.json` 的 `tailscale.auth_key` 字段，连接后自动注册。

## HTTP 接口与常用命令

- **订阅地址**：`GET` / `HEAD` `/<name>` 与 `/<name>.json` 返回 `profiles.<name>` 对应的订阅；`/` 与 `/config.json` 指向 `default_profile`（未指定时，若 `profiles` 只有一项则指向该项，否则在存在 `main` 时指向 `main`）。自动透传 sing-box 系列客户端（`sing-box` / `SFM` / `SFW` / `SFI` / `SFA`）的 `User-Agent`，其他请求回退为 `sing-box`；同时缓存并透传上游的 `Subscription-Userinfo`、`Profile-Title`、`Profile-Update-Interval`、`Profile-Web-Page-Url` 与 `Content-Disposition` 响应头。
- **查询参数覆盖**：支持 `?log=<level>`、`?ts=0|1`、`?internal=0|1`、`?real_ip=0|1`，仅作用于当前请求，优先级高于 `settings.json`。
- **健康检查**：`GET /health` 返回 HTTP `204`。
- **拉取、校验与缓存**：上游拉取在 30 秒总超时内按 1/2/4 秒退避重试，每次重试重新读取系统代理。`check` 默认值为 `auto`，发现 `sing-box` CLI 时（包括 macOS Homebrew 路径）在写缓存前执行 `sing-box check`，未安装 CLI 时自动跳过；设为 `always` 可强制校验。请求最多等待 10 秒获取最新配置，超时或上游失败时返回上次校验通过的本地缓存。
- **离线单次生成**：

  ```sh
  python3 sing_box_profile.py enhance --check ./input.json ./output.json
  ```
