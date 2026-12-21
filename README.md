# sing-box-profile

在本地运行 HTTP 订阅增强服务，每次收到请求时拉取上游 sing-box 订阅，注入内网 DNS、绕过 `fakeip` 的真实 IP 解析规则和直连路由规则，供 sing-box Desktop 直接订阅。

## 文件说明

| 文件 | 作用 |
| --- | --- |
| `sing_box_profile.py` | 主程序，提供 `enhance`、`serve`、`install-task` 三个子命令。 |
| `subscription-url.txt` | 存放上游原始 HTTP(S) 订阅 URL（新机器自行创建）。 |

## 环境要求

- Python 3.8+（无第三方依赖）。

## 新机器使用

1. 将仓库拉取或复制到本地目录（Windows 路径中不要包含双引号）。
2. 在目录内创建 `subscription-url.txt`，写入原始上游 HTTP(S) 订阅 URL（也兼容 `[url](url)` 形式）。
3. 按平台启动：
   - **Windows**：注册并启动登录自启计划任务（使用 `pythonw.exe` 无窗口运行，日志写入 `%LOCALAPPDATA%\sing-box-profile-sync\sync.log`）。

     ```sh
     python sing_box_profile.py install-task --force --start
     ```

   - **macOS / Linux**：直接启动服务；如需开机自启，自行接入 `launchd` 或 `systemd`。

     ```sh
     python3 sing_box_profile.py serve --source-file ./subscription-url.txt
     ```

   - **任意平台（仅生成静态配置）**：

     ```sh
     python3 sing_box_profile.py enhance --check "https://上游订阅地址" ./config.json
     ```

4. 在 sing-box Desktop 中添加远程订阅，地址填写 `http://127.0.0.1:18080/config.json`。

## 添加或修改白名单

规则集中定义在 `sing_box_profile.py` 顶部的常量中。修改后重启运行中的 `serve` 服务或计划任务即可生效：

```sh
python sing_box_profile.py install-task --force --start
```

| 目标行为 | DNS 解析 | 路由出站 | 修改位置 |
| --- | --- | --- | --- |
| 内网域名 | `LOCAL-INTERNAL-DNS`（默认 `192.168.1.1`，`disable_cache: true`） | `Direct`（插在最后一条 `sniff` 规则后） | `INTERNAL_DIRECT_DOMAIN_SUFFIXES` |
| 绕过 `fakeip` 但仍走代理 | 自动选中的直连 DNS（如 `DNS-DIRECT`） | 保持原路由 | `REAL_IP_PROXY_DOMAIN_SUFFIXES` |
| 公网域名直连 | 自动选中的直连 DNS | `Direct`（插在最后一条 `sniff` 规则后） | 脚本未内置该列表，需新增 `PUBLIC_DIRECT_DOMAIN_SUFFIXES` 并在 `is_managed_dns_rule`、`dns["rules"]` 及 `route["rules"]` 中同步处理 |

`domain_suffix` 会同时匹配根域名和所有子域名；仅需精确匹配单个域名时，应改用 `domain` 字段。

## 排错与常用参数

- **健康检查**：访问 `http://127.0.0.1:18080/health` 应返回 HTTP `204`。
- **缓存位置**：Windows 为 `%LOCALAPPDATA%\sing-box-profile-sync\`，其他平台为 `${XDG_CACHE_HOME:-~/.cache}/sing-box-profile-sync/`。
- **修改默认内网 DNS**：通过 `--lab-dns ADDRESS` 参数或 `LAB_DNS` 环境变量覆盖。
- **本地验证配置**：

  ```sh
  python3 sing_box_profile.py enhance --check ./input.json ./test-out.json
  ```

- **单次请求超时与缓存回退**：`/config.json` 最多等待 10 秒获取最新配置；超时或上游失败时返回上次成功缓存，后台任务仍会继续更新缓存。
