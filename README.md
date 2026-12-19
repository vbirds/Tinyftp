## Tinyftpd
----------
[![CI](https://github.com/vbirds/Tinyftp/actions/workflows/cmake.yml/badge.svg)](https://github.com/vbirds/Tinyftp/actions/workflows/cmake.yml)

### 概述
Tinyftpd 是用 C 语言实现的简单、快速的 Linux FTP 服务器（仅 Linux），参考 vsftpd 的多进程 + 特权分离设计，
使用系统账号（`/etc/passwd` + `/etc/shadow`）认证。

> 仅用于学习与内网场景：控制连接和数据连接都是**明文**传输（尚不支持 TLS），请勿直接暴露在公网。

### 特性
- 命令：USER PASS CWD CDUP PWD MKD RMD DELE RNFR RNTO SIZE MDTM TYPE STRU MODE
  PORT PASV EPRT EPSV LIST NLST RETR STOR APPE REST ABOR STAT SYST FEAT OPTS NOOP HELP QUIT
- 断点续传（REST + RETR/STOR）、`LIST -a [path]`、带外 ABOR
- 日志：连接、登录成功/失败、上传/下载（字节数与结果）、删除/改名等操作，文件名中的控制字符会被转义
- `SIGTERM` / `SIGINT` 优雅退出（已建立的会话不受影响）
- 单连接限速、总连接数 / 单 IP 连接数限制、控制连接 / 数据连接超时
- 安全：未登录只允许少量命令；登录后彻底降权（`initgroups`+`setgid`+`setuid`）；
  可选 `chroot` 到用户家目录；禁止 root 登录、`deny_file` 黑名单；登录失败延迟并限次；
  PORT/EPRT 只允许回连控制连接的对端地址（防 FTP bounce）；特权进程仅保留 `CAP_NET_BIND_SERVICE`

### 进程模型
```
主进程(root) ──fork──> 会话进程 ──fork──> 协议进程(root，认证后降权为登录用户)
                          │                     │ socketpair
                          └─> 特权助手进程(nobody + CAP_NET_BIND_SERVICE)：创建 PASV 监听 / 绑定 20 端口主动连接，把 fd 传回协议进程
```

### 模块
| 文件 | 作用 |
| ---- | ---- |
| `src/main.c` | 监听、accept、连接数限制、子进程回收 |
| `src/session.c` `src/ftpproto.c` | 会话建立；FTP 命令解析与处理 |
| `src/privparent.c` `src/privsock.c` | 特权助手进程；父子进程间通信（含 fd 传递） |
| `src/parseconf.c` `src/tunable.c` | 配置文件解析与配置变量 |
| `src/sckutil.c` `src/commsocket.c` | socket / 文件锁 / 时间等系统调用封装 |
| `src/str.c` `src/hash.c` `src/log.c` | 字符串工具、哈希表、日志 |

### 构建与运行
依赖：Linux、gcc、CMake ≥ 3.13、libcrypt（Debian/Ubuntu: `apt install build-essential cmake libcrypt-dev`）。

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo ./build/tinyftpd -c ./tinyftpd.conf       # 必须以 root 启动
```
不指定 `-c` 时依次尝试 `/etc/tinyftpd.conf`、`../tinyftpd.conf`。

在 macOS / Windows 上开发，请使用 Docker（见下）。

### 测试
```bash
tests/run.sh                  # 在 Docker 容器里构建(-Werror)并运行 单元测试 + 端到端测试
SANITIZE=ON tests/run.sh      # 同上，用 AddressSanitizer + UBSan 构建
tests/run.sh TestAuth         # 只跑某个端到端测试类
```
端到端测试（`tests/e2e.py`）会真正启动服务并用 `ftplib` / 原始 socket 访问，覆盖认证、
权限、PORT/PASV、断点续传、限速、ABOR、超时、chroot 等。它会创建系统用户并修改 root 密码，
因此只允许在容器或 CI 里运行。

### 配置
配置文件为 `key=value` 格式，`#` 开头为注释。**未知的配置项会导致启动失败。**示例见 [`tinyftpd.conf`](tinyftpd.conf)。

| 配置项 | 默认值 | 说明 |
| ------ | ------ | ---- |
| `pasv_enable` | YES | 是否允许被动模式（PASV/EPSV） |
| `port_enable` | YES | 是否允许主动模式（PORT/EPRT） |
| `listen_address` | 所有网卡 | 监听的 IPv4 地址 |
| `listen_port` | 21 | 监听端口 |
| `max_clients` | 2000 | 最大连接数，0 不限制 |
| `max_per_ip` | 50 | 单 IP 最大连接数，0 不限制 |
| `accept_timeout` | 60 | 被动模式等待客户端连接的超时（秒） |
| `connect_timeout` | 60 | 主动模式连接客户端的超时（秒） |
| `idle_session_timeout` | 300 | 控制连接空闲超时（秒），0 不超时 |
| `data_connection_timeout` | 300 | 数据连接无数据超时（秒），0 不超时 |
| `local_umask` | 077 | 新建文件的 umask，八进制（以 0 开头） |
| `upload_max_rate` | 0 | 单连接最大上传速度（字节/秒），0 不限速 |
| `download_max_rate` | 0 | 单连接最大下载速度（字节/秒），0 不限速 |
| `max_login_attempts` | 3 | 单连接允许的登录失败次数，0 不限制 |
| `chroot_local_user` | NO | 登录后 chroot 到家目录（强烈建议开启） |
| `check_shell` | NO | 要求用户 shell 列在 `/etc/shells` |
| `pasv_min_port` / `pasv_max_port` | 0 / 0 | 被动模式数据端口范围，须同时配置；0 表示由系统分配 |
| `syslog_enable` | NO | 除 stderr 外同时写 syslog |
| `deny_file` | /etc/ftpusers | 禁止登录的用户名列表（每行一个）；root 永远禁止登录 |

### LICENSE
MIT，见 [LICENSE](LICENSE)。

### 致谢
开发过程中参考了 vsftpd 的源码，从中学到了许多知识，特此感谢。
