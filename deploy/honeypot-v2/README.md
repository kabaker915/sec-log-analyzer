# 蜜罐 v2 · 高仿真资产 + 双引擎原生日志

## 一句话

4 个服务面（企业站 / Jenkins / phpMyAdmin / WordPress）+ 假 Redis，全部只出 **nginx combined** 日志，`sec_log_analyzer` 不改一行代码就能吃。

---

## 和上一版（deploy/honeypot）的本质区别

| | 旧版 | v2 |
|---|---|---|
| 日志格式 | JSON（`log_format hp escape=json`） | **combined 文本** |
| 双引擎能否直接读 | ❌ 不能，必须另写 stats.py | ✅ 直接读 |
| 服务面 | 1 个静态站 + 1 个假登录 | 4 个 HTTP 服务面 + Redis |
| 仿真细节 | 无 302、无版本头、`.env` 返回 403 | 该 302 的 302、`.env` 真泄露 |

上一版最大的问题不是页面不够好，是**日志格式跑偏了**——JSON 好看，但 `parser.py` 的 `NGINX_COMBINED` 只认空格分隔的 combined。数据收集了，引擎用不上，等于白收。

v2 的原则：**蜜罐只负责产数据，格式必须迁就解析器，而不是让解析器迁就蜜罐。**

---

## 架构

```
公网 ECS
├── :80    主站        企业官网 + /admin 后台 + .env/.git/backup 诱饵    ┐
├── :8080  假 Jenkins  未授权 /script RCE 探测                          │ 同一个 nginx 容器
├── :8081  假 phpMyAdmin  弱口令 + CVE-2018-12613 LFI                    │ 同一个 access.log
├── :8082  假 WordPress   xmlrpc 爆破 / wp-login 字典                    ┘
└── :6379  假 Redis    CONFIG GET / SLAVEOF 未授权                      → logs/redis.log
```

为什么一个 nginx 容器挂 4 个端口，而不是 4 个容器：
日志合并成一个文件，分析时不用先 `cat a.log b.log`；`log_format` 里带 `port=$server_port`，需要时能筛。

为什么不用 T-Pot / 全家桶：
1. 它们的日志是 JSON / 各自格式，接你的 parser 要写 4 个适配器；
2. 2 核 4G 跑全家桶，光 Elasticsearch 就吃满；
3. 你的目标是「喂饱双引擎」，不是「搭一套 SOC」。

---

## 部署

```bash
# 1. 传到服务器
scp -r deploy/honeypot-v2 root@<IP>:/opt/honeypot

# 2. 起服务
ssh root@<IP>
cd /opt/honeypot && bash deploy.sh
```

`deploy.sh` 做 5 件事：查 docker / 查端口占用 / 建 logs 目录 / `nginx -t` 语法检查 / 起容器 + 健康检查。

健康检查期望值：

| URL | 期望 |
|---|---|
| `http://IP/` | 200 |
| `http://IP/.env` | **200**（真泄露，不是 403） |
| `http://IP:8080/` | **302** → `/login?from=%2F` |
| `http://IP:8081/` | 302 → `/index.php` |
| `http://IP:8082/` | 302 → `/wp-login.php` |
| `redis-cli -h IP ping` | `PONG` |

---

## 对接双引擎（核心）

```bash
cd /opt/sec-log-analyzer

# 实时跟随（--console off = 只检测、不开端口，告警打到 stdout）
python run.py --log /opt/honeypot/logs/access.log --console off

# 要 Web 面板（默认只监听 127.0.0.1，配合 SSH 隧道看）
python run.py --log /opt/honeypot/logs/access.log --console on --port 8090 --from-start

# 一次性出 md / html / csv 报告
python -m sec_log_analyzer.cli /opt/honeypot/logs/access.log --out reports/honeypot
```

注意：`run.py` 没有 `--follow` 参数，`--console off` 本身就是持续跟随；离线出报告走 `sec_log_analyzer.cli`。

**不需要改 parser.py。** `log_format` 前 9 个字段严格是 combined：

```
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
```

后面追加的 `"rt=$request_time" "b=$request_body" "port=$server_port"` 只是扩展，`NGINX_COMBINED` 用 `match` 不用 `fullmatch`，多出来的内容不影响匹配，但会留在 `LogEntry.raw` 里当证据。

### 闭环验证

```bash
python deploy/honeypot-v2/verify.py --log /opt/honeypot/logs/access.log --simulate
```

它会在本机打 6 类请求（注入 / `.env` / `.git` / 登录爆破 / 目录扫描 / TLS 打 80），然后用你的 parser 解析，输出：

```
解析成功   : 21
解析失败   : 0
成功率     : 100.0%
✅ SQL 注入 payload 入日志
✅ POST body 入日志
✅ 404 探测被记录
✅ 400 协议误用被记录
```

**这一步过了，才算「蜜罐接上了双引擎」。**

---

## 高仿真做了什么（不是把页面做好看）

| 细节 | 为什么必须做 |
|---|---|
| Jenkins `/` 返回 `302 /login?from=%2F` | 真实 Jenkins 就这样；返回 200 立刻暴露是假站 |
| `.env` / `.git/config` 返回 **200 + 假内容** | 返回 403 等于告诉扫描器「这有人管」，它就不来了 |
| `.php` 的 URL 保持 `.php` | 扫描器看路由对不对；日志里 `$request` 也是原始 `.php` |
| 登录 POST 后回「密码错误」 | 提交一次就 404，攻击者会立刻走人 |
| `X-Jenkins: 2.414.3` / `X-Powered-By: PHP/8.1.27` | 版本头是扫描器判定的依据 |
| robots.txt 里 `Disallow: /admin/ /backup/` | 真实站常见，且会引导扫描器去你要它去的地方 |
| `backup/db_20261101.sql` 假 dump | 诱导下载行为，记录「谁对数据感兴趣」 |
| 假 Redis 的 `INFO` 返回 6.2.7 | 让未授权扫描器认为真连上了，继续执行后续命令 |

诱饵里的凭据全是假值（`Hx@2024#Adm1n`、假 AK），**不要改成任何真实凭据**。

---

## 合规与安全（先读这节）

### 合法前提

只部署在**你自己名下的云服务器**，不对任何第三方目标发起请求。这是防护方行为，和 EDU-SRC 那套授权测试是两件事。

### 三条红线

1. **不反制**。不回连攻击者、不打回去、不做「溯源反击」。攻击者 IP 只记录，不接触。反向攻击在国内是违法的。
2. **不保存可复用凭据**。日志里会有别人输错的密码（明文，来自 `$request_body`）。这些数据只能留在本机做研究，**禁止外传、禁止发 GitHub、禁止发群里**。要公开日志先脱敏（把 `b=` 后面的内容替换掉）。
3. **这台机器不放任何真实业务**。蜜罐的价值在于「可以被攻破」，它和你的生产环境必须隔离。

### 云厂商相关

- **备案**：国内云服务器开放 80 端口对外提供 HTTP 服务，通常要求域名已备案。纯 IP 访问一般也会被扫描核查，最稳妥是绑一个已备案域名，或者只开 8080/8081/8082 这类非常规端口。
- **安全组**：只放行 80/8080/8081/8082/6379（6379 可不开，看你是否想收 Redis 扫描）。不要放行 22 以外的管理端口。
- **AUP**：部分云厂商把「蜜罐」列为需报备的用途，开通前看一眼服务条款。

### 磁盘与稳定性

- 日志轮转：用 `deploy/logrotate-honeypot`，装到 `/etc/logrotate.d/honeypot`。
  **不要用 `copytruncate`**（本节早期版本给的就是这个错方案，2026-12-05 更正）。

  `copytruncate` 的做法是「复制一份、再把原文件清零」，复制和清零之间有一个时间窗，
  这期间写进来的日志直接丢。普通业务日志丢几条无所谓，蜜罐丢的是攻击证据。

  正确做法是宿主机 rename + 让容器 reopen：
  ```
  postrotate
      docker exec hp2-web nginx -s reopen
  endscript
  ```
  只 rename 不 reopen 的后果：容器继续往已改名的旧 inode 写，
  新 `access.log` 一直是 0 字节，旧的归档文件一直涨——看着像"日志坏了"。

  还有一个坑：`create` 的属主必须写 `101`（容器内 nginx 的 UID），不能写 `root`。
  正常流程里 postrotate 先跑，nginx 会自己把文件建出来；但顺序不保证，
  一旦 `create` 抢先执行就会建出 `root:root` 的文件，nginx 写不进去，日志当场断流。

- 容器全是 `no-new-privileges`，`site/` 只读挂载。假 PHP 是**静态文件**，不会执行任何代码；假 Redis 不执行命令。这两点决定了「蜜罐被拿下」的后果可控。

### 限速（2026-12-05）

蜜罐的限速目的和普通站点**反着来**：

- 普通站点要「拦住」；
- 蜜罐要「不被打死，但也别把人赶走」。

拦太狠的后果：扫描器收到一片 429，判断「这站上了 WAF」，然后换目标——
等于把送上门的情报推出去，蜜罐白摆。

所以阈值卡在「正常扫描完全不受影响」之上、「暴力灌水」之下：

```nginx
# http 块
limit_req_zone $binary_remote_addr zone=hp_perip:10m rate=20r/s;
limit_conn_zone $binary_remote_addr zone=hp_perconn:10m;
limit_req_status 429;

# 80 的 server 块（8080/8081/8082 绑 127.0.0.1，公网够不着，不用加）
limit_req zone=hp_perip burst=40 nodelay;
limit_conn hp_perconn 30;
```

取值的依据（2026-12-05 实测）：

| 项 | 数值 |
|---|---|
| 正常扫描器 | 1~5 r/s |
| 最猛的一个源 | 4 秒 232 次 ≈ 58 r/s（扫 wp-config 全系列备份） |
| 阈值 | 20 r/s |

`burst=40` 是为了多线程扫描器（gobuster/dirb 常见 10~30 并发）一口气发出来时
不至于第一个请求就被切——那样等于主动告诉对方"这里有防护"。
`nodelay` 是不排队，排队会让 `$request_time` 变成几百毫秒，日志里 rt 字段异常，
也更容易触发扫描器自己的超时重试。

**压测验证**（容器内 80 并发）：42 个 200 + 39 个 429，外网单请求 200，
证实阈值行为符合预期。

**注意配置位置**：这套限速在**容器内**的 nginx 上。
宿主机 `/etc/nginx/` 里也有一份限速（12-01 配的），但那台 nginx 从 12-01 起就没起来过，
配置写得再对也不生效——12-05 当天有个 58 r/s 的扫描器，429 计数是 0，就是这么来的。
以后改限速，改容器这份。

---

## 数据怎么用

| 文件 | 内容 | 进双引擎？ |
|---|---|---|
| `logs/access.log` | 4 个 HTTP 服务面的全部请求 | ✅ |
| `logs/redis.log` | Redis 命令（`ISO时间 IP 命令`） | ❌ 单独统计 |
| `logs/error.log` | nginx 错误（含 400 原始字节） | ❌ 排查用 |

Redis 日志不进双引擎是**故意的**：它不是 HTTP 也不像 sshd，硬塞进去只会污染解析成功率。要统计就 `awk '{print $2}' logs/redis.log | sort | uniq -c | sort -rn`。

---

## 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| `nginx -t` 报 `unknown directive "hp"` | `log_format` 必须在 `http{}` 里、`include` 之前 |
| 所有请求都是 404 | `site/` 没挂对，检查 `docker compose logs web` |
| `.env` 仍返回 403 | `location ~ ^/\.` 这类规则还在，v2 已删，确认用的是 v2 的 conf |
| 解析成功率低于 99% | 日志里混了非 nginx 行（比如 `error.log` 被一起读），检查 `--log` 路径 |
| 攻击量很少 | 正常。新 IP 通常 24–72 小时才被扫到；绑域名后更快 |
| web 容器反复重启 | `read_only` 下 tmpfs 没挂全。`docker compose logs web` 会指明哪个目录写不了，通常是 `/var/cache/nginx` 或 `/var/run` |

---

## 能写进简历的一句

> 在自有云服务器部署高仿真蜜罐（企业站 / Jenkins / phpMyAdmin / WordPress / Redis 五个仿真面），日志统一为 nginx combined 格式，直接接入自研双引擎；用本机模拟 6 类攻击完成闭环验证，解析成功率 100%，SQL 注入与登录爆破字段完整入日志。

这句话里每个数字都能被 `verify.py` 复现——这是它和「我搭了个蜜罐」的区别。
