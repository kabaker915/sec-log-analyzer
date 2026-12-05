# 安全边界：这套蜜罐会不会把宿主机搭进去

## 结论

**不会。直接夺权的可行路径是 0 条。**

不是因为"配置写得好"，而是因为**这套东西里没有任何可以被利用来执行代码的组件**：

| 攻击者能碰到的 | 有没有解释器 | 能不能执行他的代码 |
|---|---|---|
| `.php` 页面 | **没有 PHP 运行时** | 不能。`.php` 只是 URL，nginx rewrite 到静态 `.html` 返回 |
| 假 Jenkins / pma / WordPress | 纯静态 HTML | 不能 |
| 假 Redis | Python socket，只回固定字符串 | 不能，命令一条都不执行 |

这是它和「在公网跑一个 WordPress」的根本区别。**绝大多数蜜罐被反杀，是因为里面真的跑着 Web 应用，被上传了 webshell。这里没有那个东西。**

## 逐面分析

| 攻击面 | 最坏情况 | 能否到宿主机 | 现有控制 |
|---|---|---|---|
| nginx 静态服务 | 读 site 目录内的文件（本来就是给他看的） | 否 | `root` + `try_files`，无 `alias` 拼接，无路径穿越点 |
| nginx 自身 CVE | 容器内进程崩溃/RCE | 否 | 未启用 `mp4`、未启用 HTTP/3（CVE-2024-7347 一类的触发前提），镜像 1.27-alpine 较新 |
| `.php` 上传 | 无 | 否 | 无解释器 + `site/` **只读挂载**，写不进去 |
| 假 Redis | 协议解析异常、线程崩 | 否 | 容器 `read_only: true` + tmpfs，不执行命令、不落盘、不发起连接 |
| 容器 → 宿主机 | 需内核漏洞或配置缺陷 | **理论上可能** | 无 `privileged`、无 `docker.sock` 挂载、无 `host` 网络、`no-new-privileges`、根文件系统只读 |
| 日志目录 | 写满磁盘 | 影响可用性，非夺权 | `client_max_body_size 1m`，但 `access.log` 本身需 logrotate |

`docker-compose.yml` 里的关键行：

```
read_only: true          # 根文件系统只读（web 和 redis 都是）
security_opt:
  - no-new-privileges:true
# 没有 privileged: true
# 没有 volumes: /var/run/docker.sock
# 没有 network_mode: host
```

四条里只要有一条反过来，结论就会变。**以后改 compose 时，这四行不要动。**

## 真实的残余风险（按可能性排序，这部分不粉饰）

### 1. 宿主机 SSH 弱口令 —— 比蜜罐危险得多

攻击者进不来蜜罐，不代表进不来你的机器。22 端口是你自己登录的口子，如果允许密码登录 + 弱口令，被爆破成功就是整机失守，跟蜜罐没有关系，但后果一样。

```bash
# 立刻查
grep -E '^(PasswordAuthentication|PermitRootLogin|PubkeyAuthentication)' /etc/ssh/sshd_config
```

期望：`PasswordAuthentication no`、`PermitRootLogin prohibit-password`。

### 2. 安全组开太宽

6379 开给 `0.0.0.0/0` 全世界都能连。连上拿不到东西，但会变成扫描器的靶子，也增加被当成开放 Redis 利用的风险（虽然我们不执行命令）。

建议：80/8080/8081/8082/6379 只对必要来源开放；**不要**顺手开 22 以外的高危管理端口。

### 3. 磁盘被日志写满

`access.log` 无限增长。被 CC 打几小时，几个 G 就没了，磁盘满 → docker 挂 → 蜜罐停摆。这是可用性事故，不是夺权，但会让你以为"被打了"。

```bash
df -h /opt/honeypot && du -sh /opt/honeypot/logs/*
```

logrotate 配置在 README 里，记得装。

### 4. 日志里有别人的明文密码 —— 法律与伦理风险

`b=$request_body` 会记录攻击者提交的账号密码明文。这些数据：

- **禁止外传**（GitHub、网盘、群里、报告里）
- **禁止用来登录任何系统**（撞库是违法的，且你不再是"防守方"）
- 要公开日志必须先把 `b=` 后面整段替换掉

这条不是技术风险，是「你会不会从防守方变成加害方」的问题。

### 5. 内核/Docker 自身漏洞

所有容器方案共有的风险。`docker --version` 保持较新，宿主机内核跟进安全更新。这不是本方案特有的。

## 部署后立刻跑这 5 条自查

```bash
# 1. 容器有没有多余权限（期望 privileged=false、ReadonlyRootfs=true）
docker inspect hp2-web hp2-redis \
  --format '{{.Name}} privileged={{.HostConfig.Privileged}} readonly={{.HostConfig.ReadonlyRootfs}}'

# 2. 容器里有没有 docker.sock（期望：No such file）
docker exec hp2-web ls -l /var/run/docker.sock

# 3. 容器内能不能写系统目录（期望：Read-only file system）
docker exec hp2-web sh -c 'touch /etc/pwned' 2>&1

# 4. 假 Redis 会不会执行命令（期望：只回固定串，不报错不回显结果）
printf 'CONFIG SET dir /tmp\r\n' | timeout 3 nc 127.0.0.1 6379

# 5. SSH 是否禁了密码登录
grep -E '^PasswordAuthentication' /etc/ssh/sshd_config
```

前 3 条任意一条不符合预期，先停下来改 compose 再上线。

## 什么情况下风险会突变（三个触发条件）

1. **你给蜜罐加了 php-fpm 或任何应用容器** → 立刻出现代码执行面，必须重新评估
2. **你把 `site/` 改成可写挂载**（去掉 `:ro`）→ 上传即落地
3. **你在这台机器上放了真实业务或真实数据** → 蜜罐必须和生产隔离，这是硬要求

这三条任意一条成立，本文档的结论作废，需要重做威胁建模。
