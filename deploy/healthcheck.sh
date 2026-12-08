#!/usr/bin/env bash
# 蜜罐健康自检。每 10 分钟由 cron 调用一次，只往 health.log 追加一行。
#
# 为什么不 curl 127.0.0.1：
#   daemon.json 里关掉了 userland-proxy，宿主机到 127.0.0.1:80 的 DNAT 由内核做，
#   容器回给 127.0.0.1 的包在 docker0 上是非法源地址（127/8 不该出现在 eth0），
#   内核直接丢，所以本机自测必然 HTTP 000 —— 服务其实是好的。
#   正确做法是用本机公网 IP 走完整 DNAT 链路，或 docker exec 进容器自测。
#
# 退出码：0 = 全绿，1 = 有告警。cron 不看退出码，退出码留给人工调用判断。

set -uo pipefail

LOGDIR=/opt/honeypot/logs
CONTAINER=hp2-web
TS=$(date '+%F %T')
ALERT=0
MSG=""

fail() { ALERT=1; MSG="${MSG}${1};"; }

# 探测本机公网 IP。顺序：
#   1) 环境变量 HONEYPOT_PUBLIC_IP
#   2) 服务器本地文件 /opt/honeypot/public_ip（内容 PUBLIC_IP=x.x.x.x，不进仓库）
#   3) ip route get 的 src —— 但阿里云 ECS 网卡上挂的是内网地址（172.17.x.x），
#      拿到的是私网，直接 curl 必然 000，所以私网一律不采用
#   4) 都拿不到就退化成容器内自测（只能证明 nginx 活着，证明不了端口通）
MYIP="${HONEYPOT_PUBLIC_IP:-}"
if [ -z "${MYIP}" ] && [ -f /opt/honeypot/public_ip ]; then
  # shellcheck disable=SC1091
  . /opt/honeypot/public_ip
  MYIP="${PUBLIC_IP:-}"
fi
if [ -z "${MYIP}" ]; then
  CAND=$(ip route get 203.0.113.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  case "${CAND}" in
    ""|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*|127.*) : ;;
    *) MYIP="${CAND}" ;;
  esac
fi

# 1. Docker 服务
systemctl is-active --quiet docker || fail "docker_down"

# 2. 容器活着且没在重启循环
docker inspect -f '{{.State.Running}}' "${CONTAINER}" 2>/dev/null | grep -q true || fail "container_down"

# 3. 业务真的能访问。优先走公网 IP 的完整 DNAT 链路；拿不到公网 IP 才退化成容器内自测
if [ -n "${MYIP}" ]; then
  # 带自定义 UA：这一条会以本机公网 IP 出现在蜜罐 access.log 里（hairpin），
  # 每天 144 行。打上标记才能在分析时把"自己人"排掉，否则它会混进来源 IP 排名。
  CODE=$(curl -s -o /dev/null -m 5 -A "hp-healthcheck/1.0" -w "%{http_code}" "http://${MYIP}/" 2>/dev/null)
  [ "${CODE}" = "200" ] || fail "http_${CODE:-000}"
else
  CODE=$(docker exec "${CONTAINER}" curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1/ 2>/dev/null)
  [ "${CODE}" = "200" ] || fail "inner_http_${CODE:-000}"
  CODE="inner-${CODE}"
fi

# 3b. 80 端口确实在 0.0.0.0 上监听（容器内自测证明不了这一条）
ss -lnt 2>/dev/null | grep -qE '0\.0\.0\.0:80 |\*:80 ' || fail "port80_not_bound"

# 4. SSH 还在听
ss -lnt 2>/dev/null | grep -q ':22 ' || fail "ssh_not_listening"

# 5. fail2ban
systemctl is-active --quiet fail2ban || fail "fail2ban_down"

# 6. 磁盘
DISK=$(df --output=pcent / 2>/dev/null | tail -1 | tr -dc '0-9')
[ "${DISK:-0}" -ge 90 ] && fail "disk_${DISK}pct"

# 7. 可用内存（MB）
MEMAVAIL=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo 2>/dev/null)
[ "${MEMAVAIL:-9999}" -lt 200 ] && fail "mem_${MEMAVAIL}mb"

# 8. 今日攻击面概况（只统计，不判断）
ACC=$(wc -l < "${LOGDIR}/access.log" 2>/dev/null || echo 0)
ACC=$(echo "${ACC}" | tr -dc '0-9')
[ -z "${ACC}" ] && ACC=0
R429=$(grep -c ' 429 ' "${LOGDIR}/access.log" 2>/dev/null || true)
[ -z "${R429}" ] && R429=0
BANNED=$(fail2ban-client status sshd 2>/dev/null | awk -F'\t' '/Currently banned/{print $2; exit}')
IPS=$(awk '{print $1}' "${LOGDIR}/access.log" 2>/dev/null | sort -u | wc -l | tr -dc '0-9')
[ -z "${IPS}" ] && IPS=0

if [ "${ALERT}" -eq 0 ]; then
  echo "${TS} OK    http=${CODE} disk=${DISK}% mem=${MEMAVAIL}MB f2b=${BANNED:-0} req=${ACC} ip=${IPS} 429=${R429}"
  exit 0
else
  echo "${TS} ALERT ${MSG} http=${CODE} disk=${DISK}% mem=${MEMAVAIL}MB f2b=${BANNED:-0} req=${ACC} ip=${IPS} 429=${R429}"
  exit 1
fi
