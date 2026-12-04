#!/bin/bash
# 蜜罐网络防护 —— 宿主机默认拒绝 + 容器出站全断
#
# 为什么需要这个脚本：
#   Docker 容器的默认网络策略是「能出不能进」，反了。
#   蜜罐要被攻破才有价值，所以必须假设它已经被控制：
#   一旦控制，攻击者第一件事是出网（下二阶段载荷），第二件事是摸宿主机（横向）。
#   这两条路必须从网络层焊死，不能依赖应用层配置。
#
# 为什么不用 network_mode: internal：
#   internal 网络做不了公网端口映射，蜜罐就收不到攻击了。
#   只能留在 bridge 上，用 DOCKER-USER 链精确控制出站方向。
#
# 【重要】本脚本只改 filter 表，绝不动 nat 表。
#   iptables-save 的备份含 nat 表，用它整体回滚会把 Docker 的 DNAT 规则冲掉，
#   表现是「容器活着但 80 不通」。2026-12-01 已经踩过一次。
#   回滚只应执行：iptables -F INPUT; iptables -F DOCKER-USER
#
# 【重要】不改 INPUT policy，靠末尾兜底 DROP 实现同样效果。
#   这样即使规则被清空，policy 仍是 ACCEPT，不会把 SSH 焊死。
#
# 幂等：可反复执行。
#
# 用法：honeypot-netguard.sh          # 应用
#       honeypot-netguard.sh --check  # 只检查不修改

set -u

APPLY=1
[ "${1:-}" = "--check" ] && APPLY=0

# 自动探测实际网段。容器重建后网段可能变，硬编码会失效。
BRIDGE=$(docker network inspect hp2-net \
  --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null)
if [ -z "${BRIDGE:-}" ]; then
  echo "[!] 取不到 hp2-net 网段，回退到 172.19.0.0/16"
  BRIDGE="172.19.0.0/16"
fi

METADATA1="169.254.169.254"     # 云厂商元数据，能拿到实例 RAM 凭据
METADATA2="100.100.100.200"     # 阿里云内部元数据地址

echo "[*] 蜜罐网段：$BRIDGE"

if [ "$APPLY" -eq 0 ]; then
  echo "--- 当前 INPUT ---"
  iptables -S INPUT
  echo "--- 当前 DOCKER-USER ---"
  iptables -S DOCKER-USER
  exit 0
fi

# ---------------------------------------------------------------- FORWARD / 容器出站
# 按顺序追加，顺序即优先级。绝不能用 -I（会插到最前，顺序全乱）
iptables -F DOCKER-USER

# 1. 回程流量必须放行，否则攻击者的请求得不到响应，蜜罐就哑了
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

# 2. 元数据服务单独挡，带日志前缀，便于事后看出「有人在摸凭据」
iptables -A DOCKER-USER -s "$BRIDGE" -d "$METADATA1" -j LOG \
  --log-prefix "HONEYPOT_METADATA: " --log-level 4
iptables -A DOCKER-USER -s "$BRIDGE" -d "$METADATA1" -j DROP
iptables -A DOCKER-USER -s "$BRIDGE" -d "$METADATA2" -j LOG \
  --log-prefix "HONEYPOT_METADATA: " --log-level 4
iptables -A DOCKER-USER -s "$BRIDGE" -d "$METADATA2" -j DROP

# 3. 其余容器发起的新连接一律丢弃：
#    不能出公网（断 C2 和载荷下载），不能进内网（断横向），不能当跳板（断法律责任）
iptables -A DOCKER-USER -s "$BRIDGE" -j LOG \
  --log-prefix "HONEYPOT_EGRESS_BLOCKED: " --log-level 4
iptables -A DOCKER-USER -s "$BRIDGE" -j DROP

# 4. 其他流量（非蜜罐容器）走默认放行
iptables -A DOCKER-USER -j RETURN

# ---------------------------------------------------------------- INPUT / 宿主机
iptables -F INPUT

# 回环
iptables -A INPUT -i lo -j ACCEPT

# 【顺序关键】容器阻断必须排在 22/80 放行之前。
# 放反了，容器能从 172.19.0.2 连宿主机 22 做 SSH 爆破 —— 2026-12-01 已实测复现。
iptables -A INPUT -s "$BRIDGE" -j DROP

# 已建立连接的回程
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# 唯一两个合法入口
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp --dport 80 -j ACCEPT

# 兜底：policy 保持 ACCEPT，靠这条实现默认拒绝
iptables -A INPUT -j DROP

echo "[+] 规则应用完成"

echo "--- INPUT ---"
iptables -S INPUT
echo "--- DOCKER-USER ---"
iptables -S DOCKER-USER

# ---------------------------------------------------------------- 自检
echo "--- 自检 ---"
fail=0
iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || { echo "[!] 22 未放行"; fail=1; }
iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || { echo "[!] 80 未放行"; fail=1; }
iptables -C DOCKER-USER -s "$BRIDGE" -j DROP 2>/dev/null || { echo "[!] 容器出站未阻断"; fail=1; }
# 22 必须在容器阻断之后，即阻断规则的行号要小于 22 放行的行号
# 用 grep -F 取行号，不用 awk 拼正则：网段里的 "/" 会打断 awk 的正则字面量
dline=$(iptables -L INPUT -n --line-numbers | grep -F "$BRIDGE" | grep -F DROP | head -1 | awk '{print $1}')
sline=$(iptables -L INPUT -n --line-numbers | grep -F "dpt:22" | head -1 | awk '{print $1}')
if [ -n "${dline:-}" ] && [ -n "${sline:-}" ] && [ "$dline" -gt "$sline" ]; then
  echo "[!] 顺序错误：容器阻断在第 $dline 行，22 放行在第 $sline 行"
  fail=1
fi
[ "$fail" -eq 0 ] && echo "[✓] 自检通过"
exit 0
