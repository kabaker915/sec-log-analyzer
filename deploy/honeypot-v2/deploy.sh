#!/usr/bin/env bash
# 蜜罐 v2 一键部署
# 用法：bash deploy.sh
# 前置：Ubuntu/Debian + Docker + Docker Compose v2
set -uo pipefail

cd "$(dirname "$0")" || exit 1
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[0;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
die()  { echo -e "${RED}[X]${NC} $*"; exit 1; }

echo "=== 蜜罐 v2 部署 ==="

# ---------- 1. 依赖 ----------
command -v docker >/dev/null 2>&1 || die "没装 docker"
docker compose version >/dev/null 2>&1 || die "docker compose v2 不可用"
ok "docker / compose 就绪"

# ---------- 2. 端口 ----------
check_port() {
  local p=$1 name=$2
  if ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${p}$"; then
    warn "端口 ${p}（${name}）已被占用，容器会起不来"
    ss -lntp 2>/dev/null | grep -E "[:.]${p}\s" || true
  fi
}
check_port 80   "主站"
check_port 8080 "假 Jenkins"
check_port 8081 "假 phpMyAdmin"
check_port 8082 "假 WordPress"
check_port 6379 "假 Redis"

# ---------- 3. 日志目录 ----------
mkdir -p logs
chmod 755 logs
touch logs/access.log logs/redis.log
ok "日志目录 logs/ 就绪"

# ---------- 3.5 诱饵文件 ----------
# 为什么这三样由脚本生成，而不是随仓库分发：
#   · .env 会被 .gitignore 挡住（那条规则是为了防真密钥泄露），
#     而一份格式逼真的假 .env 提交到公开仓库，会被凭据扫描工具收进字典，
#     也会让读者以为真有这么一套口令；
#   · 嵌套的 .git 目录 git 根本不接受跟踪，add -f 也是静默拒绝。
#
# 蜜罐骗的是自动化扫描器，它们看的是「文件在不在、字段名对不对」，
# 不会去判断密码值像不像真的。所以值用一眼能认出是假的占位符。
ensure_bait() {
  mkdir -p site/main/.git

  if [ ! -f site/main/.git/config ]; then
    cat > site/main/.git/config <<'EOF'
[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = git@git.example.internal:web/app.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "master"]
	remote = origin
	merge = refs/heads/master
[user]
	name = deploy
	email = deploy@example.internal
EOF
  fi

  if [ ! -f site/main/.git/HEAD ]; then
    printf 'ref: refs/heads/master\n' > site/main/.git/HEAD
  fi

  if [ ! -f site/main/.env ]; then
    local bait_pw="${HONEYPOT_BAIT_PW:-FAKE_VALUE_FOR_HONEYPOT_ONLY}"
    cat > site/main/.env <<EOF
APP_NAME=HengxinAdmin
APP_ENV=production
APP_KEY=base64:aGVsbG8tdGhpcy1pcy1hLWZha2Uta2V5LWZvci1ob25leXBvdA==
APP_DEBUG=false
APP_URL=http://hengxin.example.internal

LOG_CHANNEL=daily
LOG_LEVEL=error

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=hengxin_admin
DB_USERNAME=hengxin_admin
DB_PASSWORD=${bait_pw}

REDIS_HOST=127.0.0.1
REDIS_PASSWORD=null
REDIS_PORT=6379

JWT_SECRET=FAKE_JWT_SECRET_FOR_HONEYPOT_ONLY
SESSION_LIFETIME=120
EOF
  fi
  ok "诱饵文件就绪（.env / .git）"
}
ensure_bait

# ---------- 4. 语法检查 + 启动 ----------
echo "--- 检查 nginx 配置 ---"
docker run --rm \
  -v "$PWD/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
  -v "$PWD/nginx/conf.d:/etc/nginx/conf.d:ro" \
  -v "$PWD/site:/usr/share/nginx/html:ro" \
  nginx:1.27-alpine nginx -t || die "nginx 配置有语法错误，先修再说"
ok "nginx 配置通过"

echo "--- 拉镜像并启动 ---"
docker compose up -d || die "启动失败，看 docker compose logs"

sleep 3
docker compose ps

# ---------- 5. 健康检查 ----------
echo "--- 健康检查 ---"
fail=0
probe() {
  local url=$1 expect=$2 name=$3
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url" 2>/dev/null)
  if [ "$code" = "$expect" ]; then ok "${name} -> ${code}"
  else warn "${name} -> ${code:-无响应}（期望 ${expect}）"; fail=1; fi
}
probe http://127.0.0.1/          200 "主站"
probe http://127.0.0.1/.env      200 ".env 诱饵"
probe http://127.0.0.1:8080/     302 "Jenkins 根路径 302"
probe http://127.0.0.1:8081/     302 "phpMyAdmin 302"
probe http://127.0.0.1:8082/     302 "WordPress 302"

if printf 'PING\r\n' | timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/6379; cat >&3; head -c 7 <&3' 2>/dev/null | grep -q PONG; then
  ok "假 Redis -> PONG"
else
  warn "假 Redis 无 PONG 响应"
fi

# ---------- 6. 下一步 ----------
echo
if [ "$fail" = "0" ]; then
  ok "全部通过"
else
  warn "有服务未按预期响应，先看：docker compose logs --tail=50"
fi
cat <<'EOF'

下一步（对接双引擎）：
  cd /opt/sec-log-analyzer
  python run.py --log /opt/honeypot/logs/access.log --console off

  要 Web 面板（默认只监听 127.0.0.1）：
  python run.py --log /opt/honeypot/logs/access.log --console on --port 8090 --from-start

  一次性出 md/html/csv 报告：
  python -m sec_log_analyzer.cli /opt/honeypot/logs/access.log --out reports/honeypot

自测（本机模拟 6 类攻击，验证日志能被解析）：
  python deploy/honeypot-v2/verify.py --log /opt/honeypot/logs/access.log --simulate

记得在云厂商安全组只放行 80 / 8080 / 8081 / 8082 / 6379，
不要放行 22 以外的管理端口。
EOF
