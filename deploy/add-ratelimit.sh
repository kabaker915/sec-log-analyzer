#!/bin/bash
# 给 nginx 加按 IP 限速。先备份、再改、再 -t 校验；校验失败自动回滚。
# 不在这里 reload —— 确认 -t 通过后单独执行，避免把半成品配置推上线。
set -euo pipefail

TS=$(date +%Y%m%d-%H%M%S)
BK="/root/nginx-backup-$TS"
cp -a /etc/nginx "$BK"
echo "已备份: $BK"

# 1) 限速区（http 上下文，conf.d 会被 include 进 http）
cat > /etc/nginx/conf.d/00-ratelimit.conf <<'EOF'
# 按来源 IP 限速（2026-12-01 添加）
# 背景：11-30 有单个 IP 在 100 分钟内发了 10013 次请求。虽然全部被 403/404 挡住，
# 但仍然占满并发与带宽。这里限的是"频率"，不是"内容"——内容规则继续由 location 的 deny 负责。
#
# rate=10r/s：正常浏览（HTML + 若干静态资源）不会超过；
# burst=20 nodelay：允许 20 个瞬时并发，超出的立刻 429，不排队（排队会拖慢正常用户）。
limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=perconn:10m;
limit_req_status 429;
limit_conn_status 429;
limit_req_log_level warn;
EOF

# 2) 挂到站点 server 块（插在 server_name 之后，只改一次）
python3 - <<'PY'
p = '/etc/nginx/sites-enabled/default'
s = open(p, encoding='utf-8').read()
if 'limit_req zone=perip' in s:
    print('已存在 limit_req，跳过插入')
else:
    anchor = '\tserver_name _;'
    if anchor not in s:
        raise SystemExit('找不到 server_name 锚点，放弃修改')
    ins = ('\n\n\t# ---- 限速（2026-12-01）----\n'
           '\tlimit_req zone=perip burst=20 nodelay;\n'
           '\tlimit_conn perconn 20;')
    s = s.replace(anchor, anchor + ins, 1)
    open(p, 'w', encoding='utf-8').write(s)
    print('已插入 limit_req / limit_conn')
PY

# 3) 校验；失败就按文件回滚（不用 rm -rf 整个目录，避免误删）
if nginx -t; then
  echo "配置校验通过"
else
  echo "校验失败，回滚"
  cp -a "$BK/nginx.conf" /etc/nginx/nginx.conf
  cp -a "$BK/sites-enabled/default" /etc/nginx/sites-enabled/default
  rm -f /etc/nginx/conf.d/00-ratelimit.conf
  exit 1
fi
