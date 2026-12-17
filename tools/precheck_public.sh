#!/usr/bin/env bash
# 上传前的脱敏校验（通用版）
#
# 用法：
#   bash tools/precheck_public.sh public/            # 扫目录
#   bash tools/precheck_public.sh public/ samples/   # 扫多个目录
#
# 为什么要有这个脚本：靠肉眼看是最不可靠的做法。
# 这份脚本要防的事只有一件——**真实 IP 进了公开仓库**。推上去就撤不回来了，
# 而且 GitHub 的历史会被各种镜像抓走。
#
# 【2026-12-02 重写】旧版把检查项和文件名硬编码成 ENGINEERING.md / journey.md，
# 只查 8 个写死的攻击者 IP。换一批日志就完全不适用，等于没有检查。
# 新版：把「真实 IP」当参数传，并用一条通用规则兜底——**除文档网段外不允许出现任何公网 IP**。
# 这条兜底才是真正管用的，因为它不依赖我事先想到哪些 IP。
set -u

TARGETS=("$@")
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=("public")

FAIL=0

# 我方标识。换服务器或换宽带后要改这里。
REAL_MARKERS=(
  "8\\.138\\.184\\.167"     # 云服务器公网 IP
  "218\\.12\\."             # 家宽出口（动态，按段查）
  "iZ[0-9a-zA-Z]\\{8,\\}"   # 云实例主机名 = 实例 ID
  "pbkdf2_sha256\\$"        # 控制台口令哈希
  "CONSOLE_SECRET_KEY="     # 会话密钥
  "PRIVATE KEY-----"        # 任何私钥
)

# 允许出现的地址：文档网段（RFC 5737）+ 结构性地址 + 私有段。
# RFC 5737 的三个网段专供示例，不会指向真实主机，脱敏后就应该只剩这些。
ALLOWED='^(192\.0\.2|198\.51\.100|203\.0\.113|127\.0\.0\.1|0\.0\.0\.0|255\.255\.255\.255|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.)'

hit() {  # hit <label> <pattern>
  local label="$1" pat="$2" found
  found=$(grep -rEn -- "$pat" "${TARGETS[@]}" 2>/dev/null | head -5)
  if [ -n "$found" ]; then
    echo "  ✗ $label"
    echo "$found" | sed 's/^/      /' | cut -c1-160
    FAIL=1
  else
    echo "  ✓ $label"
  fi
}

echo "=== 扫描目标：${TARGETS[*]} ==="
echo
echo "--- 我方标识 ---"
for m in "${REAL_MARKERS[@]}"; do hit "$m" "$m"; done

echo
echo "--- 兜底：任何非允许段落的公网 IP ---"
# 提取所有 IPv4，逐行判一次。用 grep -o 而不是整行匹配，
# 这样一行里混着多个地址时不会因为"行里有允许地址"就整行被放过。
#
# 每一段都必须落在 0-255 内。用 [0-9]{1,3} 会把 Chrome/17.0.963.56
# 这类老版本号当成 IP 报出来——假警报多了，真警报就没人看了。
OCT='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
LEAK=$(grep -rhoE "\b($OCT\.){3}$OCT\b" "${TARGETS[@]}" 2>/dev/null \
       | grep -vE "$ALLOWED" | grep -vE '^[0-9]{1,3}\.0\.0\.0$' | sort -u)
if [ -n "$LEAK" ]; then
  echo "  ✗ 发现未脱敏的公网 IP："
  echo "$LEAK" | head -20 | sed 's/^/      /'
  echo "      共 $(echo "$LEAK" | wc -l) 个"
  FAIL=1
else
  echo "  ✓ 只剩文档网段与私有地址"
fi

echo
echo "--- 明文凭据 ---"
# 变量引用不算凭据：DB_PASSWORD=${VAR} 是模板写法，值在运行时才填进去，
# 源码里没有泄露任何东西。部署脚本生成假配置时就是这种写法。
CRED=$(grep -rEn -- '(password|passwd|pwd)=[^ -]' "${TARGETS[@]}" 2>/dev/null \
       | grep -v '=\${' | head -5)
if [ -n "$CRED" ]; then
  echo "  ✗ password/passwd 等关键字"
  echo "$CRED" | sed 's/^/      /' | cut -c1-160
  FAIL=1
else
  echo "  ✓ password/passwd 等关键字"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "结论：通过，可以上传"
else
  echo "结论：发现敏感信息，禁止上传"
fi
exit $FAIL
