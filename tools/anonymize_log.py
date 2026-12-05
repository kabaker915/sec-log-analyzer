"""日志脱敏工具：把真实日志里的 IP 替换掉，再用于公开仓库/文档。

为什么需要这一步：
  公网日志里既有我自己的服务器 IP，也有攻击者的 IP。
    服务器 IP 暴露 = 直接告诉别人"这台机器在哪儿"，会招来更多扫描；
    攻击者 IP 暴露 = 可能牵连第三方（很多肉鸡的主人是无辜的），也可能泄露情报来源。
  所以公开前必须脱敏。

脱敏策略（这几条是「有用」和「安全」的平衡点）：
  * 每一个不同的 IP 映射成一个稳定假名，同一 IP 在整份文件里始终是同一个假名
    → 保留"IP 与 IP 之间的关系"，但看不出它真实是谁
  * 只替换 IPv4，连 URL 里嵌的 IP 一起替换（日志里 http://1.2.3.4/ 也要处理）
  * 时间戳、端口、URL、UA 全部保留
    → 攻击特征完全不丢失，检测结果可复现，只是身份被抹掉了

用法：
    python tools/anonymize_log.py 原始日志.log -o 脱敏日志.log
    python tools/anonymize_log.py *.log -o out_dir/     # 批量
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

# 匹配 IPv4。每段限制在 0-255 之间。
#
# 这里踩过两个坑，都值得记下来：
#
# 坑 1：最初只用 \b 边界，结果 UA 里的版本号 "Chrome/157.0.0.0" 被当成 IP 替换掉，
#       脱敏后变成 "Chrome/198.51.100.138"——攻击特征里最重要的 UA 信息直接废了。
#       根因：版本号和 IPv4 长得一模一样，光靠正则是分不出来的。
#
# 坑 2：为了修坑 1，我加了 (?<![/v]) 排除「前面是斜杠」的情况。结果
#       URL 里的 "http://203.0.113.1/" 也匹配不上了——真实服务器 IP 漏脱敏。
#       根因：斜杠既出现在 "Chrome/157..." 里，也出现在 "http://1.2.3.4" 里，
#       光看前一个字符分不出这两种场景。
#
# 最终做法：正则只做「形状约束」（防止切进长版本号中间），
# 语义判断（是不是版本号）交给 VERSION_CONTEXT 去做。
# 这也是一条通用经验：正则适合描述形状，不适合表达语义。
IPV4 = re.compile(
    # 【2026-12-04 修复】原来只有 (?<![\d.]) 这一个后顾断言。
    # URL 编码的空格是 %20，结尾是数字 0，于是 "...%20160.119.66.206" 里的
    # 160.119.66.206 被断言挡住，整段跳过——同一行里出现 4 次只替换了 3 次。
    # 这类漏网只出现在 payload 含 %20 / %0A 等以数字结尾的编码时，
    # 平时跑多少遍都发现不了，直到兜底校验把它揪出来。
    # 修法：加一个"前三个字符是 %XX"的合法后顾分支，不放松原有边界。
    r"(?:(?<![\d.])|(?<=%[0-9A-Fa-f]{2}))"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"(?!\.\d)"
)

# 版本号上下文：出现在这些词后面的四段数字，一律不当作 IP。
# 这是第二道防线——正则看着对，但它不可能理解语义。
#
# 【2026-12-05 修复】加了 (?<![-\w]) 前置断言。
# 原来 Version 这个词无脑匹配，而 SSH 爆破日志里有这样一种行：
#     Disconnected from invalid user Sec-WebSocket-Version 119.45.211.115 port 52940
# 用户名是 Sec-WebSocket-Version，结尾的 Version 被判成版本字段，
# 后面那个真实地址就被"保护"住、跳过脱敏了。
#
# 这不是巧合能躲过的问题：攻击者只要在用户名前面拼上 Version ，
# 他的 IP 就能逃过脱敏被写进公开日志。所以必须收紧。
#
# Sec-WebSocket-Version 里的 Version 前面是连字符，属于 HTTP 头名的一部分，
# 不是版本字段；真正的版本字段前面是空格、括号、斜杠或行首。
# 用 (?<![-\w]) 把「前面是连字符或字母数字」的情况排除掉。
VERSION_CONTEXT = re.compile(
    r"(?<![-\w])"
    r"(?:Chrome|Chromium|Firefox|Safari|Edg|OPR|Version|rv|MSIE|Trident|"
    r"AppleWebKit|Gecko|python|curl|Wget|sqlmap|nmap|gobuster|nikto)"
    r"/?\s*$"
)

# 这些地址是「结构性」的，替换掉反而让人看不懂示例，所以保留原样。
# 文档网段（RFC 5737）本来就专供示例使用，出现在里面也无害。
KEEP_AS_IS = {
    "0.0.0.0",
    "127.0.0.1",
    "255.255.255.255",
}

# 私有网段保留，因为「内网还是外网」是判断攻击路径的重要信息。
# 内网 IP 本身不敏感，公开也没风险。
#
# 【2026-12-02 修复】原来这里是一串字符串前缀，其中有 "172.2"。
# 前缀 "172.2" 会同时匹配 172.2.x.x（非私有）和 172.200.x.x ~ 172.255.x.x（真公网），
# 导致 172.248.177.222 这类地址被当成私网原样写进公开日志——脱敏静默失败。
# 真实私有段是 RFC 1918 的 172.16.0.0/12，即第二段在 16~31 之间，
# 这不是前缀能表达的。所以前缀表整个删掉，改成按八位组数值判断（见 _is_private）。
# 教训：网段边界是数值区间，不是字符串前缀。前缀法只能"看起来对"。


# 云主机名同样会暴露身份，而且比 IP 更隐蔽——没人会想到去检查主机名。
#
# 阿里云 ECS 默认主机名形如 iZxxxxxxxxxxxxxxxxxxxxZ（iZ + 实例 ID + Z），
# 中间那串字母数字就是实例 ID 本身。
# 拿着实例 ID 能做什么：登录控制台直接定位到这台机器（同账号或被授权的子账号），
# 提交工单、报障、申请迁移时都以它为主键。也就是说这不是「一条线索」，
# 而是这台机器的身份证号。
# AWS 的 ip-172-31-8-9 形态虽然主要暴露内网地址，但配合地域规则也能定位。
#
# 这处是脱敏流程里最容易被漏掉的：一开始只盯着 IP，
# 直到 auth.log 里每一个进程都带着 iZ7xv... 才被发现。
CLOUD_HOSTNAME = re.compile(
    r"\biZ[0-9a-zA-Z]{8,}\b"                       # 阿里云 ECS
    r"|\bip-(?:\d{1,3}-){3}\d{1,3}\b"              # AWS EC2
)


def fake_host(name: str, salt: str = "") -> str:
    """主机名换成稳定假名。保留「同一个主机」这个事实，抹掉具体身份。"""
    h = hashlib.sha256((salt + name).encode()).hexdigest()[:8]
    return f"srv-{h}"


def _is_private(ip: str) -> bool:
    """判断是否为保留地址（RFC 1918 私有段、回环、CGNAT）。

    用八位组数值判断，不用字符串前缀。
    前缀法在这里是错的：
      "172.2" 既匹配 172.2.x.x，也匹配 172.200.x.x ~ 172.255.x.x，
      而后者是公网。公网地址被当成私网跳过 = 脱敏漏了还不报错。
    """
    try:
        a, b, _c, _d = (int(x) for x in ip.split("."))
    except ValueError:
        return False
    if a == 10:                        # 10.0.0.0/8
        return True
    if a == 172 and 16 <= b <= 31:     # 172.16.0.0/12
        return True
    if a == 192 and b == 168:          # 192.168.0.0/16
        return True
    if a == 127:                       # 127.0.0.0/8
        return True
    if a == 100 and 64 <= b <= 127:    # 100.64.0.0/10 CGNAT
        return True
    return False


def fake_ip(ip: str, style: str = "testnet", salt: str = "") -> str:
    """把一个真实 IP 映射成稳定的假名。

    用 sha256 而不是随机数，是为了「稳定」：同一份日志里同一个 IP
    每次都要映射成同一个结果，否则时间序列分析就废了。
    salt 可以用来区分不同的日志批次，避免不同批次之间的假名撞车。
    """
    if style == "testnet":
        # RFC 5737 定义了三个专供文档示例的网段：
        #   192.0.2.0/24 (TEST-NET-1)、198.51.100.0/24 (TEST-NET-2)、203.0.113.0/24 (TEST-NET-3)
        # 用它们做假名，任何人一眼就知道这是脱敏过的样例，不会被误认成真实地址。
        pools = ("192.0.2", "198.51.100", "203.0.113")
        h = hashlib.sha256((salt + ip).encode()).digest()
        net = pools[h[0] % len(pools)]
        return f"{net}.{(h[1] % 254) + 1}"

    # 备选：统一压到 10.x 段，适合不想暴露「国家/运营商」线索的场合
    h = hashlib.sha256((salt + ip).encode()).digest()
    return f"10.{h[0]}.{h[1]}.{(h[2] % 254) + 1}"


def anonymize_text(text: str, mapping: dict[str, str] | None = None,
                   style: str = "testnet", salt: str = "") -> tuple[str, dict[str, str]]:
    """返回 (脱敏后的文本, IP 映射表)。映射表可以留下来做追溯（不公开）。"""
    mapping = {} if mapping is None else mapping
    skipped: list[str] = []

    def _sub(m: re.Match) -> str:
        ip = m.group(0)
        # 版本号识别：前面紧挨着 Chrome/、Version/ 这类词，就不是 IP
        if VERSION_CONTEXT.search(text[max(0, m.start() - 24): m.start()]):
            skipped.append(ip)
            return ip
        if ip in KEEP_AS_IS or _is_private(ip):
            return ip
        if ip not in mapping:
            mapping[ip] = fake_ip(ip, style=style, salt=salt)
        return mapping[ip]

    out = IPV4.sub(_sub, text)

    # 主机名单独走一遍。用同一张 mapping 表（虽然键不会和 IP 撞），
    # 这样调用方只需要接管一张表。
    def _sub_host(m: re.Match) -> str:
        name = m.group(0)
        if name not in mapping:
            mapping[name] = fake_host(name, salt=salt)
        return mapping[name]

    out = CLOUD_HOSTNAME.sub(_sub_host, out)

    if skipped:
        # 不静默跳过：让人知道有哪些「看起来像 IP 的版本号」被保护了
        print(f"[提示] 识别为版本号、保持原样 {len(skipped)} 处："
              f"{', '.join(sorted(set(skipped)))}", file=sys.stderr)
    return out, mapping


def anonymize_file(src: Path, dst: Path, mapping: dict[str, str] | None = None,
                   style: str = "testnet", salt: str = "") -> dict[str, str]:
    text = src.read_text(encoding="utf-8", errors="replace")
    out, mapping = anonymize_text(text, mapping, style=style, salt=salt)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(out, encoding="utf-8")
    return mapping


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="日志 IP 脱敏")
    ap.add_argument("files", nargs="+", help="要脱敏的日志文件")
    ap.add_argument("-o", "--out", required=True,
                    help="输出文件；传目录则按原文件名写入")
    ap.add_argument("--style", default="testnet", choices=["testnet", "10net"],
                    help="假名风格：testnet 用文档保留网段，10net 用 10.x")
    ap.add_argument("--salt", default="", help="区分批次的盐，避免跨文件假名撞车")
    ap.add_argument("--map-out", default=None,
                    help="把 IP 映射表另存为文件（不要提交到公开仓库）")
    args = ap.parse_args(argv)

    out_path = Path(args.out)
    is_dir_out = out_path.suffix == "" and (out_path.is_dir() or len(args.files) > 1)
    if is_dir_out:
        out_path.mkdir(parents=True, exist_ok=True)

    mapping: dict[str, str] = {}
    for f in args.files:
        src = Path(f)
        if not src.exists():
            print(f"[跳过] 不存在：{src}", file=sys.stderr)
            continue
        dst = out_path / src.name if is_dir_out else out_path
        anonymize_file(src, dst, mapping, style=args.style, salt=args.salt)
        print(f"[完成] {src} -> {dst}")

    ip_count = sum(1 for k in mapping if IPV4.fullmatch(k))
    host_count = len(mapping) - ip_count
    print(f"\n共替换 {ip_count} 个 IP、{host_count} 个云主机名")
    for real, fake in list(mapping.items())[:20]:
        print(f"  {real:>16}  ->  {fake}")
    if len(mapping) > 20:
        print(f"  ... 另有 {len(mapping) - 20} 个")

    if args.map_out:
        mp = Path(args.map_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(
            "\n".join(f"{k}\t{v}" for k, v in mapping.items()),
            encoding="utf-8",
        )
        print(f"\n映射表已写入 {mp}（不要提交到公开仓库）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
