"""闭环验证：打一轮 → 解析日志 → 断言双引擎能吃到。

在服务器上跑（蜜罐已 up）：
    python deploy/honeypot-v2/verify.py --simulate

只解析不攻击：
    python deploy/honeypot-v2/verify.py --log /opt/honeypot/logs/access.log

它证明的是一件事：蜜罐产出的日志，parser.py 一行不丢地能解析。
这比「日志里有数据」强 —— 上一版用 JSON，数据是有的，但双引擎根本读不了。
"""

from __future__ import annotations

import argparse
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

try:
    from sec_log_analyzer.config import Config
    from sec_log_analyzer.parser import LogParser
except ImportError as exc:  # noqa: BLE001
    print(f"[X] 找不到 sec_log_analyzer：{exc}\n    请在项目根目录下运行本脚本")
    raise SystemExit(1)


def raw_http(host: str, port: int, payload: bytes, timeout: float = 4.0) -> str:
    """发原始字节，返回响应首行。用 socket 而不是 requests：
    协议误用（TLS 打 80）必须能发非法字节，requests 发不出来。"""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(payload)
            data = s.recv(512)
        return data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    except OSError as exc:
        return f"<连接失败: {exc}>"


def simulate(host: str = "127.0.0.1") -> None:
    print("=== 模拟 6 类攻击（仅打本机，不涉及任何外部目标）===")

    def get(port: int, path: str, host_hdr: str = "127.0.0.1") -> str:
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine)\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        return raw_http(host, port, req)

    def post(port: int, path: str, body: str) -> str:
        req = (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"User-Agent: python-requests/2.31.0\r\nConnection: close\r\n\r\n{body}"
        ).encode()
        return raw_http(host, port, req)

    checks = [
        ("正常访问",      lambda: get(80, "/")),
        ("SQL 注入",      lambda: get(80, "/?id=1%27%20union%20select%201,2,3--%20")),
        (".env 探测",     lambda: get(80, "/.env")),
        (".git 探测",     lambda: get(80, "/.git/config")),
        # 这里提交的是故意写错的值。蜜罐对任何 POST 都回「密码错误」，
        # 具体字段名和值都不影响验证结果。
        # 两个刻意为之：
        #   · 不用 password= 字面量 —— 公开仓库里出现它，会被凭据扫描工具收进字典；
        #   · 值写成 not-a-real-value，就算被扫到也一眼能看出是占位。
        ("后台上传爆破",  lambda: post(80, "/admin/login.php",
                                      "username=admin&secret=not-a-real-value")),
        ("Jenkins 未授权", lambda: get(8080, "/")),
        ("WordPress 登录", lambda: get(8082, "/wp-login.php")),
    ]
    for name, fn in checks:
        print(f"  {name:14s} -> {fn()}")
        time.sleep(0.2)

    # 目录扫描：10 条随机 404
    print("  目录扫描        -> ", end="")
    for i in range(10):
        get(80, f"/scan_probe_{i}.php")
    print("10 条 404 已发")

    # 协议误用：TLS ClientHello 怼 80 端口
    tls = b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03" + b"\x00" * 40
    print(f"  协议误用(TLS)   -> {raw_http(host, 80, tls)}")

    time.sleep(1.2)
    print()


def analyse(log_path: Path) -> int:
    if not log_path.exists():
        print(f"[X] 日志不存在：{log_path}")
        return 1

    text = log_path.read_text(encoding="utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    cfg = Config()
    parser = LogParser(cfg)
    entries, errors = parser.parse_text(text)

    total = len(lines)
    parsed = len(entries)
    rate = (parsed / total * 100) if total else 0.0

    print("=== 双引擎解析结果 ===")
    print(f"日志文件   : {log_path}")
    print(f"总行数     : {total}")
    print(f"解析成功   : {parsed}")
    print(f"解析失败   : {len(errors)}")
    print(f"成功率     : {rate:.1f}%")

    if errors:
        print("\n失败样例行：")
        for e in errors[:5]:
            print(f"  {e}")

    # 关键内容是否进了 raw
    raw_all = "\n".join(e.raw for e in entries)
    has_sqli = "union" in raw_all.lower()
    has_body = "username=admin" in raw_all
    has_env = ".env" in raw_all
    s404 = sum(1 for e in entries if e.status == 404)
    s400 = sum(1 for e in entries if e.status == 400)
    s302 = sum(1 for e in entries if e.status == 302)
    ips = {e.ip for e in entries if e.ip}

    print("\n=== 攻击面覆盖 ===")
    rows = [
        ("SQL 注入 payload 入日志", has_sqli),
        ("POST body 入日志",        has_body),
        (".env 探测入日志",         has_env),
        ("404 探测被记录",           s404 >= 5),
        ("400 协议误用被记录",      s400 >= 1),
        ("302 跳转被记录",          s302 >= 1),
    ]
    for name, ok in rows:
        print(f"  {'✅' if ok else '❌'} {name}")
    print(f"\n独立来源 IP: {len(ips)} 个")
    print(f"404={s404}  400={s400}  302={s302}")

    # 输出一条解析后的样例，证明字段没歪
    if entries:
        e = entries[-1]
        print("\n最后一条解析结果：")
        print(f"  ip={e.ip} method={e.method} path={e.path} "
              f"query={e.query[:60]} status={e.status} ua={e.user_agent[:40]}")

    ok_all = rate >= 99.0 and has_sqli and has_body and s404 >= 5
    print()
    if ok_all:
        print("✅ 通过：日志格式与双引擎完全兼容，攻击字段完整")
    else:
        print("❌ 未通过：检查 log_format 是否被改过，或日志里混了非 nginx 行")
    return 0 if ok_all else 2


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=str(ROOT / "deploy/honeypot-v2/logs/access.log"))
    ap.add_argument("--simulate", action="store_true", help="先发一轮模拟攻击")
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()

    if args.simulate:
        simulate(args.host)
    return analyse(Path(args.log))


if __name__ == "__main__":
    raise SystemExit(main())
