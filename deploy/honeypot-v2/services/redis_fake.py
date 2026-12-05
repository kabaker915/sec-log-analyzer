"""假 Redis：收下命令、只记账、永不给数据。

为什么单独写一个而不是跑真 Redis：
  真 Redis 一旦被人 CONFIG SET dir / dbfilename 写文件，
  这台机器就成了别人的落脚点 —— 蜜罐不能变成跳板。
  这里只做 RESP 协议的最小回应，任何命令都不执行。

日志写在 /var/log/honeypot/redis.log，一行一条：
    2026-11-29T12:03:11+08:00 45.83.x.x CONFIG GET dir

它不进 sec-log-analyzer 的双引擎（那两条引擎吃 HTTP / sshd 格式），
由 tools 里的小统计单独看。这点要诚实写在 README 里。
"""

from __future__ import annotations

import argparse
import os
import socketserver
import threading
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=8))
LOG_PATH = os.environ.get("REDIS_LOG", "/var/log/honeypot/redis.log")
MAX_READ = 8 * 1024          # 单次最多读 8KB，防止有人灌大包
MAX_LOG_CMD = 240            # 命令截断，防止超长 payload 撑爆日志
_lock = threading.Lock()

# 只回固定内容。INFO 给一份假的，让扫描器以为连上了真库。
FAKE_INFO = (
    "# Server\r\n"
    "redis_version:6.2.7\r\n"
    "redis_mode:standalone\r\n"
    "os:Linux 4.19.0-25-amd64 x86_64\r\n"
    "tcp_port:6379\r\n"
    "# Clients\r\nconnected_clients:1\r\n"
    "# Memory\r\nused_memory:1048576\r\n"
    "# Keyspace\r\ndb0:keys=12,expires=0,avg_ttl=0\r\n"
)


def now_iso() -> str:
    return datetime.now(TZ).isoformat(timespec="seconds")


def write_log(ip: str, cmd: str) -> None:
    try:
        line = f"{now_iso()} {ip} {cmd[:MAX_LOG_CMD]}\n"
        with _lock:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(line)
    except OSError:
        # 日志写不进去不能把服务拖死
        pass


def parse_resp(raw: bytes) -> str:
    """从 RESP 里还原出人类可读命令。

    不追求严格解析 —— 攻击者经常发畸形包，严格解析会抛异常，
    这里的目标只有一个：把「他发了什么」记下来。
    """
    text = raw.decode("latin-1", errors="replace")
    parts = []
    for line in text.split("\r\n"):
        if not line or line[0] in "*$+-:":
            # 纯长度行（$5 / *2）跳过；+ - : 开头的响应不需要
            if line[:1] in ("*", "$") or not line:
                continue
        parts.append(line)
    cmd = " ".join(parts).strip()
    return cmd or text.strip()[:MAX_LOG_CMD]


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        ip = self.client_address[0]
        self.request.settimeout(8.0)
        try:
            raw = self.request.recv(MAX_READ)
        except OSError:
            return
        if not raw:
            return

        cmd = parse_resp(raw)
        write_log(ip, cmd)

        head = cmd.split(" ")[0].upper() if cmd else ""
        try:
            if head == "PING":
                self.request.sendall(b"+PONG\r\n")
            elif head == "INFO":
                self.request.sendall(
                    (f"${len(FAKE_INFO)}\r\n{FAKE_INFO}\r\n").encode()
                )
            elif head in ("AUTH", "SELECT", "CONFIG", "KEYS", "SCAN"):
                # 回一个空的批量数组，看起来像「连上了但没权限/没数据」
                self.request.sendall(b"*0\r\n")
            elif head in ("SLAVEOF", "REPLICAOF", "MODULE", "DEBUG"):
                self.request.sendall(
                    b"-ERR unknown command\r\n"
                )
            else:
                self.request.sendall(b"+OK\r\n")
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=6379)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    open(LOG_PATH, "a").close()

    srv = Server((args.host, args.port), Handler)
    print(f"fake-redis listening on {args.host}:{args.port}, log={LOG_PATH}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
