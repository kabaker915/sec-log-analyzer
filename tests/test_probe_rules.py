"""2026-11-29 新增规则的单测：慢速目录探测 / SSH 前置扫描。

这两条规则都是被真实日志倒逼出来的，所以测试用例直接复刻真实形态：
- 慢速探测：403 为主、路径分散、跨度 30 分钟（不是 60 秒内的 404 爆发）
- SSH 探测：没有 Failed password，只有 kex/banner/connection closed
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sec_log_analyzer.config import Config
from sec_log_analyzer.detector import Detector
from sec_log_analyzer.models import LogEntry, Severity

BASE = datetime(2026, 11, 28, 20, 0, 0)


def _access(ip: str, path: str, status: int, seconds: int, ua: str = "curl/8.0") -> LogEntry:
    return LogEntry(
        ip=ip,
        raw=f"{ip} - - [{path}] {status}",
        source="access",
        ts=BASE + timedelta(seconds=seconds),
        path=path,
        status=status,
        user_agent=ua,
    )


def _auth(ip: str, message: str, seconds: int) -> LogEntry:
    return LogEntry(
        ip=ip,
        raw=f"sshd: {message}",
        source="auth",
        ts=BASE + timedelta(seconds=seconds),
        message=message,
    )


def _categories(entries):
    return [f.category for f in Detector(Config()).detect(entries)]


def test_slow_probe_fires_on_403_heavy_scan():
    """16 次 403/404，跨 25 分钟，15 个不同路径 —— 60 秒窗口抓不到，长窗口要抓到。"""
    entries = []
    for i in range(16):
        path = f"/.git/{'config' if i == 0 else 'probe%d' % i}"
        status = 403 if i % 4 else 404
        entries.append(_access("195.178.110.159", path, status, i * 100))
    findings = Detector(Config()).detect(entries)
    hits = [f for f in findings if f.category == "慢速目录探测"]
    assert len(hits) == 1
    assert hits[0].ip == "195.178.110.159"
    assert hits[0].severity is Severity.MEDIUM
    assert "403×" in hits[0].reason


def test_slow_probe_ignores_same_path_failure():
    """页面挂了会反复 404 同一个路径，不能判成扫描。"""
    entries = [_access("1.2.3.4", "/broken", 404, i * 30) for i in range(30)]
    assert "慢速目录探测" not in _categories(entries)


def test_slow_probe_ignores_fast_burst_of_two_paths():
    """路径不分散（只有 2 个）时，即使 403 很多也不算路径探测。"""
    entries = []
    for i in range(30):
        entries.append(_access("5.6.7.8", "/a" if i % 2 else "/b", 403, i * 10))
    assert "慢速目录探测" not in _categories(entries)


def test_ssh_handshake_scan_distributed():
    """20 个不同 IP、各握手失败一次 —— 这就是 11-28 那台机器的真实形态。"""
    entries = [
        _auth(f"10.0.0.{i}", "disconnect: Connection closed by 10.0.0.1 port 22", i * 60)
        for i in range(20)
    ]
    findings = Detector(Config()).detect(entries)
    hits = [f for f in findings if f.category == "SSH探测"]
    assert len(hits) == 1
    assert "20 个不同来源 IP" in hits[0].reason
    assert hits[0].rule_names == ["behav_ssh_probe_distributed"]


def test_ssh_handshake_scan_single_ip_high_rate():
    """单个 IP 在 5 分钟内刷 25 次握手失败 —— 主动扫描器。"""
    entries = [
        _auth("47.95.207.229", "other: error: kex_exchange_identification: Connection closed", i * 10)
        for i in range(25)
    ]
    findings = Detector(Config()).detect(entries)
    hits = [f for f in findings if f.rule_names == ["behav_ssh_probe"]]
    assert len(hits) == 1
    assert hits[0].score >= 20


def test_ssh_brute_still_works_and_is_not_confused_with_probe():
    """有 Failed password 时仍然走"爆破"，不能被新规则吃掉。"""
    entries = [
        _auth("9.9.9.9", "failed: Failed password for root from 9.9.9.9 port 22 ssh2", i)
        for i in range(10)
    ]
    cats = _categories(entries)
    assert "SSH爆破" in cats
    assert "SSH探测" not in cats
