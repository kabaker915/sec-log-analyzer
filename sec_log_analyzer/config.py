"""配置层。

为什么单独抽一个 config 而不是在函数里写死常量：
1. 所有"可调参数"集中在一处，改行为不用翻代码；
2. 答辩/面试时可以解释"阈值为什么这么定"——它必须是可配置的，不同站点基线不同；
3. 支持从环境变量覆盖，部署时不用改代码（12-Factor App 的 Config 原则）。

安全要点：API Key 绝不写进源码。源码会被 git 记录、被打包、被截图发到群里。
正确做法是环境变量 + .env（.env 本身要进 .gitignore）。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(slots=True)
class Config:
    # ---- 通用 ----
    encoding_candidates: tuple[str, ...] = ("utf-8", "gbk", "latin-1")

    # ---- 行为检测：目录扫描（404 突发）----
    # 两档阈值，任一档满足即告警。单一阈值必然顾此失彼：
    #   档 A：请求量大 —— 8 次 404 + 3 个不同路径（抓常规扫描器，抗"页面资源挂掉"的误报）
    #   档 B：路径分散 —— 5 次 404 + 5 个不同路径（抓小规模但明显在猜路径的探测）
    scan_window_seconds: int = 60
    scan_404_threshold: int = 8
    scan_distinct_path_threshold: int = 3
    scan_burst_threshold: int = 5
    scan_burst_distinct_threshold: int = 5

    # ---- 行为检测：协议误用（4xx 协议级错误突发）----
    # 为什么单独盯这几个状态码：
    #   正常浏览器几乎不会产生 400/408/414/431/505 —— 它们是"你发的请求不是合法 HTTP"
    #   的信号。而扫描器拿 TLS 握手包直接怼 80 端口（curl https://ip:80）时，
    #   nginx 收到 \x16\x03\x01 开头的一堆二进制，原样回一个 400。
    #   这类探测不携带任何 payload，内容规则一条都命中不了，只能在协议层抓。
    # 窗口给 300 秒而不是 60 秒：真实观测到的手动探测是每分钟一两次，
    # 窗口太短会把它切成一段段孤立事件，凑不够次数。
    protocol_error_window: int = 300
    protocol_error_threshold: int = 3
    # 只统计"服务端认为请求本身不合法"的状态码。
    # 刻意不含 401/403：那是鉴权结果，正常业务大量存在，混进来误报会失控。
    protocol_error_statuses: tuple[int, ...] = (400, 408, 414, 431, 505)

    # ---- 行为检测：慢速 Web 探测（2026-11-29 用真实日志补的规则）----
    # 为什么需要它：
    #   2026-11-28 的 access.log 里，195.178.110.159 在 32 分钟内发了 79 个请求，
    #   其中 58 个 403、19 个 404，路径从 /.git/config 一直猜到 /wp-config.php.old。
    #   现有"目录扫描"只统计 404、窗口只有 60 秒 —— 一条都没报。
    #   这类扫描的特征是"慢"和"被 WAF 挡住"，恰恰落在两个盲区里：
    #   时间上被窗口切碎，状态码上被 403 排除。
    # 所以这条规则：把 401/403/404 合并统计，窗口拉长到 30 分钟，并要求路径分散。
    slow_probe_window: int = 1800
    slow_probe_min_errors: int = 15
    slow_probe_min_paths: int = 8
    # 401 也放进来：它同样代表"这里有东西，只是没让你进"，是探测的典型回执。
    slow_probe_statuses: tuple[int, ...] = (401, 403, 404)

    # ---- 行为检测：SSH 前置扫描（2026-11-29 用真实日志补的规则）----
    # 真实数据：auth.log 两天 4938 行，Failed password **0 条**，
    # 全是 kex_exchange_identification / banner exchange / Connection closed。
    # 说明 sshd 只开了密钥认证，扫描器根本没走到认证阶段。
    # 现有"SSH 爆破"规则要求 failed 事件，于是 0 告警 —— 这不是规则写错，
    # 是"爆破"与"探测"本来就是两件事，必须分别建模。
    ssh_scan_window: int = 300
    ssh_scan_threshold: int = 20
    # 分布式那一档为什么是 6 小时 / 20 个 IP：
    #   拿 11-22 ~ 11-29 的 auth.log 实测，1 小时内最多只有 10 个来源 IP
    #   （扫描极分散），6 小时 26 个，12 小时 40 个，24 小时 75 个。
    #   按 1 小时 20 个设，这条规则永远不触发；按 24 小时 20 个设，又太钝。
    #   取 6 小时 20 个：真实数据能稳定命中，且不会因为几个正常探活就误报。
    ssh_scan_ip_window: int = 21600
    ssh_scan_min_ips: int = 20

    # ---- 行为检测：分布式扫描（多 IP 同指纹）----
    # 单 IP 阈值规则天然看不见分布式扫描：每个肉鸡只发 1 次请求，
    # 任何"同一 IP 在 N 秒内 M 次"的规则都不会触发。
    # 2026-11-11 实测：9 个不同 IP、各发 1 次、同一个 UA、同一个路径 /.git/config。
    # 只能靠"跨 IP 聚合指纹"来抓。
    distributed_window: int = 3600
    distributed_min_ips: int = 3
    # 要求命中请求里至少这个比例是错误状态码（4xx/5xx）。
    # 不加这条会把"9 个真实用户看同一个首页"判成分布式扫描 —— 那是灾难性误报。
    distributed_error_ratio: float = 0.6

    # ---- 行为检测：SSH 爆破 ----
    # 双层窗口：快速爆破抓脚本小子，慢速爆破（low & slow）抓绕过速率限制的人
    brute_fast_window: int = 60
    brute_fast_threshold: int = 3
    brute_slow_window: int = 600
    brute_slow_threshold: int = 3
    # "爆破后登录成功"要求之前至少有几次失败。
    # 设成 1 会把"用户手滑输错一次密码"判成严重事件，是典型的严重误报。
    brute_success_min_failures: int = 3

    # ---- 规则打分 ----
    # 强特征（decisive）单独命中即可定罪；弱特征（supportive）只能叠加权重。
    decisive_weight: int = 10
    alert_score_threshold: int = 6

    # ---- 降噪 ----
    # 搜索引擎爬虫也会产生大量 404，误判成扫描。
    # 注意：UA 可以伪造，所以这只是"降噪"不是"放行"，生产环境还要做 rDNS 校验。
    whitelist_crawler_ua: bool = True

    # ---- AI 研判 ----
    ai_enabled: bool = True
    ai_model: str = "deepseek-chat"
    ai_timeout_seconds: float = 20.0
    ai_max_retries: int = 2
    ai_max_calls: int = 12          # 成本闸门：一次分析最多调多少次
    ai_max_workers: int = 4         # 并发度，防止被服务端限流
    ai_api_key: str = field(default="", repr=False)  # repr=False 防止日志里打印出密钥

    # 每个文件最多读多少行，防止有人传个 10GB 的日志把内存打爆
    max_lines: int = 200_000

    # ---- 实时模式 ----
    # 行为检测每轮最多看多少条。这是「最坏情况延迟」的硬上限。
    # 没有它的话，被 CC 攻击打满时窗口内条目数无上限，
    # 单轮检测可能跑到十几秒，反过来把读取拖慢，形成雪崩。
    #
    # 取 8000：实测 20000 条约 717ms（笔记本），2 核云主机约 1.5-2s。
    # 8000 条对应约 600ms / 0.8s，仍稳稳落在 5 秒的检测周期内。
    behavior_max_window_entries: int = 8_000

    @classmethod
    def from_env(cls) -> "Config":
        """从环境变量读取敏感配置。"""
        return cls(
            ai_api_key=os.getenv("DEEPSEEK_API_KEY", ""),
            ai_enabled=os.getenv("AI_ENABLED", "1") != "0",
        )

    def validate(self) -> list[str]:
        """启动时自检，把配置错误提前暴露，而不是跑到一半才崩。"""
        problems: list[str] = []
        if self.scan_window_seconds <= 0:
            problems.append("scan_window_seconds 必须大于 0")
        if self.protocol_error_window <= 0:
            problems.append("protocol_error_window 必须大于 0")
        if self.protocol_error_threshold < 2:
            # 阈值设成 1 等于"任何一次 400 都告警"。人手打错一个请求就会触发，
            # 这种规则上线三天就会被同事关掉 —— 告警系统最常见的死法。
            problems.append("protocol_error_threshold 不应小于 2（否则等同于单次 400 即告警）")
        if self.alert_score_threshold <= 0:
            problems.append("alert_score_threshold 必须大于 0")
        if self.ai_enabled and not self.ai_api_key:
            problems.append("AI 已启用但未提供 DEEPSEEK_API_KEY")
        return problems
