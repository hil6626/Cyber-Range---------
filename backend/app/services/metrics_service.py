"""轻量指标采集：请求量/错误/延迟与业务计数，输出 Prometheus 文本格式。

不依赖 prometheus_client；指标保存在进程内，重启归零（生产可换 Prometheus 客户端）。
"""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Dict, List, Tuple

STARTED_AT = time.time()

_counters: Dict[Tuple[str, str, str], int] = defaultdict(int)
_durations_sum: Dict[str, float] = defaultdict(float)
_durations_count: Dict[str, int] = defaultdict(int)
_gauges: Dict[str, float] = {}


def incr(metric: str, labels: Dict[str, str] | None = None, value: int = 1) -> None:
    label_key = ",".join(f'{k}="{v}"' for k, v in sorted((labels or {}).items()))
    _counters[(metric, label_key, "")] += value


def observe(metric: str, seconds: float) -> None:
    _durations_sum[metric] += seconds
    _durations_count[metric] += 1


def set_gauge(metric: str, value: float) -> None:
    _gauges[metric] = value


def _escape(label_key: str) -> str:
    return "{" + label_key + "}" if label_key else ""


def render_prometheus() -> str:
    lines: List[str] = []
    lines.append("# HELP app_uptime_seconds 应用运行时长")
    lines.append("# TYPE app_uptime_seconds gauge")
    lines.append(f"app_uptime_seconds {time.time() - STARTED_AT:.3f}")

    grouped: Dict[str, List[Tuple[str, int]]] = defaultdict(list)
    for (metric, labels, _), value in _counters.items():
        grouped[metric].append((labels, value))
    for metric, items in grouped.items():
        lines.append(f"# TYPE {metric} counter")
        for labels, value in items:
            lines.append(f"{metric}{_escape(labels)} {value}")

    for metric, total in _durations_sum.items():
        count = _durations_count.get(metric, 0)
        lines.append(f"# TYPE {metric}_seconds_sum counter")
        lines.append(f"{metric}_seconds_sum {total:.6f}")
        lines.append(f"# TYPE {metric}_seconds_count counter")
        lines.append(f"{metric}_seconds_count {count}")

    for metric, value in _gauges.items():
        lines.append(f"# TYPE {metric} gauge")
        lines.append(f"{metric} {value}")
    lines.append("")
    return "\n".join(lines)


def snapshot() -> dict:
    return {
        "uptime_seconds": round(time.time() - STARTED_AT, 1),
        "counters": {f"{m}{_escape(l)}": v for (m, l, _), v in _counters.items()},
        "gauges": dict(_gauges),
    }
