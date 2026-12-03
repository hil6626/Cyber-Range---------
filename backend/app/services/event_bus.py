"""进程内事件总线：规划/任务状态实时推送。

生产多副本部署时应替换为 Redis Pub/Sub；本实现保留同一接口，
未配置 Redis 时使用进程内队列（单实例真实可用，并在系统中显式标注）。
"""
from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set


class EventBus:
    def __init__(self) -> None:
        self._plan_subscribers: Dict[str, Set[asyncio.Queue]] = defaultdict(set)
        self._global_subscribers: Set[asyncio.Queue] = set()

    def subscribe(self, plan_id: Optional[str] = None) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=256)
        if plan_id:
            self._plan_subscribers[plan_id].add(queue)
        else:
            self._global_subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue, plan_id: Optional[str] = None) -> None:
        if plan_id:
            self._plan_subscribers.get(plan_id, set()).discard(queue)
        self._global_subscribers.discard(queue)

    def publish(self, event: str, payload: Dict[str, Any], plan_id: Optional[str] = None) -> None:
        message = {
            "event": event,
            "plan_id": plan_id,
            "data": payload,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        queues = set(self._global_subscribers)
        if plan_id:
            queues |= self._plan_subscribers.get(plan_id, set())
        for queue in list(queues):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                # 慢消费者丢弃最旧消息，避免阻塞执行线程
                try:
                    queue.get_nowait()
                    queue.put_nowait(message)
                except Exception:
                    pass

    def publish_plan(self, plan_id: str, event: str, payload: Dict[str, Any]) -> None:
        self.publish(event, payload, plan_id=plan_id)


bus = EventBus()
