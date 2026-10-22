# -*- coding: utf-8 -*-
"""
Axiom 全局出网节流器 (Global Egress Rate Limiter)

职责：
    在所有物理出网（探针 / 爬取 / 下载 / 检测算子 / Fresh 复验）之间共享一个
    **最小请求间隔**约束，避免单次审计对目标形成突发负载（补天等平台的 QPS
    阈值通常未公开，安全默认必须由操作者显式设定）。

设计：
    - 线程安全（并发下载/多线程检测算子共用同一实例）；
    - 时间源与睡眠函数可注入 → 测试完全确定性，不真实 sleep；
    - `min_interval_seconds <= 0` 表示不限速（缺省状态，保持既有测试行为）。
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Optional


class RateLimiter:
    """最小间隔节流器：任意两次 `wait()` 之间的物理时间间隔 >= min_interval。"""

    def __init__(
        self,
        min_interval_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.min_interval = max(0.0, float(min_interval_seconds))
        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self._last: Optional[float] = None
        self.sleep_count = 0
        self.slept_seconds = 0.0

    def wait(self) -> float:
        """
        阻塞到允许下一次请求为止，返回本次实际等待秒数。

        并发场景下由实例锁串行化预约，保证全局（进程内）最小间隔。
        """
        if self.min_interval <= 0:
            return 0.0
        with self._lock:
            now = self._clock()
            wait_for = 0.0
            if self._last is not None:
                elapsed = now - self._last
                if elapsed < self.min_interval:
                    wait_for = self.min_interval - elapsed
                    self._sleeper(wait_for)
                    self.sleep_count += 1
                    self.slept_seconds += wait_for
                    now = self._clock()
            self._last = now
            return wait_for


class ConcurrencyLimiter:
    """
    并发闸门：限制**同时在飞**的物理请求数（最小间隔之外的第二个维度）。

    `max_in_flight <= 0` 表示不限制（缺省）。`peak` 仅用于观测，不参与决策。
    """

    def __init__(self, max_in_flight: int) -> None:
        self.max_in_flight = max(1, int(max_in_flight))
        self._sem = threading.BoundedSemaphore(self.max_in_flight)
        self._state_lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def acquire(self) -> None:
        self._sem.acquire()
        with self._state_lock:
            self.active += 1
            if self.active > self.peak:
                self.peak = self.active

    def release(self) -> None:
        with self._state_lock:
            self.active = max(0, self.active - 1)
        self._sem.release()


# 进程级单一实例（由 CurlToolAdapter 统一消费；不设默认节流/限流）。
_GLOBAL_LIMITER: Optional[RateLimiter] = None
_GLOBAL_CONCURRENCY: Optional[ConcurrencyLimiter] = None
_GLOBAL_LOCK = threading.Lock()


def configure_global_rate_limit(
    min_interval_seconds: float,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> Optional[RateLimiter]:
    """安装/替换全局节流器；`<= 0` 表示关闭节流（返回 None）。"""
    global _GLOBAL_LIMITER
    with _GLOBAL_LOCK:
        _GLOBAL_LIMITER = (
            RateLimiter(min_interval_seconds, clock=clock, sleeper=sleeper)
            if min_interval_seconds and min_interval_seconds > 0
            else None
        )
        return _GLOBAL_LIMITER


def get_global_rate_limiter() -> Optional[RateLimiter]:
    with _GLOBAL_LOCK:
        return _GLOBAL_LIMITER


def reset_global_rate_limit() -> None:
    """清除全局节流（仅测试夹具使用）。"""
    configure_global_rate_limit(0)


def configure_global_concurrency(max_in_flight: int) -> Optional[ConcurrencyLimiter]:
    """安装/替换全局并发闸门；`<= 0` 表示不限制（返回 None）。"""
    global _GLOBAL_CONCURRENCY
    with _GLOBAL_LOCK:
        _GLOBAL_CONCURRENCY = (
            ConcurrencyLimiter(max_in_flight) if max_in_flight and max_in_flight > 0 else None
        )
        return _GLOBAL_CONCURRENCY


def get_global_concurrency_limiter() -> Optional[ConcurrencyLimiter]:
    with _GLOBAL_LOCK:
        return _GLOBAL_CONCURRENCY


def reset_global_concurrency() -> None:
    """清除全局并发闸门（仅测试夹具使用）。"""
    configure_global_concurrency(0)
