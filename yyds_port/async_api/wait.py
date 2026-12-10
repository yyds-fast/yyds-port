"""端口状态探测与服务就绪等待器（支持自适应退避、双栈回退与原生 asyncio 异步等待）。"""

from __future__ import annotations

import asyncio
import socket
import struct
import time
from typing import Callable, List, Optional

from yyds_port.core.models import PortWaitTimeoutError, Protocol


def _resolve_candidate_hosts(host: str) -> List[str]:
    """若指定 localhost 则解析双栈候选地址 (优先 127.0.0.1 回退 ::1)；支持去除 IPv6 字面量方括号。"""
    clean_host = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if clean_host.lower() == "localhost":
        return ["127.0.0.1", "::1"]
    return [clean_host]


def _set_rst_linger(sock: Optional[socket.socket]) -> None:
    """设置 SO_LINGER(1, 0) 发送 RST 快速关闭，避免大量短连接探测产生 TIME_WAIT 堆积。"""
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except Exception:
        pass


def _close_writer_rst(writer: asyncio.StreamWriter) -> None:
    """异步流关闭前设置 RST Linger 并安全关闭。"""
    sock = writer.get_extra_info("socket")
    _set_rst_linger(sock)
    writer.close()


def probe_tcp_connection(
    host: str,
    port: int,
    timeout: float = 0.5,
    check_fn: Optional[Callable[[socket.socket], bool]] = None,
) -> bool:
    """尝试与指定 host:port 建立 TCP 握手连接（自动支持 IPv4/IPv6）；支持可选的 check_fn 应用层探针。"""
    s: Optional[socket.socket] = None
    budget = max(timeout, 0.01)
    start = time.monotonic()
    try:
        s = socket.create_connection((host, port), timeout=budget)
        if check_fn is not None:
            rem = budget - (time.monotonic() - start)
            s.settimeout(max(rem, 0.01))
            try:
                return bool(check_fn(s))
            except Exception:
                return False
        return True
    except (OSError, socket.error):
        return False
    finally:
        if s is not None:
            _set_rst_linger(s)
            try:
                s.close()
            except Exception:
                pass


def _is_udp_bound(port: int) -> bool:
    """检测本机 UDP 端口当前是否已被进程绑定占用。"""
    from yyds_port.core.platform.base import get_default_scanner

    return get_default_scanner().find_occupant(port, proto=Protocol.UDP) is not None


def wait_for_open(
    port: int,
    host: str = "127.0.0.1",
    timeout: float = 10.0,
    initial_interval: float = 0.05,
    max_interval: float = 0.5,
    backoff: float = 1.3,
    check_fn: Optional[Callable[[socket.socket], bool]] = None,
    proto: Protocol = Protocol.TCP,
) -> bool:
    """
    同步阻塞等待指定端口在指定超时时间内变为开放（OPEN / LISTEN）。
    使用单调时钟并严格限制休眠与探针超时不超过总 deadline。
    """
    deadline = time.monotonic() + max(timeout, 0.01)
    current_interval = max(initial_interval, 0.005)
    max_interval = max(max_interval, current_interval)
    backoff = max(backoff, 1.0)
    candidates = _resolve_candidate_hosts(host)

    while True:
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            break

        if proto == Protocol.UDP:
            if _is_udp_bound(port):
                return True
        else:
            for candidate in candidates:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                desired_probe = max(current_interval, 0.3 if check_fn is None else 1.5)
                probe_timeout = min(rem, desired_probe)
                if probe_tcp_connection(candidate, port, timeout=probe_timeout, check_fn=check_fn):
                    return True

        rem_after = deadline - time.monotonic()
        if rem_after <= 0:
            break
        time.sleep(min(current_interval, rem_after))
        current_interval = min(current_interval * backoff, max_interval)

    raise PortWaitTimeoutError(port, host, timeout, target_state="open")


def wait_for_closed(
    port: int,
    host: str = "127.0.0.1",
    timeout: float = 10.0,
    interval: float = 0.1,
    proto: Protocol = Protocol.TCP,
) -> bool:
    """同步阻塞等待指定端口在超时时间内关闭释放（CLOSED / FREE）。"""
    deadline = time.monotonic() + max(timeout, 0.01)
    interval = max(interval, 0.005)
    candidates = _resolve_candidate_hosts(host)

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

        if proto == Protocol.UDP:
            if not _is_udp_bound(port):
                return True
        else:
            all_closed = True
            for candidate in candidates:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    all_closed = False
                    break
                if probe_tcp_connection(candidate, port, timeout=min(0.2, rem)):
                    all_closed = False
                    break
            if all_closed:
                return True

        rem_after = deadline - time.monotonic()
        if rem_after <= 0:
            break
        time.sleep(min(interval, rem_after))

    raise PortWaitTimeoutError(port, host, timeout, target_state="closed")


async def async_wait_for_open(
    port: int,
    host: str = "127.0.0.1",
    timeout: float = 10.0,
    initial_interval: float = 0.05,
    max_interval: float = 0.5,
    backoff: float = 1.3,
    proto: Protocol = Protocol.TCP,
) -> bool:
    """
    原生 asyncio 异步等待端口开放（非阻塞协程）。
    适用于 FastAPI、Aiohttp、Tornado 及现代异步 Python 微服务启动流程。
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(timeout, 0.01)
    current_interval = max(initial_interval, 0.005)
    max_interval = max(max_interval, current_interval)
    backoff = max(backoff, 1.0)
    candidates = _resolve_candidate_hosts(host)

    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break

        if proto == Protocol.UDP:
            if await loop.run_in_executor(None, _is_udp_bound, port):
                return True
        else:
            for candidate in candidates:
                rem = deadline - loop.time()
                if rem <= 0:
                    break
                probe_timeout = min(rem, max(current_interval, 0.3))
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(candidate, port),
                        timeout=probe_timeout,
                    )
                    _close_writer_rst(writer)
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    return True
                except (OSError, asyncio.TimeoutError):
                    pass

        rem_after = deadline - loop.time()
        if rem_after <= 0:
            break
        await asyncio.sleep(min(current_interval, rem_after))
        current_interval = min(current_interval * backoff, max_interval)

    raise PortWaitTimeoutError(port, host, timeout, target_state="open")


async def async_wait_for_closed(
    port: int,
    host: str = "127.0.0.1",
    timeout: float = 10.0,
    interval: float = 0.1,
    proto: Protocol = Protocol.TCP,
) -> bool:
    """原生 asyncio 异步等待端口关闭释放。"""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(timeout, 0.01)
    interval = max(interval, 0.005)
    candidates = _resolve_candidate_hosts(host)

    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break

        if proto == Protocol.UDP:
            if not await loop.run_in_executor(None, _is_udp_bound, port):
                return True
        else:
            all_closed = True
            for candidate in candidates:
                rem = deadline - loop.time()
                if rem <= 0:
                    all_closed = False
                    break
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(candidate, port),
                        timeout=min(0.2, rem),
                    )
                    _close_writer_rst(writer)
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    all_closed = False
                    break
                except (OSError, asyncio.TimeoutError):
                    pass

            if all_closed:
                return True

        rem_after = deadline - loop.time()
        if rem_after <= 0:
            break
        await asyncio.sleep(min(interval, rem_after))

    raise PortWaitTimeoutError(port, host, timeout, target_state="closed")
