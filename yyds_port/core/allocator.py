"""端口智能分配、连续区间查找与独占预留上下文管理器。"""

from __future__ import annotations

import contextlib
import errno
import os
import socket
import sys
import tempfile
from pathlib import Path
from typing import Generator, List, Optional, Tuple, Union

from yyds_port.core.models import PortOccupiedError, Protocol

_IS_WINDOWS = sys.platform in ("win32", "cygwin")
_FATAL_BIND_ERRNOS = {
    err
    for err in (
        getattr(errno, "EADDRNOTAVAIL", None),
        getattr(errno, "EAFNOSUPPORT", None),
        getattr(errno, "WSAEINVAL", None),
        getattr(errno, "WSAEADDRNOTAVAIL", None),
        getattr(errno, "WSAEAFNOSUPPORT", None),
    )
    if err is not None
}


def _resolve_bind_target(host: str, proto: Protocol = Protocol.TCP) -> Tuple[int, str]:
    """
    预先解析绑定地址与协议族（避免在端口区间扫描循环中重复触发 DNS/hosts 解析）。
    支持 IPv4、IPv6 字面量（含 [::1] 方括号形式）及主机名（如 localhost、ip6-localhost）。
    """
    clean_host = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    sock_type = socket.SOCK_STREAM if proto == Protocol.TCP else socket.SOCK_DGRAM
    if ":" in clean_host:
        return socket.AF_INET6, clean_host

    try:
        infos = socket.getaddrinfo(clean_host, 0, socket.AF_UNSPEC, sock_type)
        if infos:
            # 优先选择 IPv4 以保持向后兼容，无 IPv4 时回退 IPv6
            for family, _, _, _, sockaddr in infos:
                if family == socket.AF_INET:
                    return family, sockaddr[0]
            family, _, _, _, sockaddr = infos[0]
            return family, sockaddr[0]
    except OSError:
        pass

    return socket.AF_INET, clean_host


def _create_probe_socket(family: int, sock_type: int) -> socket.socket:
    """创建探测/绑定用 Socket，Windows 下严禁设置 SO_REUSEADDR 防止端口劫持误判。"""
    s = socket.socket(family, sock_type)
    if not _IS_WINDOWS:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    elif hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        except OSError:
            pass
    return s


def _is_port_available_resolved(
    port: int,
    bind_host: str,
    family: int,
    proto: Protocol = Protocol.TCP,
    raise_on_fatal: bool = False,
) -> bool:
    """使用已解析的协议族与地址检查端口是否可绑定。"""
    sock_type = socket.SOCK_STREAM if proto == Protocol.TCP else socket.SOCK_DGRAM
    try:
        with _create_probe_socket(family, sock_type) as s:
            s.bind((bind_host, port))
            if proto == Protocol.TCP:
                s.listen(1)
            return True
    except socket.gaierror:
        if raise_on_fatal:
            raise
        return False
    except OSError as exc:
        if raise_on_fatal and exc.errno in _FATAL_BIND_ERRNOS:
            raise
        return False


def _is_port_available(port: int, host: str = "127.0.0.1", proto: Protocol = Protocol.TCP) -> bool:
    """内部探测端口是否可成功绑定并处于完全可用状态。"""
    family, bind_host = _resolve_bind_target(host, proto)
    return _is_port_available_resolved(port, bind_host=bind_host, family=family, proto=proto)


def _validate_port_bounds(start: int, end: int, allow_zero_start: bool = True) -> None:
    """校验端口范围参数合法性。"""
    if start < 0 or (start == 0 and not allow_zero_start) or start > 65535:
        raise ValueError(f"start port must be between {'0' if allow_zero_start else '1'} and 65535, got: {start}")
    if not (1 <= end <= 65535):
        raise ValueError(f"end port must be between 1 and 65535, got: {end}")
    if start != 0 and start > end:
        raise ValueError(f"start port ({start}) cannot be greater than end port ({end})")


def find_free_port(
    start: int = 1024,
    end: int = 65535,
    host: str = "127.0.0.1",
    proto: Protocol = Protocol.TCP,
) -> int:
    """
    寻找一个空闲可用端口。
    若 start=0，直接让操作系统内核分配随机空闲端口。
    """
    _validate_port_bounds(start, end, allow_zero_start=True)
    family, bind_host = _resolve_bind_target(host, proto)
    sock_type = socket.SOCK_STREAM if proto == Protocol.TCP else socket.SOCK_DGRAM

    if start == 0:
        with _create_probe_socket(family, sock_type) as s:
            s.bind((bind_host, 0))
            return int(s.getsockname()[1])

    for port in range(start, end + 1):
        if _is_port_available_resolved(
            port, bind_host=bind_host, family=family, proto=proto, raise_on_fatal=True
        ):
            return port

    raise PortOccupiedError(start, message=f"No free {proto.value} port available in range {start}-{end}")


def find_free_range(
    count: int,
    start: int = 1024,
    end: int = 65535,
    host: str = "127.0.0.1",
    proto: Protocol = Protocol.TCP,
) -> List[int]:
    """
    查找连续 count 个可用端口（适用于分布式集群、微服务多端口矩阵等场景）。
    """
    if count <= 0:
        return []
    if start == 0:
        start = 1024 if end >= 1024 else 1
    _validate_port_bounds(start, end, allow_zero_start=False)
    if start + count - 1 > end:
        raise ValueError(f"Port range too small for {count} contiguous ports")

    family, bind_host = _resolve_bind_target(host, proto)
    current_streak: List[int] = []
    for port in range(start, end + 1):
        if _is_port_available_resolved(
            port, bind_host=bind_host, family=family, proto=proto, raise_on_fatal=True
        ):
            current_streak.append(port)
            if len(current_streak) == count:
                return current_streak
        else:
            current_streak.clear()

    raise PortOccupiedError(
        start,
        message=f"Could not find {count} contiguous free ports in range {start}-{end}",
    )


def _get_lock_dir() -> Path:
    """
    获取协同排他锁根目录。
    1. 优先使用 XDG_RUNTIME_DIR (基于 tmpfs 纯内存文件系统，原生用户隔离，零磁盘 I/O 磨损)；
    2. 回退到包含当前用户 UID 的临时目录，校验属主与权限位，防止共享 /tmp 目录预占风险。
    """
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and os.path.isdir(xdg) and os.access(xdg, os.W_OK):
        lock_dir = Path(xdg) / "yyds_port_locks"
    else:
        uid = os.getuid() if hasattr(os, "getuid") else "shared"
        lock_dir = Path(tempfile.gettempdir()) / f"yyds_port_locks_{uid}"

    lock_dir.mkdir(parents=True, exist_ok=True)
    if hasattr(os, "getuid"):
        try:
            st = os.stat(lock_dir)
            if st.st_uid != os.getuid():
                raise PermissionError(f"Lock directory {lock_dir} is not owned by current UID")
            if (st.st_mode & 0o077) != 0:
                os.chmod(lock_dir, 0o700)
        except OSError:
            pass
    return lock_dir


class CollaborativeFileLock:
    """跨进程协作文件锁（基于系统内存临时目录与 fcntl/msvcrt 互斥锁定）。"""

    def __init__(self, port: int, lock_dir: Optional[Path] = None):
        self.port = port
        self.lock_dir = lock_dir if lock_dir is not None else _get_lock_dir()
        self.lock_file = self.lock_dir / f"port_{port}.lock"
        self._fd: Optional[int] = None

    def acquire(self, blocking: bool = True) -> bool:
        """尝试获取锁。"""
        try:
            self._fd = os.open(str(self.lock_file), os.O_CREAT | os.O_RDWR, 0o600)
            if _IS_WINDOWS:
                import msvcrt
                mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
                msvcrt.locking(self._fd, mode, 1)
            else:
                import fcntl
                flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(self._fd, flags)
            return True
        except (OSError, IOError):
            if self._fd is not None:
                try:
                    os.close(self._fd)
                except OSError:
                    pass
                self._fd = None
            return False

    def release(self) -> None:
        """释放锁并清理文件描述符。"""
        if self._fd is not None:
            try:
                if _IS_WINDOWS:
                    import msvcrt
                    try:
                        os.lseek(self._fd, 0, os.SEEK_SET)
                        msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                else:
                    import fcntl
                    try:
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


@contextlib.contextmanager
def reserve_port(
    start: int = 1024,
    end: int = 65535,
    host: str = "127.0.0.1",
    proto: Protocol = Protocol.TCP,
    collaborative: bool = True,
    pass_fd: bool = False,
) -> Generator[Union[int, Tuple[int, socket.socket]], None, None]:
    """
    独占预留端口上下文管理器。
    - collaborative=True (默认): 在本地临时目录持有进程级排他文件锁，确保多进程测试（如 pytest -n auto）不争抢。
    - pass_fd=True: 保持套接字处于 open 状态，yield (port, socket)，适用于支持从已绑定 socket 继承的子进程服务。
    """
    _validate_port_bounds(start, end, allow_zero_start=True)
    family, bind_host = _resolve_bind_target(host, proto)
    sock_type = socket.SOCK_STREAM if proto == Protocol.TCP else socket.SOCK_DGRAM
    lock_dir = _get_lock_dir() if collaborative else None

    if pass_fd:
        # FD 模式：支持 start=0 内核分配，并在 collaborative=True 时同样持锁互斥
        lock: Optional[CollaborativeFileLock] = None
        bound_sock: Optional[socket.socket] = None
        allocated_port = -1

        if start == 0:
            for _ in range(32):
                s = _create_probe_socket(family, sock_type)
                try:
                    s.bind((bind_host, 0))
                    candidate_port = int(s.getsockname()[1])
                    if collaborative:
                        candidate_lock = CollaborativeFileLock(candidate_port, lock_dir=lock_dir)
                        if not candidate_lock.acquire(blocking=False):
                            s.close()
                            continue
                        lock = candidate_lock
                    bound_sock = s
                    allocated_port = candidate_port
                    break
                except OSError:
                    s.close()
        else:
            for p in range(start, end + 1):
                candidate_lock: Optional[CollaborativeFileLock] = None
                if collaborative:
                    candidate_lock = CollaborativeFileLock(p, lock_dir=lock_dir)
                    if not candidate_lock.acquire(blocking=False):
                        continue

                s = _create_probe_socket(family, sock_type)
                try:
                    s.bind((bind_host, p))
                    bound_sock = s
                    allocated_port = p
                    lock = candidate_lock
                    break
                except OSError as exc:
                    s.close()
                    if candidate_lock is not None:
                        candidate_lock.release()
                    if isinstance(exc, socket.gaierror) or exc.errno in _FATAL_BIND_ERRNOS:
                        raise

        if bound_sock is None or allocated_port == -1:
            if lock is not None:
                lock.release()
            raise PortOccupiedError(start, message=f"No free port in range {start}-{end}")

        try:
            if proto == Protocol.TCP:
                bound_sock.listen(1)
            yield allocated_port, bound_sock
        finally:
            try:
                bound_sock.close()
            finally:
                if lock is not None:
                    lock.release()
        return

    # 协作文件锁模式（先探活再加锁并二次核验，避免为已占用端口大量生成无用锁文件）
    effective_start = (1024 if end >= 1024 else 1) if start == 0 else start
    lock = None
    selected_port = -1

    for p in range(effective_start, end + 1):
        if not _is_port_available_resolved(
            p, bind_host=bind_host, family=family, proto=proto, raise_on_fatal=True
        ):
            continue

        if collaborative:
            candidate_lock = CollaborativeFileLock(p, lock_dir=lock_dir)
            if not candidate_lock.acquire(blocking=False):
                continue
            if _is_port_available_resolved(
                p, bind_host=bind_host, family=family, proto=proto, raise_on_fatal=True
            ):
                lock = candidate_lock
                selected_port = p
                break
            candidate_lock.release()
        else:
            selected_port = p
            break

    if selected_port == -1:
        raise PortOccupiedError(start, message=f"No free port could be reserved in range {start}-{end}")

    try:
        yield selected_port
    finally:
        if lock is not None:
            lock.release()
