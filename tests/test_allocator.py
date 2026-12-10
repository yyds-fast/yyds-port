"""单元测试：端口分配器与预留上下文。"""

import socket
import pytest
from yyds_port import Port, PortOccupiedError
from yyds_port.core.allocator import find_free_port, find_free_range


def test_find_free_single():
    port = find_free_port(start=32000, end=33000)
    assert 32000 <= port <= 33000

    # 验证随机分配 (start=0)
    kernel_port = find_free_port(start=0)
    assert 1024 <= kernel_port <= 65535


def test_find_free_range():
    ports = find_free_range(count=3, start=33001, end=34000)
    assert len(ports) == 3
    assert ports[1] == ports[0] + 1
    assert ports[2] == ports[1] + 1


def test_find_free_invalid_range():
    with pytest.raises(ValueError):
        find_free_port(start=5000, end=4000)


def test_reserve_port_collaborative():
    with Port.reserve(start=34001, end=35000) as p:
        assert isinstance(p, Port)
        # 在上下文内可以正常被我们使用
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", p))
        s.listen(1)
        s.close()


def test_reserve_port_pass_fd():
    with Port.reserve(start=35001, end=36000, pass_fd=True) as (p, sock):
        assert isinstance(p, Port)
        assert sock.fileno() > 0
        # 此时端口已经被该 socket 监听
        assert p.is_open() is True


def test_lock_dir_user_isolation():
    from yyds_port.core.allocator import _get_lock_dir
    lock_dir = _get_lock_dir()
    assert lock_dir.exists()
    # 路径应包含 yyds_port_locks
    assert "yyds_port_locks" in str(lock_dir)


def test_start_zero_safety():
    # find_free_range(start=0) 不应返回 0
    ports = find_free_range(count=2, start=0, end=35000)
    assert all(1 <= p <= 35000 for p in ports)

    # reserve(start=0) 在 pass_fd=True 和 pass_fd=False 下都应返回有效端口
    with Port.reserve(start=0, pass_fd=True) as (p_fd, sock):
        assert 1 <= int(p_fd) <= 65535
        assert sock.getsockname()[1] == int(p_fd)

    with Port.reserve(start=0, pass_fd=False) as p_lock:
        assert 1 <= int(p_lock) <= 65535


def test_reserve_pass_fd_collaborative_mutex():
    with Port.reserve(start=35500, end=35600, pass_fd=True, collaborative=True) as (p, _sock):
        # 同一端口在 collaborative 模式下不能被二次预留
        with pytest.raises(PortOccupiedError):
            with Port.reserve(start=int(p), end=int(p), pass_fd=False, collaborative=True):
                pass


def test_reserve_skips_lock_files_for_occupied_and_fails_fast_on_bad_host():
    from yyds_port.core.allocator import _get_lock_dir

    busy_port = find_free_port(start=35601, end=35700)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", busy_port))
    s.listen(1)
    lock_file = _get_lock_dir() / f"port_{busy_port}.lock"
    if lock_file.exists():
        lock_file.unlink()
    try:
        with Port.reserve(start=busy_port, end=busy_port + 5, collaborative=True) as reserved:
            assert int(reserved) > busy_port
            assert not lock_file.exists()
    finally:
        s.close()

    # 不可绑定的远程/TEST-NET IP 应快速报错，而非遍历 64512 个端口
    with pytest.raises(OSError):
        find_free_port(start=35700, end=35800, host="192.0.2.1")

