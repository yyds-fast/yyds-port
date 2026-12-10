"""进程安全治理、防误杀熔断与进程树终止模块。"""

from __future__ import annotations

from collections import deque
import os
import signal
import subprocess
import sys
import time
from typing import Dict, List, Optional, Set

from yyds_port.core.models import ProtectedPortError


# 默认系统保护端口白名单（SSH、DNS、DHCP、RPC、Docker 守护）
DEFAULT_PROTECTED_PORTS: Set[int] = {
    22,    # SSH
    53,    # DNS
    67,    # DHCP
    68,    # DHCP Client
    111,   # rpcbind
    2375,  # Docker Daemon
    2376,  # Docker Daemon TLS
}

# 最小安全 PID 阈值（禁止终止 <= 100 的系统关键/内核进程）
MIN_SAFE_PID: int = 100


def check_port_safety(port: int, allow_protected: bool = False) -> None:
    """检查目标端口是否处于系统保护熔断名单中。"""
    if not allow_protected and port in DEFAULT_PROTECTED_PORTS:
        raise ProtectedPortError(
            port,
            f"Port {port} is protected by safety whitelist (e.g. SSH/DNS). "
            f"Pass allow_protected=True if you really know what you are doing.",
        )


def check_pid_safety(pid: Optional[int]) -> None:
    """检查 PID 是否安全可终止。"""
    if pid is None:
        raise ValueError("Cannot kill process with null PID (permission denied or not found)")
    if pid <= MIN_SAFE_PID:
        raise ValueError(
            f"Refused to kill low-level system process (PID {pid} <= {MIN_SAFE_PID})"
        )


def _is_pid_alive_windows(pid: int) -> bool:
    """Windows 下使用 Win32 API 安全探测进程是否存活（避免 os.kill(pid, 0) 触发 CTRL_C_EVENT）。"""
    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    ERROR_ACCESS_DENIED = 5

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        # 权限不足说明进程存在但无权查询
        return err == ERROR_ACCESS_DENIED

    try:
        exit_code = wintypes.DWORD(0)
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return exit_code.value == STILL_ACTIVE
        return False
    finally:
        kernel32.CloseHandle(handle)


def _get_pid_starttime_linux(pid: int) -> Optional[int]:
    """读取 Linux /proc/[pid]/stat 中的进程启动时间戳 (starttime, 字段 22)，用于防 PID 漂移。"""
    if not sys.platform.startswith("linux") or pid <= 0:
        return None
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="replace") as f:
            line = f.readline()
        rparen = line.rfind(")")
        if rparen == -1:
            return None
        rest = line[rparen + 1 :].split()
        # stat 格式: pid (comm) state(0) ppid(1) ... starttime(19)
        if len(rest) > 19:
            return int(rest[19])
    except (OSError, PermissionError, ValueError):
        pass
    return None


def is_pid_alive(pid: int) -> bool:
    """
    检查指定 PID 进程当前是否存在且处于活跃状态。
    - 拒绝 <= 0 的特殊进程组 PID（防止误回收或信号广播）；
    - Windows 下使用 Win32 OpenProcess/GetExitCodeProcess；
    - Linux 下识别 Zombie ('Z') / Dead ('X') 状态，避免假死轮询。
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False

    if sys.platform in ("win32", "cygwin"):
        try:
            return _is_pid_alive_windows(pid)
        except Exception:
            return False

    # 1. 若为自身直接派生的子进程，先尝试非阻塞回收
    try:
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            return False
    except (ChildProcessError, OSError):
        pass

    # 2. POSIX 信号探测
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

    # 3. Linux 边缘状态排查：若已处于 Zombie 或 Dead 状态则视同已退出
    if sys.platform.startswith("linux"):
        stat_path = f"/proc/{pid}/stat"
        try:
            with open(stat_path, "r", encoding="ascii", errors="replace") as f:
                content = f.readline()
                rparen = content.rfind(")")
                if rparen != -1 and rparen + 2 < len(content):
                    state = content[rparen + 2]
                    if state in ("Z", "X"):
                        return False
        except (OSError, PermissionError):
            return False

    return True


def _read_proc_children_fast(parent_pid: int) -> Optional[List[int]]:
    """尝试从 /proc/[pid]/task/[tid]/children 读取直接子进程；若内核未开启该文件则返回 None。"""
    task_dir = f"/proc/{parent_pid}/task"
    try:
        tids = os.listdir(task_dir)
    except (OSError, PermissionError):
        return None

    children: Set[int] = set()
    read_any_children_file = False
    for tid in tids:
        children_file = f"{task_dir}/{tid}/children"
        try:
            with open(children_file, "r", encoding="ascii", errors="replace") as cf:
                read_any_children_file = True
                content = cf.read().strip()
                if content:
                    for c in content.split():
                        if c.isdigit():
                            children.add(int(c))
        except (OSError, PermissionError):
            continue

    return list(children) if read_any_children_file else None


def _build_ppid_map_linux() -> Dict[int, List[int]]:
    """单次扫描所有 /proc/[pid]/stat 构建全局 ppid -> children 映射（O(P)）。"""
    ppid_map: Dict[int, List[int]] = {}
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdigit():
                    continue
                try:
                    with open(f"/proc/{entry.name}/stat", "r", encoding="ascii", errors="replace") as sf:
                        line = sf.readline()
                    rparen = line.rfind(")")
                    if rparen != -1:
                        rest = line[rparen + 1 :].split()
                        if len(rest) >= 2:
                            ppid = int(rest[1])
                            ppid_map.setdefault(ppid, []).append(int(entry.name))
                except (OSError, PermissionError, ValueError):
                    continue
    except (OSError, PermissionError):
        pass
    return ppid_map


def get_process_children_linux(parent_pid: int) -> List[int]:
    """Linux 原生从 /proc 解析获取指定 PID 的所有直接子进程。"""
    fast_kids = _read_proc_children_fast(parent_pid)
    if fast_kids is not None:
        return fast_kids
    return _build_ppid_map_linux().get(parent_pid, [])


def _get_descendants_from_ppid_map(root_pid: int, ppid_map: Dict[int, List[int]]) -> List[int]:
    """根据 ppid 映射执行后序遍历，生成自底向上的后代 PID 列表。"""
    descendants: List[int] = []
    visited: Set[int] = {root_pid}

    def post_order(pid: int) -> None:
        for child in ppid_map.get(pid, []):
            if child not in visited:
                visited.add(child)
                post_order(child)
                descendants.append(child)

    post_order(root_pid)
    return descendants


def _get_descendants_darwin(root_pid: int) -> List[int]:
    """macOS/BSD 下通过单次 ps 快照构建进程树并获取后代 PID。"""
    ppid_map: Dict[int, List[int]] = {}
    try:
        output = subprocess.check_output(
            ["ps", "-eo", "pid=,ppid="],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=3.0,
        )
        for line in output.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                pid_val, ppid_val = int(parts[0]), int(parts[1])
                ppid_map.setdefault(ppid_val, []).append(pid_val)
    except Exception:
        return []
    return _get_descendants_from_ppid_map(root_pid, ppid_map)


def get_all_descendant_pids(root_pid: int) -> List[int]:
    """递归获取所有后代子进程（按深度自底向上的顺序排列，便于清理）。"""
    if sys.platform == "darwin":
        return _get_descendants_darwin(root_pid)
    if not sys.platform.startswith("linux"):
        return []

    to_visit = deque([root_pid])
    visited: Set[int] = {root_pid}
    tree: Dict[int, List[int]] = {}
    fallback_to_full_scan = False

    while to_visit:
        curr = to_visit.popleft()
        kids = _read_proc_children_fast(curr)
        if kids is None:
            # 仅当内核不支持 /proc/[pid]/task/[tid]/children 时才单次扫描全量 /proc
            if curr == root_pid or is_pid_alive(curr):
                fallback_to_full_scan = True
                break
            kids = []
        tree[curr] = kids
        for kid in kids:
            if kid not in visited:
                visited.add(kid)
                to_visit.append(kid)

    if fallback_to_full_scan:
        return _get_descendants_from_ppid_map(root_pid, _build_ppid_map_linux())

    descendants: List[int] = []
    seen_out: Set[int] = set()

    def post_order(pid: int) -> None:
        for child in tree.get(pid, []):
            if child not in seen_out:
                seen_out.add(child)
                post_order(child)
                descendants.append(child)

    post_order(root_pid)
    return descendants


def _is_same_process(pid: int, expected_starttime: Optional[int]) -> bool:
    """校验 PID 是否仍对应最初捕获的同一进程实例（防止内核 PID 复用误杀）。"""
    if expected_starttime is None:
        return True
    current_starttime = _get_pid_starttime_linux(pid)
    if current_starttime is None:
        return False
    return current_starttime == expected_starttime


def terminate_pid(
    pid: int,
    timeout: float = 2.0,
    force: bool = False,
    kill_tree: bool = False,
) -> bool:
    """
    跨平台、带防 PID 漂移校验与子进程树清理的终止进程函数。
    返回 True 表示目标进程及其跟踪的子树均已成功退出；False 表示超时或未能终止。
    """
    check_pid_safety(pid)

    if not is_pid_alive(pid):
        return True

    # Windows 平台处理
    if sys.platform in ("win32", "cygwin"):
        base_cmd = ["taskkill"]
        if kill_tree:
            base_cmd.append("/T")

        if not force:
            try:
                subprocess.run(
                    base_cmd + ["/PID", str(pid)],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                )
            except (subprocess.SubprocessError, OSError):
                pass

            deadline = time.monotonic() + max(timeout, 0.1)
            while time.monotonic() < deadline:
                if not is_pid_alive(pid):
                    return True
                time.sleep(0.05)

        # 强制模式或优雅超时后升级为 /F
        try:
            subprocess.run(
                base_cmd + ["/F", "/PID", str(pid)],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
        except (subprocess.SubprocessError, OSError):
            pass
        time.sleep(0.05)
        return not is_pid_alive(pid)

    # POSIX (Linux / macOS) 处理
    pids_to_kill: List[int] = []
    if kill_tree:
        for child_pid in get_all_descendant_pids(pid):
            if child_pid > MIN_SAFE_PID:
                pids_to_kill.append(child_pid)
    pids_to_kill.append(pid)

    # 采集各 PID 的初始启动时间用于防 PID 漂移校验
    starttimes: Dict[int, Optional[int]] = {
        p: _get_pid_starttime_linux(p) for p in pids_to_kill
    }

    sig_initial = signal.SIGKILL if force else signal.SIGTERM

    # 1. 发送初始信号
    active_pids: List[int] = []
    for p in pids_to_kill:
        if is_pid_alive(p) and _is_same_process(p, starttimes[p]):
            active_pids.append(p)
            try:
                os.kill(p, sig_initial)
            except (ProcessLookupError, PermissionError):
                pass

    if not active_pids:
        return True

    if force:
        time.sleep(0.05)
        return not any(is_pid_alive(p) and _is_same_process(p, starttimes[p]) for p in active_pids)

    # 2. 优雅轮询等待退出（使用 monotonic 时钟，仅持续追踪尚未退出的进程）
    deadline = time.monotonic() + max(timeout, 0.1)
    while time.monotonic() < deadline:
        active_pids = [
            p for p in active_pids if is_pid_alive(p) and _is_same_process(p, starttimes[p])
        ]
        if not active_pids:
            return True
        time.sleep(0.05)

    # 3. 超时未退出，防漂移核验后升级为 SIGKILL
    for p in active_pids:
        if is_pid_alive(p) and _is_same_process(p, starttimes[p]):
            try:
                os.kill(p, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    time.sleep(0.05)
    return not any(is_pid_alive(p) and _is_same_process(p, starttimes[p]) for p in active_pids)
