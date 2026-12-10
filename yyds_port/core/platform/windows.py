"""Windows 平台原生端口探测引擎。

优先使用纯标准库 ctypes 调用 Windows 内核 iphlpapi.dll 中的 GetExtendedTcpTable / GetExtendedUdpTable，
实现毫秒级零子进程查询（相比 netstat -ano 提速 100 倍以上）；并提供 netstat 优雅降级备选方案。
"""

from __future__ import annotations

import csv
import io
import socket
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

from yyds_port.core.models import ProcessInfo, Protocol
from yyds_port.core.platform.base import BaseScanner


class WindowsScanner(BaseScanner):
    """Windows 原生端口扫描引擎。"""

    def __init__(self) -> None:
        self._ctypes_available = False
        if sys.platform in ("win32", "cygwin"):
            try:
                import ctypes
                from ctypes import wintypes

                self._ctypes = ctypes
                self._wintypes = wintypes
                self._iphlpapi = ctypes.windll.iphlpapi
                self._kernel32 = ctypes.windll.kernel32

                # 显式声明 Win32 API 函数签名，确保 64 位指针安全
                self._iphlpapi.GetExtendedTcpTable.argtypes = [
                    ctypes.c_void_p,
                    ctypes.POINTER(wintypes.DWORD),
                    wintypes.BOOL,
                    wintypes.ULONG,
                    ctypes.c_int,
                    wintypes.ULONG,
                ]
                self._iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

                self._iphlpapi.GetExtendedUdpTable.argtypes = [
                    ctypes.c_void_p,
                    ctypes.POINTER(wintypes.DWORD),
                    wintypes.BOOL,
                    wintypes.ULONG,
                    ctypes.c_int,
                    wintypes.ULONG,
                ]
                self._iphlpapi.GetExtendedUdpTable.restype = wintypes.DWORD

                self._ctypes_available = True
            except Exception:
                self._ctypes_available = False

    def _call_extended_table(self, api_fn: object, af: int, table_class: int):
        """通用缓冲区重试调用 GetExtendedTcpTable / GetExtendedUdpTable。"""
        ctypes = self._ctypes
        wintypes = self._wintypes

        for _ in range(3):
            dw_size = wintypes.DWORD(0)
            api_fn(None, ctypes.byref(dw_size), True, af, table_class, 0)
            if dw_size.value == 0:
                return None, 0
            alloc_size = dw_size.value + 2048
            buf = ctypes.create_string_buffer(alloc_size)
            dw_size = wintypes.DWORD(alloc_size)
            ret = api_fn(buf, ctypes.byref(dw_size), True, af, table_class, 0)
            if ret == 0:
                return buf, alloc_size
        return None, 0

    def _parse_mib_table(
        self,
        api_fn: object,
        af: int,
        table_class: int,
        row_cls: type,
        extract_fn: object,
    ) -> Optional[List[Tuple[str, int, int]]]:
        """通用调用并解析 Win32 MIB_TCP*/MIB_UDP* 表；若 API 调用失败返回 None 以触发降级。"""
        ctypes = self._ctypes
        wintypes = self._wintypes

        buf, buf_len = self._call_extended_table(api_fn, af, table_class)
        if buf is None or buf_len < ctypes.sizeof(wintypes.DWORD):
            return None

        results: List[Tuple[str, int, int]] = []
        num_entries = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
        offset = ctypes.sizeof(wintypes.DWORD)
        row_size = ctypes.sizeof(row_cls)
        for i in range(num_entries):
            pos = offset + i * row_size
            if pos + row_size > buf_len:
                break
            row = row_cls.from_buffer_copy(buf, pos)
            item = extract_fn(row)  # type: ignore[operator]
            if item is not None:
                results.append(item)
        return results

    def _query_iphlpapi_tcp(self) -> Optional[List[Tuple[str, int, int]]]:
        """
        通过 ctypes 调用 iphlpapi.dll!GetExtendedTcpTable (同时支持 IPv4 与 IPv6)。
        返回: [(listen_addr, port, pid)]；若 API 不可用或调用失败返回 None。
        """
        if not self._ctypes_available:
            return None

        ctypes = self._ctypes
        wintypes = self._wintypes
        TCP_TABLE_OWNER_PID_ALL = 5
        TCP_STATE_LISTEN = 2

        class MIB_TCPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwState", wintypes.DWORD),
                ("dwLocalAddr", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("dwRemoteAddr", wintypes.DWORD),
                ("dwRemotePort", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("ucLocalAddr", ctypes.c_ubyte * 16),
                ("dwLocalScopeId", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("ucRemoteAddr", ctypes.c_ubyte * 16),
                ("dwRemoteScopeId", wintypes.DWORD),
                ("dwRemotePort", wintypes.DWORD),
                ("dwState", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        def extract_v4(row: MIB_TCPROW_OWNER_PID) -> Optional[Tuple[str, int, int]]:
            if row.dwState != TCP_STATE_LISTEN:
                return None
            port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            ip_str = socket.inet_ntoa(row.dwLocalAddr.to_bytes(4, byteorder="little"))
            return (f"{ip_str}:{port}", port, row.dwOwningPid)

        def extract_v6(row: MIB_TCP6ROW_OWNER_PID) -> Optional[Tuple[str, int, int]]:
            if row.dwState != TCP_STATE_LISTEN:
                return None
            port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            ip_str = socket.inet_ntop(socket.AF_INET6, bytes(row.ucLocalAddr))
            return (f"[{ip_str}]:{port}", port, row.dwOwningPid)

        try:
            v4 = self._parse_mib_table(
                self._iphlpapi.GetExtendedTcpTable,
                socket.AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                MIB_TCPROW_OWNER_PID,
                extract_v4,
            )
            v6 = self._parse_mib_table(
                self._iphlpapi.GetExtendedTcpTable,
                socket.AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                MIB_TCP6ROW_OWNER_PID,
                extract_v6,
            )
            if v4 is None and v6 is None:
                return None
            return (v4 or []) + (v6 or [])
        except Exception:
            return None

    def _query_iphlpapi_udp(self) -> Optional[List[Tuple[str, int, int]]]:
        """
        通过 ctypes 调用 iphlpapi.dll!GetExtendedUdpTable (同时支持 IPv4 与 IPv6)。
        返回: [(listen_addr, port, pid)]；若 API 不可用或调用失败返回 None。
        """
        if not self._ctypes_available:
            return None

        ctypes = self._ctypes
        wintypes = self._wintypes
        UDP_TABLE_OWNER_PID = 1

        class MIB_UDPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwLocalAddr", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        class MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("ucLocalAddr", ctypes.c_ubyte * 16),
                ("dwLocalScopeId", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        def extract_v4(row: MIB_UDPROW_OWNER_PID) -> Tuple[str, int, int]:
            port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            ip_str = socket.inet_ntoa(row.dwLocalAddr.to_bytes(4, byteorder="little"))
            return (f"{ip_str}:{port}", port, row.dwOwningPid)

        def extract_v6(row: MIB_UDP6ROW_OWNER_PID) -> Tuple[str, int, int]:
            port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            ip_str = socket.inet_ntop(socket.AF_INET6, bytes(row.ucLocalAddr))
            return (f"[{ip_str}]:{port}", port, row.dwOwningPid)

        try:
            v4 = self._parse_mib_table(
                self._iphlpapi.GetExtendedUdpTable,
                socket.AF_INET,
                UDP_TABLE_OWNER_PID,
                MIB_UDPROW_OWNER_PID,
                extract_v4,
            )
            v6 = self._parse_mib_table(
                self._iphlpapi.GetExtendedUdpTable,
                socket.AF_INET6,
                UDP_TABLE_OWNER_PID,
                MIB_UDP6ROW_OWNER_PID,
                extract_v6,
            )
            if v4 is None and v6 is None:
                return None
            return (v4 or []) + (v6 or [])
        except Exception:
            return None

    def _get_all_process_names_win32(self) -> Dict[int, str]:
        """使用 CreateToolhelp32Snapshot 单次无子进程快照获取所有 PID -> 进程名映射 (<1ms)。"""
        names: Dict[int, str] = {0: "System Idle Process", 4: "System"}
        if not self._ctypes_available:
            return names

        ctypes = self._ctypes
        wintypes = self._wintypes
        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        try:
            self._kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            self._kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            self._kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            self._kernel32.Process32FirstW.restype = wintypes.BOOL
            self._kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            self._kernel32.Process32NextW.restype = wintypes.BOOL
            self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            self._kernel32.CloseHandle.restype = wintypes.BOOL

            snap = self._kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snap == INVALID_HANDLE_VALUE or not snap:
                return names

            try:
                entry = PROCESSENTRY32W()
                entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
                if self._kernel32.Process32FirstW(snap, ctypes.byref(entry)):
                    while True:
                        names[entry.th32ProcessID] = entry.szExeFile
                        if not self._kernel32.Process32NextW(snap, ctypes.byref(entry)):
                            break
            finally:
                self._kernel32.CloseHandle(snap)
        except Exception:
            pass

        return names

    def _get_process_name_by_pid(
        self,
        pid: int,
        snapshot_cache: Optional[Dict[int, str]] = None,
    ) -> str:
        """获取 Windows 进程名称（优先从 Win32 快照读取，降级 tasklist）。"""
        if pid <= 0:
            return "System"
        if snapshot_cache is not None and pid in snapshot_cache:
            return snapshot_cache[pid]

        if self._ctypes_available:
            snap = self._get_all_process_names_win32()
            if pid in snap:
                return snap[pid]

        try:
            cmd = ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"]
            output = subprocess.check_output(
                cmd,
                text=True,
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
            for row in csv.reader(io.StringIO(output)):
                if row and not row[0].startswith("INFO:"):
                    return row[0].strip()
        except Exception:
            pass
        return ""

    def _fallback_netstat(
        self,
        target_port: Optional[int] = None,
        proto: Optional[Protocol] = None,
    ) -> List[Tuple[str, int, int, Protocol]]:
        """降级方案：执行 netstat -ano（支持 TCP 与 UDP）。"""
        results: List[Tuple[str, int, int, Protocol]] = []
        try:
            cmd = ["netstat", "-ano"]
            output = subprocess.check_output(
                cmd,
                text=True,
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
            for line in output.splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 4:
                    continue

                p_tag = parts[0].upper()
                if p_tag == "TCP":
                    if proto == Protocol.UDP or len(parts) < 5:
                        continue
                    local_addr, state, pid_str = parts[1], parts[3], parts[4]
                    if state != "LISTENING":
                        continue
                    sock_proto = Protocol.TCP
                elif p_tag == "UDP":
                    if proto == Protocol.TCP:
                        continue
                    local_addr, pid_str = parts[1], parts[-1]
                    sock_proto = Protocol.UDP
                else:
                    continue

                if ":" not in local_addr:
                    continue
                port_str = local_addr.rsplit(":", 1)[1]
                try:
                    port = int(port_str)
                    pid = int(pid_str)
                except ValueError:
                    continue

                if target_port is not None and port != target_port:
                    continue

                results.append((local_addr, port, pid, sock_proto))
        except Exception:
            pass
        return results

    def find_occupant(self, port: int, proto: Protocol = Protocol.TCP) -> Optional[ProcessInfo]:
        """查找占用端口的 Windows 进程。"""
        occupants = self.find_all_occupants(port, proto=proto)
        return occupants[0] if occupants else None

    def find_all_occupants(self, port: int, proto: Protocol = Protocol.TCP) -> List[ProcessInfo]:
        """查找指定端口的全部监听进程。"""
        matches: List[Tuple[str, int, int, Protocol]] = []
        used_fallback = False

        if self._ctypes_available:
            raw = self._query_iphlpapi_tcp() if proto == Protocol.TCP else self._query_iphlpapi_udp()
            if raw is None:
                matches = self._fallback_netstat(target_port=port, proto=proto)
                used_fallback = True
            else:
                matches = [(addr, p, pid, proto) for addr, p, pid in raw if p == port]
        else:
            matches = self._fallback_netstat(target_port=port, proto=proto)
            used_fallback = True

        if not matches:
            return []

        snap_cache = self._get_all_process_names_win32() if self._ctypes_available else {}
        results: List[ProcessInfo] = []
        for addr, _, pid, sock_proto in matches:
            if self._ctypes_available and not used_fallback:
                proc_name = snap_cache.get(pid, "")
            else:
                if pid not in snap_cache:
                    snap_cache[pid] = self._get_process_name_by_pid(pid, snapshot_cache=snap_cache)
                proc_name = snap_cache[pid]
            results.append(
                ProcessInfo(
                    pid=pid,
                    name=proc_name,
                    cmdline=[proc_name] if proc_name else [],
                    listen_address=addr,
                    proto=sock_proto,
                    permission_denied=False,
                )
            )
        return results

    def list_all_occupants(
        self, proto: Optional[Protocol] = None
    ) -> List[Tuple[int, ProcessInfo]]:
        """全量列出 Windows 当前监听端口（支持 IPv4/IPv6 与 TCP/UDP）。"""
        matches: List[Tuple[str, int, int, Protocol]] = []
        used_fallback = False

        if self._ctypes_available:
            tcp_failed = False
            udp_failed = False
            if proto is None or proto == Protocol.TCP:
                tcp_raw = self._query_iphlpapi_tcp()
                if tcp_raw is None:
                    tcp_failed = True
                else:
                    matches.extend((addr, p, pid, Protocol.TCP) for addr, p, pid in tcp_raw)
            if proto is None or proto == Protocol.UDP:
                udp_raw = self._query_iphlpapi_udp()
                if udp_raw is None:
                    udp_failed = True
                else:
                    matches.extend((addr, p, pid, Protocol.UDP) for addr, p, pid in udp_raw)

            if tcp_failed or udp_failed:
                fallback_proto = (
                    Protocol.TCP
                    if (tcp_failed and not udp_failed)
                    else (Protocol.UDP if (udp_failed and not tcp_failed) else proto)
                )
                matches.extend(self._fallback_netstat(target_port=None, proto=fallback_proto))
                used_fallback = True
        else:
            matches = self._fallback_netstat(target_port=None, proto=proto)
            used_fallback = True

        snap_cache = self._get_all_process_names_win32() if self._ctypes_available else {}
        results: List[Tuple[int, ProcessInfo]] = []

        for addr, port_num, pid, sock_proto in matches:
            if self._ctypes_available and not used_fallback:
                proc_name = snap_cache.get(pid, "")
            else:
                if pid not in snap_cache:
                    snap_cache[pid] = self._get_process_name_by_pid(pid, snapshot_cache=snap_cache)
                proc_name = snap_cache[pid]

            info = ProcessInfo(
                pid=pid,
                name=proc_name,
                cmdline=[proc_name] if proc_name else [],
                listen_address=addr,
                proto=sock_proto,
                permission_denied=False,
            )
            results.append((port_num, info))

        results.sort(key=lambda item: (item[0], item[1].proto.value))
        return results
