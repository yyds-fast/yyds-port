"""macOS (Darwin) 原生端口探测引擎。

使用 lsof -F (机器快速格式) 解析占用进程与监听地址，相比无格式 lsof 提速数倍。
"""

from __future__ import annotations

import shutil
import subprocess
from typing import List, Optional, Tuple

from yyds_port.core.models import ProcessInfo, Protocol
from yyds_port.core.platform.base import BaseScanner


class DarwinScanner(BaseScanner):
    """macOS 优化端口探测引擎。"""

    def __init__(self) -> None:
        self.lsof_bin = shutil.which("lsof")

    def _run_lsof_fast(
        self,
        port: Optional[int] = None,
        proto: Protocol = Protocol.TCP,
    ) -> List[Tuple[int, ProcessInfo]]:
        """执行 lsof -F pcn 解析监听端口与进程。"""
        if not self.lsof_bin:
            return []

        if proto == Protocol.TCP:
            cmd = [self.lsof_bin, "-nP", "-sTCP:LISTEN"]
            cmd.append(f"-iTCP:{port}" if port is not None else "-iTCP")
        else:
            cmd = [self.lsof_bin, "-nP"]
            cmd.append(f"-iUDP:{port}" if port is not None else "-iUDP")
        cmd.append("-Fpcn")

        results: List[Tuple[int, ProcessInfo]] = []
        try:
            output = subprocess.check_output(
                cmd,
                text=True,
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
            current_pid: Optional[int] = None
            current_cmd: str = ""

            for line in output.splitlines():
                if not line:
                    continue
                tag, val = line[0], line[1:]
                if tag == "p":
                    try:
                        current_pid = int(val)
                    except ValueError:
                        current_pid = None
                    current_cmd = ""
                elif tag == "c":
                    current_cmd = val
                elif tag == "n":
                    # 对于 UDP，跳过已连接的出向 socket（含 "->" 的远端对端地址）
                    if proto == Protocol.UDP and "->" in val:
                        continue
                    local_part = val

                    if ":" not in local_part:
                        continue
                    port_str = local_part.rsplit(":", 1)[1]
                    try:
                        port_num = int(port_str)
                    except ValueError:
                        continue

                    if port is not None and port_num != port:
                        continue

                    info = ProcessInfo(
                        pid=current_pid,
                        name=current_cmd,
                        cmdline=[current_cmd] if current_cmd else [],
                        listen_address=local_part,
                        proto=proto,
                        permission_denied=False,
                    )
                    results.append((port_num, info))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            pass

        return results

    def find_occupant(self, port: int, proto: Protocol = Protocol.TCP) -> Optional[ProcessInfo]:
        """查找指定端口在 macOS 下的占用进程。"""
        items = self._run_lsof_fast(port=port, proto=proto)
        return items[0][1] if items else None

    def find_all_occupants(self, port: int, proto: Protocol = Protocol.TCP) -> List[ProcessInfo]:
        """查找指定端口的全部监听进程。"""
        return [info for _, info in self._run_lsof_fast(port=port, proto=proto)]

    def list_all_occupants(
        self, proto: Optional[Protocol] = None
    ) -> List[Tuple[int, ProcessInfo]]:
        """全量列出 macOS 当前正在监听的端口（支持 TCP / UDP）。"""
        protos = [proto] if proto is not None else [Protocol.TCP, Protocol.UDP]
        items: List[Tuple[int, ProcessInfo]] = []
        for p in protos:
            items.extend(self._run_lsof_fast(port=None, proto=p))
        items.sort(key=lambda x: (x[0], x[1].proto.value))
        return items
