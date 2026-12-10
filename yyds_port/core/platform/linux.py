"""Linux 原生 /proc 虚拟文件系统解析引擎（零第三方依赖，Docker/容器极致优化版）。"""

from __future__ import annotations

import os
import pwd
import socket
import struct
from typing import Dict, List, Optional, Tuple, Union

from yyds_port.core.models import ProcessInfo, Protocol
from yyds_port.core.platform.base import BaseScanner


def _parse_hex_ipv4(hex_str: str) -> str:
    """解析 /proc/net/tcp 中的宿主机字节序 32-bit 十六进制 IPv4。"""
    try:
        raw_int = int(hex_str, 16)
        ip_bytes = struct.pack("=I", raw_int)
        return socket.inet_ntoa(ip_bytes)
    except Exception:
        return "0.0.0.0"


def _parse_hex_ipv6(hex_str: str) -> str:
    """解析 /proc/net/tcp6 中的宿主机字节序 128-bit 十六进制 IPv6（支持双栈 ::ffff:x.x.x.x 解析）。"""
    try:
        raw_bytes = bytes.fromhex(hex_str)
        # Linux 内核以 4 个宿主机字节序 uint32 打印每个 32-bit 段
        dwords = struct.unpack("=4I", raw_bytes)
        packed = struct.pack(">4I", *dwords)
        return socket.inet_ntop(socket.AF_INET6, packed)
    except Exception:
        return "::"


def _resolve_username(uid: int, cache: Optional[Dict[int, str]] = None) -> str:
    """带缓存的 UID -> 用户名解析，避免大批量端口扫描时重复触发 nsswitch/LDAP 查询。"""
    if cache is not None and uid in cache:
        return cache[uid]
    try:
        name = pwd.getpwuid(uid).pw_name
    except Exception:
        name = str(uid)
    if cache is not None:
        cache[uid] = name
    return name


class LinuxScanner(BaseScanner):
    """基于 Linux /proc 虚拟文件系统的极速原生端口扫描器（深度性能优化版）。"""

    PROC_ROOT = "/proc"

    def _get_net_files(self, proto: Protocol) -> List[Tuple[str, str]]:
        """获取目标协议对应的 /proc/net 虚拟文件路径及协议版本标签。"""
        files = []
        net_root = f"{self.PROC_ROOT}/net"
        if proto == Protocol.TCP:
            files.append((f"{net_root}/tcp", "tcp"))
            files.append((f"{net_root}/tcp6", "tcp6"))
        elif proto == Protocol.UDP:
            files.append((f"{net_root}/udp", "udp"))
            files.append((f"{net_root}/udp6", "udp6"))
        return [(path, tag) for path, tag in files if os.path.exists(path)]

    def _parse_sockets(
        self,
        filepath: str,
        tag: str,
        target_port: Optional[int] = None,
        proto: Protocol = Protocol.TCP,
    ) -> List[Tuple[str, int, int, int]]:
        """
        从 /proc/net/{tcp,tcp6,udp,udp6} 中提取处于监听/本地绑定状态的 socket 记录。
        通过 Hex 预过滤大幅削减每行 split 开销。
        返回列表: [(listen_address, port, inode, uid)]
        """
        results: List[Tuple[str, int, int, int]] = []
        is_ipv6 = "6" in tag

        # 快速剪枝优化：预先计算目标端口的大写十六进制子串（如 :1F40）
        target_hex = (
            f":{target_port:04X}" if target_port is not None and 0 <= target_port <= 65535 else None
        )

        try:
            with open(filepath, "r", encoding="ascii", errors="replace") as f:
                header = f.readline()  # 跳过第一行表头
                if not header:
                    return results

                for line in f:
                    # 性能核心：若指定了 target_port，C 级单次子串检查快速跳过无关连接行
                    if target_hex is not None and target_hex not in line:
                        continue

                    parts = line.strip().split()
                    if len(parts) < 10:
                        continue

                    local_addr = parts[1]
                    st = parts[3]
                    uid_str = parts[7]
                    inode_str = parts[9]

                    # 状态过滤:
                    # 对于 TCP, 0A 代表 TCP_LISTEN (仅匹配监听端口，忽略已建立连接客户端)
                    # 对于 UDP, 07 代表无连接本地绑定监听状态 (过滤 st=01 等已 connect 的出向客户端 socket)
                    if proto == Protocol.TCP and st != "0A":
                        continue
                    if proto == Protocol.UDP and st != "07":
                        continue

                    if ":" not in local_addr:
                        continue

                    ip_hex, port_hex = local_addr.split(":", 1)
                    try:
                        port = int(port_hex, 16)
                    except ValueError:
                        continue

                    if target_port is not None and port != target_port:
                        continue

                    try:
                        inode = int(inode_str)
                        uid = int(uid_str)
                    except ValueError:
                        continue

                    # 解析 IP 文本
                    if is_ipv6:
                        ip_str = _parse_hex_ipv6(ip_hex)
                        listen_addr = f"[{ip_str}]:{port}"
                    else:
                        ip_str = _parse_hex_ipv4(ip_hex)
                        listen_addr = f"{ip_str}:{port}"

                    results.append((listen_addr, port, inode, uid))
        except (OSError, PermissionError):
            pass

        return results

    def _read_process_meta(
        self,
        pid: int,
        uid_cache: Optional[Dict[int, str]] = None,
    ) -> Dict[str, Optional[Union[str, List[str]]]]:
        """读取指定 PID 的详细信息（使用轻量原生字符串路径，避免多余 stat 开销）。"""
        data: Dict[str, Optional[Union[str, List[str]]]] = {
            "name": "",
            "cmdline": [],
            "user": None,
            "cwd": None,
        }

        pid_base = f"{self.PROC_ROOT}/{pid}"

        # 1. 读取 comm
        try:
            with open(f"{pid_base}/comm", "r", encoding="utf-8", errors="replace") as cf:
                data["name"] = cf.read().strip()
        except (OSError, PermissionError):
            pass

        # 2. 读取 cmdline
        try:
            with open(f"{pid_base}/cmdline", "rb") as cmdf:
                raw_cmd = cmdf.read()
                args = [a.decode("utf-8", errors="replace") for a in raw_cmd.split(b"\x00") if a]
                data["cmdline"] = args
                if not data["name"] and args:
                    data["name"] = os.path.basename(args[0])
        except (OSError, PermissionError):
            pass

        # 3. 读取工作目录 cwd
        try:
            data["cwd"] = os.readlink(f"{pid_base}/cwd")
        except (OSError, PermissionError):
            pass

        # 4. 获取运行用户 (从 status 提取 Uid)
        try:
            with open(f"{pid_base}/status", "r", encoding="utf-8", errors="replace") as sf:
                for sline in sf:
                    if sline.startswith("Uid:"):
                        parts = sline.split()
                        if len(parts) >= 2:
                            ruid = int(parts[1])
                            data["user"] = _resolve_username(ruid, uid_cache)
                        break
        except (OSError, PermissionError, ValueError):
            pass

        return data

    def _find_pid_by_inode(self, target_inode: int) -> Tuple[Optional[int], bool]:
        """
        在 /proc/[pid]/fd 中快速检索指向目标 socket 的 PID。
        按 PID 升序搜索，确保与多 worker 场景的 master 进程归属一致。
        返回: (matched_pid, has_permission_denied)
        """
        if target_inode <= 0:
            return None, False

        exact_target = f"socket:[{target_inode}]"
        has_perm_denied = False

        try:
            with os.scandir(self.PROC_ROOT) as proc_entries:
                pids = sorted(
                    int(entry.name)
                    for entry in proc_entries
                    if entry.name.isdigit() and entry.is_dir()
                )
        except (OSError, PermissionError):
            return None, True

        for pid_int in pids:
            fd_dir = f"{self.PROC_ROOT}/{pid_int}/fd"
            try:
                with os.scandir(fd_dir) as entries:
                    for entry in entries:
                        try:
                            if os.readlink(entry.path) == exact_target:
                                return pid_int, False
                        except (OSError, PermissionError):
                            continue
            except PermissionError:
                has_perm_denied = True
            except OSError:
                continue

        return None, has_perm_denied

    def _build_inode_to_pid_map(self) -> Tuple[Dict[int, int], bool]:
        """
        单次全量遍历 /proc/[pid]/fd 构建 inode -> pid 的倒排索引。
        全量端口看板扫描从 O(P * F) 降为 O(N)；当多进程共享同一 socket 时保留最小 PID（master）。
        """
        inode_map: Dict[int, int] = {}
        has_perm_denied = False

        try:
            with os.scandir(self.PROC_ROOT) as proc_entries:
                pids = sorted(
                    int(entry.name)
                    for entry in proc_entries
                    if entry.name.isdigit() and entry.is_dir()
                )
        except (OSError, PermissionError):
            return inode_map, True

        for pid_int in pids:
            fd_dir = f"{self.PROC_ROOT}/{pid_int}/fd"
            try:
                with os.scandir(fd_dir) as entries:
                    for entry in entries:
                        try:
                            link = os.readlink(entry.path)
                            if link.startswith("socket:[") and link.endswith("]"):
                                inode_val = int(link[8:-1])
                                if inode_val > 0 and inode_val not in inode_map:
                                    inode_map[inode_val] = pid_int
                        except (OSError, PermissionError, ValueError):
                            continue
            except PermissionError:
                has_perm_denied = True
            except OSError:
                continue

        return inode_map, has_perm_denied

    def _build_process_info(
        self,
        listen_addr: str,
        inode: int,
        uid: int,
        proto: Protocol,
        pid: Optional[int],
        perm_denied: bool,
        uid_cache: Dict[int, str],
        pid_meta_cache: Optional[Dict[int, Dict[str, Optional[Union[str, List[str]]]]]] = None,
    ) -> ProcessInfo:
        """构建 ProcessInfo 实体。"""
        username = _resolve_username(uid, uid_cache)
        if pid is not None:
            if pid_meta_cache is not None:
                if pid not in pid_meta_cache:
                    pid_meta_cache[pid] = self._read_process_meta(pid, uid_cache=uid_cache)
                meta = pid_meta_cache[pid]
            else:
                meta = self._read_process_meta(pid, uid_cache=uid_cache)
            return ProcessInfo(
                pid=pid,
                name=str(meta.get("name") or ""),
                cmdline=list(meta.get("cmdline") or []),
                listen_address=listen_addr,
                proto=proto,
                user=str(meta.get("user") or username or ""),
                cwd=str(meta.get("cwd") or "") if meta.get("cwd") else None,
                inode=inode,
                permission_denied=False,
            )

        return ProcessInfo(
            pid=None,
            name="<privileged/system>",
            cmdline=[],
            listen_address=listen_addr,
            proto=proto,
            user=username,
            cwd=None,
            inode=inode,
            permission_denied=perm_denied,
        )

    def find_occupant(self, port: int, proto: Protocol = Protocol.TCP) -> Optional[ProcessInfo]:
        """查找指定端口的占用进程详情（优先返回可解析 PID 的占用记录）。"""
        occupants = self.find_all_occupants(port, proto=proto)
        if not occupants:
            return None
        for occ in occupants:
            if occ.pid is not None:
                return occ
        return occupants[0]

    def find_all_occupants(self, port: int, proto: Protocol = Protocol.TCP) -> List[ProcessInfo]:
        """查找指定端口的全部监听 socket 及占用进程（支持 IPv4/IPv6 双栈与 SO_REUSEPORT）。"""
        net_files = self._get_net_files(proto)
        sockets: List[Tuple[str, int, int, int]] = []

        for filepath, tag in net_files:
            sockets.extend(self._parse_sockets(filepath, tag, target_port=port, proto=proto))

        if not sockets:
            return []

        uid_cache: Dict[int, str] = {}
        # 单 socket 快速路径：直接定点扫描 /proc 查找该 inode
        if len(sockets) == 1:
            listen_addr, _, inode, uid = sockets[0]
            pid, perm_denied = self._find_pid_by_inode(inode)
            return [
                self._build_process_info(
                    listen_addr=listen_addr,
                    inode=inode,
                    uid=uid,
                    proto=proto,
                    pid=pid,
                    perm_denied=perm_denied,
                    uid_cache=uid_cache,
                )
            ]

        # 多 socket 场景仅扫描一次 /proc/*/fd
        inode_map, default_perm_denied = self._build_inode_to_pid_map()
        pid_meta_cache: Dict[int, Dict[str, Optional[Union[str, List[str]]]]] = {}
        results: List[ProcessInfo] = []
        for listen_addr, _, inode, uid in sockets:
            pid = inode_map.get(inode) if inode > 0 else None
            results.append(
                self._build_process_info(
                    listen_addr=listen_addr,
                    inode=inode,
                    uid=uid,
                    proto=proto,
                    pid=pid,
                    perm_denied=default_perm_denied if pid is None else False,
                    uid_cache=uid_cache,
                    pid_meta_cache=pid_meta_cache,
                )
            )
        return results

    def list_all_occupants(
        self, proto: Optional[Protocol] = None
    ) -> List[Tuple[int, ProcessInfo]]:
        """全量扫描当前正在监听的所有端口及其占用进程。"""
        protos_to_check = [proto] if proto is not None else [Protocol.TCP, Protocol.UDP]
        all_sockets: List[Tuple[str, int, int, int, Protocol]] = []

        for p in protos_to_check:
            for filepath, tag in self._get_net_files(p):
                s_list = self._parse_sockets(filepath, tag, target_port=None, proto=p)
                for addr, port_num, inode, uid in s_list:
                    all_sockets.append((addr, port_num, inode, uid, p))

        if not all_sockets:
            return []

        inode_map, default_perm_denied = self._build_inode_to_pid_map()
        uid_cache: Dict[int, str] = {}
        pid_meta_cache: Dict[int, Dict[str, Optional[Union[str, List[str]]]]] = {}

        results: List[Tuple[int, ProcessInfo]] = []
        for addr, port_num, inode, uid, p in all_sockets:
            pid = inode_map.get(inode) if inode > 0 else None
            info = self._build_process_info(
                listen_addr=addr,
                inode=inode,
                uid=uid,
                proto=p,
                pid=pid,
                perm_denied=default_perm_denied if pid is None else False,
                uid_cache=uid_cache,
                pid_meta_cache=pid_meta_cache,
            )
            results.append((port_num, info))

        results.sort(key=lambda item: (item[0], item[1].proto.value))
        return results
