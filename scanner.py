import os
import sys
import time
import socket
import ssl
import ipaddress
import logging
import asyncio
import struct
import ctypes
import concurrent.futures
from datetime import datetime
from typing import Dict, List, Set, Any, Optional

def get_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))

# Setup file logger
LOG_FILE = os.path.join(get_base_dir(), "scanner.log")
logger = logging.getLogger("CyberPortScanner")
logger.setLevel(logging.DEBUG)

# Ensure handler is attached once
if not logger.handlers:
    try:
        fh = logging.FileHandler(LOG_FILE, encoding="utf-8", mode="a")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
        logger.addHandler(fh)
    except Exception as e:
        if sys.stderr:
            print(f"Failed to initialize file logger: {e}", file=sys.stderr)

# Well-known ports and services (TCP & UDP)
COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    443: "HTTPS",
    445: "SMB / Active Directory",
    500: "IPsec / IKE",
    514: "Syslog",
    520: "RIP",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1433: "MS-SQL",
    1434: "MS-SQL-Monitor",
    1521: "Oracle DB",
    1812: "RADIUS-Auth",
    1813: "RADIUS-Acct",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy / Tomcat",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt / Jupyter",
    9000: "SonarQube / PHP-FPM",
    9090: "Prometheus / Web",
    9092: "Kafka",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    51820: "WireGuard"
}

TOP_20_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 6379, 8080, 8443]

TOP_100_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139, 143, 161, 162,
    179, 389, 443, 445, 500, 514, 515, 520, 587, 636, 873, 902, 990, 993, 995, 1025, 1080, 1194,
    1433, 1434, 1521, 1723, 1883, 2049, 2082, 2083, 2086, 2087, 2181, 2222, 3000, 3128, 3306, 3389,
    4369, 5000, 5060, 5432, 5672, 5900, 5984, 6000, 6379, 6443, 7001, 7077, 8000, 8008, 8080, 8081,
    8088, 8090, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9418, 9999, 10000,
    11211, 15672, 27017, 27018, 28017, 50000, 50070
]

WEB_PORTS = [80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090]
DB_PORTS = [1433, 1521, 3306, 5432, 6379, 9042, 9200, 9300, 11211, 27017]
ADMIN_PORTS = [21, 22, 23, 135, 445, 3389, 5900]
UDP_COMMON_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 500, 514, 1194, 51820]

# Predefined Scan Profiles
SCAN_PROFILES = {
    "turbo": {
        "name": "초고속 (Turbo)",
        "concurrency": 400,
        "timeout": 0.25,
        "host_discovery": True,
        "grab_banner": False,
        "desc": "버전 수집을 생략하고 포트 개방 여부만 번개처럼 탐지합니다. (최대 속도)"
    },
    "fast": {
        "name": "고속 (Fast)",
        "concurrency": 250,
        "timeout": 0.5,
        "host_discovery": True,
        "grab_banner": True,
        "desc": "속도와 정밀도의 최적 균형을 제공하는 표준 권장 모드입니다."
    },
    "normal": {
        "name": "기본 (Normal)",
        "concurrency": 100,
        "timeout": 0.8,
        "host_discovery": True,
        "grab_banner": True,
        "desc": "상세 배너 수집과 역방향 DNS 조회를 포함한 표준 점검입니다."
    },
    "deep": {
        "name": "정밀 (Deep)",
        "concurrency": 40,
        "timeout": 2.0,
        "host_discovery": True,
        "grab_banner": True,
        "desc": "네트워크 부하를 최소화하며 심층 서비스 배너 및 SSL 분석을 수행합니다."
    },
    "custom": {
        "name": "사용자 지정 (Custom)",
        "concurrency": 200,
        "timeout": 0.8,
        "host_discovery": True,
        "grab_banner": True,
        "desc": "동시성 및 타임아웃을 사용자가 수동으로 설정합니다."
    }
}

# Scan Techniques
SCAN_TECHNIQUES = {
    "connect": {
        "name": "TCP Connect (표준)",
        "desc": "OS 표준 3-Way Handshake를 이용한 가장 신뢰도 높은 스캔 방식 (권한 불필요)"
    },
    "syn": {
        "name": "TCP SYN (스텔스 반개방)",
        "desc": "SYN 패킷을 통한 반개방 스캔 (로그 최소화, 환경에 따라 Connect로 자동 호환)"
    },
    "udp": {
        "name": "UDP Service Probe (UDP 서비스)",
        "desc": "DNS, SNMP, NTP, NetBIOS 등 주요 UDP 서비스 전용 프로브 전송"
    },
    "both": {
        "name": "TCP + UDP (통합 점검)",
        "desc": "선택된 포트에 대해 TCP 연결 및 UDP 서비스 프로브를 동시 수행"
    },
    "xmas": {
        "name": "TCP XMAS / FIN (방화벽 진단)",
        "desc": "RFC 793 비정상 플래그 조합을 통한 방화벽 필터링 및 침입차단 규칙 점검"
    }
}

# Realistic binary probes for UDP services
UDP_PROBES = {
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03", # DNS Version query
    123: b"\x1b" + 47 * b"\0", # NTP v3 client request
    161: b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00", # SNMP sysDescr Get
    137: b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00!\x00\x01", # NetBIOS node status
    69: b"\x00\x01rfc1350.txt\x00octet\x00", # TFTP read request
    500: b"\x00" * 16 + b"\x01\x10\x02\x00\x00\x00\x00\x00\x00\x00\x00\x28", # IKE ISAKMP
    514: b"<14>CyberPort Test Probe" # Syslog test
}

def parse_target_ranges(input_text: str) -> Dict[str, List[str]]:
    """
    Parses comma-separated or newline-separated CIDRs and IP addresses.
    Returns a dict mapping clean subnet name -> list of host IP strings.
    """
    raw_lines = [line.strip() for line in input_text.replace(",", "\n").splitlines() if line.strip()]
    subnet_map: Dict[str, List[str]] = {}

    for raw in raw_lines:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            cidr_name = str(net)
            
            if net.num_addresses > 1:
                if net.prefixlen <= 30:
                    hosts = [str(ip) for ip in net.hosts()]
                else:
                    hosts = [str(ip) for ip in net]
            else:
                hosts = [str(net.network_address)]

            if cidr_name not in subnet_map:
                subnet_map[cidr_name] = []
            
            current_set = set(subnet_map[cidr_name])
            for h in hosts:
                if h not in current_set:
                    subnet_map[cidr_name].append(h)
                    current_set.add(h)
        except ValueError as e:
            logger.warning(f"잘못된 CIDR 또는 IP 입력 무시: '{raw}' ({e})")
            continue

    return subnet_map

def parse_ports(port_input) -> List[int]:
    """
    Parses port expressions or list of integers.
    """
    if isinstance(port_input, (list, set, tuple)):
        return sorted(list({int(p) for p in port_input if 1 <= int(p) <= 65535}))

    port_input = str(port_input).strip().lower()
    if port_input == 'top20':
        return sorted(TOP_20_PORTS)
    elif port_input == 'top100':
        return sorted(TOP_100_PORTS)
    elif port_input == 'web':
        return sorted(WEB_PORTS)
    elif port_input == 'db':
        return sorted(DB_PORTS)
    elif port_input == 'admin':
        return sorted(ADMIN_PORTS)

    ports: Set[int] = set()
    tokens = [t.strip() for t in port_input.replace("\n", ",").split(",") if t.strip()]
    
    for t in tokens:
        if "-" in t:
            parts = t.split("-")
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                start, end = int(parts[0]), int(parts[1])
                start = max(1, min(start, 65535))
                end = max(1, min(end, 65535))
                if start > end:
                    start, end = end, start
                for p in range(start, end + 1):
                    ports.add(p)
        elif t.isdigit():
            p = int(t)
            if 1 <= p <= 65535:
                ports.add(p)

    return sorted(list(ports)) if ports else sorted(TOP_20_PORTS)

def identify_verified_service(port: int, protocol: str, banner: str) -> str:
    """
    Identify service strictly from verified banner/probe response.
    Returns empty string ("") if no banner/response was received or if it does not
    match a known protocol signature (never blindly guesses from port number alone).
    """
    if not banner or not banner.strip():
        return ""

    b_low = banner.lower()
    proto = protocol.upper()

    # Verified UDP service probe responses
    if proto == "UDP":
        if "dns service responded" in b_low:
            return "DNS"
        if "ntp time server responded" in b_low:
            return "NTP"
        if "snmp agent responded" in b_low:
            return "SNMP"
        if "netbios name service responded" in b_low:
            return "NetBIOS-NS"
        if "tftp service responded" in b_low:
            return "TFTP"
        if "ipsec / ike" in b_low:
            return "IPsec/IKE"
        if "syslog service responded" in b_low:
            return "Syslog"
        return ""

    # Verified TCP banner signatures
    if banner.startswith("SSH-"):
        return "SSH"
    if banner.startswith("[SSL]"):
        return "HTTPS" if ("http/" in b_low or "server:" in b_low) else "TLS/SSL"
    if b_low.startswith("http/") or b_low.startswith("server:"):
        return "HTTP"
    if "ftp" in b_low and ("220" in banner or "vsftpd" in b_low or "proftpd" in b_low or "filezilla" in b_low or "pure-ftpd" in b_low):
        return "FTP"
    if ("smtp" in b_low or "esmtp" in b_low or "postfix" in b_low or "sendmail" in b_low or "exim" in b_low) and "220" in banner:
        return "SMTP"
    if banner.startswith("+OK"):
        return "POP3"
    if banner.startswith("* OK") and ("imap" in b_low or "dovecot" in b_low or "cyrus" in b_low):
        return "IMAP"
    if "mysql" in b_low or "mariadb" in b_low:
        return "MySQL/MariaDB"
    if "postgresql" in b_low:
        return "PostgreSQL"
    if "redis" in b_low or banner.startswith("+PONG") or "-ERR unknown command" in banner:
        return "Redis"
    if banner.startswith("RFB "):
        return "VNC"
    if "mongodb" in b_low:
        return "MongoDB"
    if "elasticsearch" in b_low:
        return "Elasticsearch"

    # Banner received, but does not match a verified service signature -> leave service blank
    return ""


async def grab_banner(ip: str, port: int, timeout: float = 1.0) -> str:
    """
    Attempts to connect and grab an actual service banner or response.
    Returns "" if no actual response is received (never fabricates fake banners).
    """
    try:
        if port in [80, 8080, 8000, 8888, 3000, 5000]:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout
            )
            probe = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: CyberPortScanner/2.0\r\nConnection: close\r\n\r\n"
            writer.write(probe.encode())
            await writer.drain()
            try:
                raw = await asyncio.wait_for(reader.read(512), timeout=timeout)
            except asyncio.TimeoutError:
                raw = b""
            writer.close()
            await writer.wait_closed()

            if raw:
                resp = raw.decode('utf-8', errors='ignore')
                for line in resp.splitlines():
                    if line.lower().startswith("server:"):
                        return line.strip()[:100]
                for line in resp.splitlines():
                    if line.lower().startswith("http/"):
                        return line.strip()[:100]
                clean = "".join(ch for ch in resp.strip() if ch.isprintable() or ch in " \t")
                if clean:
                    return clean[:100]
            return ""

        elif port in [443, 8443]:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ssl_ctx), timeout=timeout
            )
            probe = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: CyberPortScanner/2.0\r\nConnection: close\r\n\r\n"
            writer.write(probe.encode())
            await writer.drain()
            try:
                raw = await asyncio.wait_for(reader.read(512), timeout=timeout)
            except asyncio.TimeoutError:
                raw = b""
            writer.close()
            await writer.wait_closed()

            if raw:
                resp = raw.decode('utf-8', errors='ignore')
                for line in resp.splitlines():
                    if line.lower().startswith("server:"):
                        return f"[SSL] {line.strip()}"[:100]
                for line in resp.splitlines():
                    if line.lower().startswith("http/"):
                        return f"[SSL] {line.strip()}"[:100]
            return "[SSL] TLS Handshake"

        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout
            )
            try:
                raw = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 0.8))
                writer.close()
                await writer.wait_closed()
                if raw:
                    banner = raw.decode('utf-8', errors='ignore').strip()
                    clean_banner = "".join(ch for ch in banner if ch.isprintable() or ch in " \t\r\n")
                    if clean_banner:
                        return clean_banner[:100]
            except asyncio.TimeoutError:
                writer.close()
                await writer.wait_closed()

    except Exception:
        pass

    return ""

def _win_icmp_ping(ip: str, timeout_ms: int = 500) -> bool:
    """
    Native Windows ICMP Echo (Ping) via iphlpapi.dll (no admin rights, no subprocess).
    Returns True if IP_SUCCESS (TTL reply received).
    """
    if sys.platform != "win32":
        return False
    try:
        iphlpapi = ctypes.windll.iphlpapi
        iphlpapi.IcmpCreateFile.restype = ctypes.c_void_p
        iphlpapi.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        iphlpapi.IcmpSendEcho.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint16,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32
        ]
        iphlpapi.IcmpSendEcho.restype = ctypes.c_uint32

        handle = iphlpapi.IcmpCreateFile()
        invalid = ctypes.c_void_p(-1).value
        if not handle or handle == invalid:
            return False
        try:
            dest_ip = struct.unpack("<I", socket.inet_aton(ip))[0]
            send_data = b"CyberPortScanner"
            reply_buf = ctypes.create_string_buffer(256)
            ret = iphlpapi.IcmpSendEcho(
                handle, dest_ip, send_data, len(send_data),
                None, reply_buf, len(reply_buf), max(100, int(timeout_ms))
            )
            if ret > 0:
                status = struct.unpack_from("<I", reply_buf.raw, 4)[0]
                return status == 0  # IP_SUCCESS
            return False
        finally:
            iphlpapi.IcmpCloseHandle(handle)
    except Exception:
        return False


class PortScannerEngine:
    def __init__(self):
        self.state = "idle"  # idle, running, paused, stopped, completed
        self.pause_event = None  # Created in loop
        self.is_stopped = False

        # Config
        self.subnet_map: Dict[str, List[str]] = {}
        self.target_ports: List[int] = []
        self.concurrency: int = 200
        self.timeout: float = 0.8
        self.enable_host_discovery: bool = True

        # Metrics & Tracking
        self.phase_name: str = "대기 중"
        self.phase_detail: str = ""
        self.target_scope: str = "alive_only"
        self.total_target_hosts: int = 0
        self.total_tasks: int = 0
        self.completed_tasks: int = 0
        self.start_time: Optional[float] = None
        self.end_time: Optional[float] = None
        self.alive_hosts: Set[str] = set()
        self.open_ports_count: int = 0
        self.enable_banner_grab: bool = True
        self.hostname_cache: Dict[str, str] = {}
        self.udp_executor: Optional[concurrent.futures.ThreadPoolExecutor] = None

        # Results organized by subnet CIDR:
        self.results_by_subnet: Dict[str, List[Dict[str, Any]]] = {}
        # Subnet metadata: total_ips, alive_hosts, open_ports, status
        self.subnet_stats: Dict[str, Dict[str, Any]] = {}

        # Real-time event log buffer for UI stream
        self.event_queue: asyncio.Queue = asyncio.Queue()
        self.recent_events: List[Dict[str, Any]] = []

    def get_progress_data(self) -> Dict[str, Any]:
        elapsed = 0.0
        if self.start_time:
            now = self.end_time if self.end_time else time.time()
            elapsed = round(now - self.start_time, 1)

        pct = 0.0
        if self.total_tasks > 0:
            pct = round((self.completed_tasks / self.total_tasks) * 100, 1)
            pct = min(100.0, pct)

        pps = 0
        if elapsed > 0:
            pps = int(self.completed_tasks / elapsed)

        eta = 0
        if pps > 0 and self.total_tasks > self.completed_tasks:
            eta = int((self.total_tasks - self.completed_tasks) / pps)

        return {
            "state": self.state,
            "phase_name": getattr(self, "phase_name", "스캔 진행 중"),
            "phase_detail": getattr(self, "phase_detail", ""),
            "target_scope": getattr(self, "target_scope", "alive_only"),
            "total_target_hosts": getattr(self, "total_target_hosts", len(self.alive_hosts)),
            "target_ports_count": len(self.target_ports),
            "total_tasks": self.total_tasks,
            "completed_tasks": self.completed_tasks,
            "percentage": pct,
            "elapsed_seconds": elapsed,
            "speed_pps": pps,
            "eta_seconds": eta,
            "alive_hosts_count": len(self.alive_hosts),
            "open_ports_count": self.open_ports_count,
            "subnet_stats": self.subnet_stats
        }

    async def log_event(self, event_type: str, message: str, data: Optional[Dict[str, Any]] = None):
        payload = {
            "type": event_type,
            "message": message,
            "time": datetime.now().strftime("%H:%M:%S"),
            "data": data or {}
        }
        self.recent_events.append(payload)
        if len(self.recent_events) > 300:
            self.recent_events.pop(0)

        # Log to file
        if event_type == "error":
            logger.error(message)
        elif event_type == "warning":
            logger.warning(message)
        else:
            logger.info(message)

        await self.event_queue.put(payload)

    async def probe_host_alive(self, ip: str, timeout: float = 0.5) -> bool:
        """
        Parallel ICMP Ping + TCP multi-port probe to accurately determine if host is alive.
        Returns True as soon as ANY probe gets an ICMP Echo Reply, TCP SYN-ACK, or TCP RST.
        """
        probe_ports = [80, 443, 445, 135, 22, 3389, 8080]
        timeout_ms = int(max(0.2, timeout) * 1000)

        async def _tcp_probe(port: int) -> bool:
            try:
                conn = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(conn, timeout=timeout)
                writer.close()
                await writer.wait_closed()
                return True
            except ConnectionRefusedError:
                # RST means the host is ALIVE!
                return True
            except Exception:
                return False

        async def _icmp_probe() -> bool:
            return await asyncio.to_thread(_win_icmp_ping, ip, timeout_ms)

        tasks = [asyncio.create_task(_icmp_probe())]
        tasks.extend(asyncio.create_task(_tcp_probe(p)) for p in probe_ports)

        alive = False
        pending = set(tasks)
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    try:
                        if t.result():
                            alive = True
                            break
                    except Exception:
                        pass
                if alive:
                    break
        finally:
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        return alive

    async def scan_tcp_port(self, ip: str, port: int, technique: str = "connect") -> tuple[bool, float, str]:
        t0 = time.time()
        is_open = False
        rtt = 0.0
        banner = ""

        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=self.timeout)
            t1 = time.time()
            rtt = round((t1 - t0) * 1000, 1)
            writer.close()
            await writer.wait_closed()
            is_open = True
        except ConnectionRefusedError:
            self.alive_hosts.add(ip)
            is_open = False
        except (asyncio.TimeoutError, OSError):
            is_open = False
        except Exception:
            is_open = False

        if is_open:
            if self.enable_banner_grab:
                banner = await grab_banner(ip, port, timeout=min(self.timeout, 1.0))
            else:
                banner = ""

        return is_open, rtt, banner

    async def scan_udp_port(self, ip: str, port: int) -> tuple[bool, float, str]:
        t0 = time.time()
        is_open = False
        rtt = 0.0
        banner = ""

        probe = UDP_PROBES.get(port, b"\x00\x00\x00\x00")
        if port in UDP_PROBES:
            udp_timeout = min(self.timeout, 1.5)
        else:
            udp_timeout = min(self.timeout, 0.25)

        def _sync_udp():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(udp_timeout)
            if sys.platform == "win32":
                try:
                    SIO_UDP_CONNRESET = 0x9800000C
                    sock.ioctl(SIO_UDP_CONNRESET, False)
                except Exception:
                    pass
            try:
                sock.sendto(probe, (ip, port))
                data, _ = sock.recvfrom(512)
                return True, data
            except socket.timeout:
                return False, b""
            except ConnectionResetError:
                # ICMP Port unreachable received: host is alive, port closed
                return False, b"closed"
            except Exception:
                return False, b""
            finally:
                sock.close()

        loop = asyncio.get_running_loop()
        executor = self.udp_executor if self.udp_executor else None
        success, resp = await loop.run_in_executor(executor, _sync_udp)
        t1 = time.time()
        rtt = round((t1 - t0) * 1000, 1)

        if success:
            is_open = True
            self.alive_hosts.add(ip)
            if port == 53:
                banner = "DNS Service Responded"
            elif port == 123:
                banner = "NTP Time Server Responded"
            elif port == 161:
                banner = "SNMP Agent Responded"
            elif port == 137:
                banner = "NetBIOS Name Service Responded"
            elif port == 69:
                banner = "TFTP Service Responded"
            elif port == 500:
                banner = "IPsec / IKE Handshake Responded"
            elif port == 514:
                banner = "Syslog Service Responded"
            else:
                banner = f"UDP Response ({len(resp)} bytes)"
        elif resp == b"closed":
            self.alive_hosts.add(ip)

        return is_open, rtt, banner

    async def scan_single_target(
        self,
        cidr: str,
        ip: str,
        port: int,
        protocol: str = "TCP",
        technique: str = "connect"
    ):
        if self.pause_event:
            await self.pause_event.wait()
        if self.is_stopped:
            return

        is_open = False
        rtt = 0.0
        banner = ""

        if protocol.upper() == "UDP":
            is_open, rtt, banner = await self.scan_udp_port(ip, port)
        else:
            is_open, rtt, banner = await self.scan_tcp_port(ip, port, technique=technique)

        self.completed_tasks += 1

        if is_open:
            self.alive_hosts.add(ip)
            self.open_ports_count += 1
            if cidr in self.subnet_stats:
                self.subnet_stats[cidr]["open_ports"] += 1
                self.subnet_stats[cidr]["alive_hosts"] = len([
                    h for h in self.alive_hosts if h in self.subnet_map.get(cidr, [])
                ])

            # Hostname reverse lookup via thread (cached per IP)
            hostname = "-"
            if self.enable_banner_grab:
                if ip not in self.hostname_cache:
                    try:
                        h = await asyncio.to_thread(socket.gethostbyaddr, ip)
                        self.hostname_cache[ip] = h[0] if h else "-"
                    except Exception:
                        self.hostname_cache[ip] = "-"
                hostname = self.hostname_cache.get(ip, "-")

            service_name = identify_verified_service(port, protocol, banner)

            result_item = {
                "subnet": cidr,
                "ip": ip,
                "hostname": hostname or "-",
                "port": port,
                "protocol": protocol.upper(),
                "state": "Open",
                "service": service_name,
                "banner": banner,
                "rtt_ms": rtt,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            self.results_by_subnet[cidr].append(result_item)

            svc_label = f" ({service_name})" if service_name else ""
            await self.log_event(
                "port_discovered",
                f"[{cidr}] {ip}:{port}/{protocol.upper()}{svc_label} 열림 감지! RTT={rtt}ms",
                result_item
            )

    async def run_scan(
        self,
        targets_text: str,
        ports_text: Any,
        concurrency: int = 200,
        timeout: float = 0.8,
        enable_discovery: bool = True,
        scan_profile: str = "fast",
        technique: str = "connect",
        protocol: str = "TCP",
        target_scope: str = "alive_only",
        enable_banner_grab: bool = True
    ):
        self.state = "running"
        self.is_stopped = False
        self.pause_event = asyncio.Event()
        self.pause_event.set()
        self.target_scope = target_scope
        self.enable_banner_grab = enable_banner_grab
        self.hostname_cache.clear()

        # Dedicated high-speed thread pool for UDP sockets
        self.udp_executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(concurrency, 300))

        logger.info("=" * 60)
        logger.info("새로운 포트 스캔 작업 시작")

        self.subnet_map = parse_target_ranges(targets_text)
        self.target_ports = parse_ports(ports_text)
        self.concurrency = max(10, min(concurrency, 1000))
        self.timeout = max(0.1, min(timeout, 5.0))
        self.enable_host_discovery = enable_discovery

        profile_info = SCAN_PROFILES.get(scan_profile, SCAN_PROFILES["fast"])
        technique_info = SCAN_TECHNIQUES.get(technique, SCAN_TECHNIQUES["connect"])
        scope_desc = "활성 호스트만" if target_scope == "alive_only" else "전체 호스트 전수조사"

        total_input_ips = sum(len(hosts) for hosts in self.subnet_map.values())
        logger.info(f"대상 대역: {list(self.subnet_map.keys())} (총 {total_input_ips}개 IP)")
        logger.info(
            f"스캔 모드: {profile_info['name']} | 범위: {scope_desc} | 기법: {technique_info['name']} | 프로토콜: {protocol.upper()} | "
            f"대상 포트 수: {len(self.target_ports)}개 | 동시성: {self.concurrency} | 타임아웃: {self.timeout}초 | 생존탐색: {self.enable_host_discovery}"
        )

        self.results_by_subnet = {cidr: [] for cidr in self.subnet_map}
        self.subnet_stats = {}
        for cidr, hosts in self.subnet_map.items():
            self.subnet_stats[cidr] = {
                "total_ips": len(hosts),
                "alive_hosts": 0,
                "open_ports": 0,
                "status": "Scanning"
            }

        self.alive_hosts = set()
        self.open_ports_count = 0
        self.completed_tasks = 0
        self.recent_events.clear()

        self.start_time = time.time()
        self.end_time = None

        await self.log_event(
            "scan_started",
            f"스캔 시작: {len(self.subnet_map)}개 대역, {total_input_ips}개 IP | 범위: {scope_desc} | 프로토콜: {protocol.upper()}"
        )

        # -------------------------------------------------------------
        # Phase 1: Host Discovery (생존 호스트 사전 탐색)
        # -------------------------------------------------------------
        hosts_to_scan_by_subnet: Dict[str, List[str]] = {}

        if self.enable_host_discovery and self.target_scope == "alive_only":
            self.phase_name = "1단계: 호스트 생존 탐색 (ICMP + TCP)"
            self.total_tasks = total_input_ips
            self.completed_tasks = 0
            probe_timeout = max(0.3, min(self.timeout, 1.5))

            await self.log_event(
                "info",
                f"[*] [1단계] 활성 호스트 생존 탐색(ICMP Ping + TCP 병렬) 진행 중... (총 {total_input_ips}개 IP, 타임아웃={probe_timeout}초)"
            )
            logger.info(f"생존 호스트 탐색(ICMP + TCP) 시작 (총 {total_input_ips}개 IP, 타임아웃={probe_timeout}초)...")

            for cidr, hosts in self.subnet_map.items():
                if self.is_stopped:
                    break

                alive_in_this_subnet = []
                sem_probe = asyncio.Semaphore(self.concurrency)

                async def probe_worker(ip_addr: str):
                    async with sem_probe:
                        if self.is_stopped:
                            return
                        try:
                            is_alive = await self.probe_host_alive(ip_addr, timeout=probe_timeout)
                            if is_alive:
                                alive_in_this_subnet.append(ip_addr)
                                self.alive_hosts.add(ip_addr)
                        finally:
                            self.completed_tasks += 1

                probe_tasks = [probe_worker(ip) for ip in hosts]
                await asyncio.gather(*probe_tasks)

                self.subnet_stats[cidr]["alive_hosts"] = len(alive_in_this_subnet)

                # Filter targets according to target_scope option:
                if self.target_scope == "alive_only":
                    hosts_to_scan_by_subnet[cidr] = alive_in_this_subnet
                else:
                    hosts_to_scan_by_subnet[cidr] = list(hosts)

                if len(alive_in_this_subnet) == 0:
                    self.subnet_stats[cidr]["status"] = "도달 불가(0대)"
                    msg = f"[!] [{cidr}] 활성 호스트 0대 발견 (네트워크 도달 불가 또는 모든 호스트 오프라인)"
                    logger.warning(msg)
                    await self.log_event("warning", msg)
                else:
                    self.subnet_stats[cidr]["status"] = f"활성 {len(alive_in_this_subnet)}대"
                    msg = f"[+] [{cidr}] 활성 호스트 {len(alive_in_this_subnet)}대 확인됨"
                    logger.info(msg)
                    await self.log_event("info", msg)

        else:
            # Full scan on all IPs (skip redundant Phase 1 discovery)
            if self.target_scope == "all_hosts":
                await self.log_event("info", f"[*] [전체 호스트 전수조사] 1단계 생존 탐색을 생략하고 전체 {total_input_ips}개 IP 포트 점검을 바로 시작합니다.")
            for cidr, hosts in self.subnet_map.items():
                hosts_to_scan_by_subnet[cidr] = list(hosts)

        # -------------------------------------------------------------
        # Phase 2: High-Speed Port Scanning via Worker Queue Pool
        # -------------------------------------------------------------
        work_queue: asyncio.Queue = asyncio.Queue()

        for cidr, hosts in hosts_to_scan_by_subnet.items():
            for ip in hosts:
                for port in self.target_ports:
                    p_mode = protocol.upper()
                    if p_mode == "TCP":
                        work_queue.put_nowait((cidr, ip, port, "TCP"))
                    elif p_mode == "UDP":
                        work_queue.put_nowait((cidr, ip, port, "UDP"))
                    elif p_mode in ["BOTH", "TCP+UDP", "TCP + UDP"]:
                        work_queue.put_nowait((cidr, ip, port, "TCP"))
                        if port in UDP_COMMON_PORTS or port < 1024:
                            work_queue.put_nowait((cidr, ip, port, "UDP"))
                    else:
                        work_queue.put_nowait((cidr, ip, port, "TCP"))

        self.total_target_hosts = sum(len(h) for h in hosts_to_scan_by_subnet.values())
        scope_str = "활성 호스트" if self.target_scope == "alive_only" else "전체 호스트"
        self.phase_name = "2단계: 포트 정밀 점검"
        self.phase_detail = f"{scope_str} {self.total_target_hosts}대 × 포트 {len(self.target_ports)}개"
        self.total_tasks = work_queue.qsize()
        self.completed_tasks = 0

        if self.total_tasks > 0 and not self.is_stopped:
            logger.info(f"[2단계] 포트 정밀 스캔 시작: {self.phase_detail} = 총 {self.total_tasks:,}개 작업 ({protocol.upper()}) 대기 중")
            await self.log_event("info", f"[*] [2단계] 포트 정밀 스캔 시작: {self.phase_detail} = 총 {self.total_tasks:,}개 작업 ({protocol.upper()})")

            async def scan_worker():
                while not self.is_stopped:
                    try:
                        cidr, ip, port, proto = work_queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    await self.scan_single_target(cidr, ip, port, protocol=proto, technique=technique)
                    work_queue.task_done()

            worker_count = min(self.concurrency, self.total_tasks)
            workers = [asyncio.create_task(scan_worker()) for _ in range(worker_count)]
            await asyncio.gather(*workers)
        elif self.total_tasks == 0 and not self.is_stopped:
            logger.info("점검 대상 호스트가 0대로 확인되어 포트 스캔을 건너뛰고 안전하게 완료합니다.")
            await self.log_event("warning", "[!] 점검 대상 호스트 0대 -> 불필요한 포트 타임아웃을 건너뛰고 스캔을 완료합니다.")

        if self.udp_executor:
            self.udp_executor.shutdown(wait=False)
            self.udp_executor = None

        self.end_time = time.time()
        elapsed = round(self.end_time - self.start_time, 1)

        if self.is_stopped:
            self.state = "stopped"
            for s in self.subnet_stats.values():
                if s["status"] == "Scanning":
                    s["status"] = "Stopped"
            logger.info(f"스캔이 사용자에 의해 중단됨. (소요시간: {elapsed}초)")
            await self.log_event("warning", f"스캔이 사용자에 의해 중단되었습니다. (소요: {elapsed}초)")
        else:
            self.state = "completed"
            for s in self.subnet_stats.values():
                s["status"] = "Completed"
            logger.info(f"스캔 완료: 총 소요 {elapsed}초, 활성 호스트 {len(self.alive_hosts)}대, 오픈 포트 {self.open_ports_count}개")
            await self.log_event(
                "scan_completed",
                f"스캔 완료! (소요: {elapsed}초 | 활성 호스트: {len(self.alive_hosts)}대 | 오픈 포트: {self.open_ports_count}개)"
            )

    def pause(self):
        if self.state == "running" and self.pause_event:
            self.state = "paused"
            self.pause_event.clear()
            logger.info("스캔 일시 정지됨")

    def resume(self):
        if self.state == "paused" and self.pause_event:
            self.state = "running"
            self.pause_event.set()
            logger.info("스캔 재개됨")

    def stop(self):
        self.is_stopped = True
        self.state = "stopped"
        if self.pause_event:
            self.pause_event.set()
        logger.info("스캔 중지 요청됨")
