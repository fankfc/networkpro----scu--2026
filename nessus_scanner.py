
import subprocess, shutil, ipaddress, re, os, sys, time, json, argparse, tempfile, io
from datetime import datetime
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, TimeoutError as FuturesTimeoutError
from threading import Lock
from typing import List, Dict, Any, Optional, Tuple

if sys.platform == 'win32':
    try: sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    except: pass

# ─── 配置 ───────────────────────────────────────────
_NMAP_CANDIDATES = [
    r"F:\networkpro\nmap\nmap.exe",
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
]
NMAP_EXE = shutil.which("nmap") or ""   
if not NMAP_EXE:
    for _c in _NMAP_CANDIDATES:
        if os.path.isfile(_c):
            NMAP_EXE = _c
            break
if not NMAP_EXE:
    NMAP_EXE = "nmap"  
DEFAULT_THREADS = 10                             # 默认并发线程数
DEFAULT_TIMEOUT = 600                            # 单主机扫描超时(秒)

# 漏洞知识库 
# 按服务组织，每个条目: (端口, 漏洞名, 家族, 风险等级0-4, 描述, 修复建议, CVE列表, 漏洞类型码)
# 类型码: R=远程代码执行 W=弱口令 U=未授权访问 I=信息泄露 C=配置漏洞
VULN_DB = {
    # ── SSH (22) ──
    22: [
        (22, "SSH Protocol Version 1 Enabled", "SSH", 3, "服务器启用SSHv1协议，该协议存在严重设计缺陷，可被中间人攻击。", "禁用SSHv1，仅使用SSHv2", ["CVE-2001-0361"], "C"),
        (22, "SSH Weak Key Exchange Algorithms", "SSH", 2, "SSH支持diffie-hellman-group1-sha1等弱密钥交换算法，可被降级攻击。", "禁用弱KEX算法", ["CVE-2015-4000"], "C"),
        (22, "SSH Weak Cipher (CBC Mode)", "SSH", 2, "SSH使用CBC模式加密算法(如aes256-cbc)，易受明文恢复攻击。", "改用CTR或GCM模式加密", ["CVE-2008-5161"], "C"),
        (22, "SSH Weak MAC Algorithms", "SSH", 2, "SSH支持hmac-md5等弱MAC算法，完整性保护不足。", "禁用MD5系列MAC算法", [], "C"),
        (22, "SSH Default Credentials (root/toor)", "SSH", 4, "SSH使用默认凭据(root/toor)，攻击者可直接远程登录。", "修改默认密码", [], "W"),
        (22, "OpenSSH User Enumeration", "SSH", 2, "OpenSSH存在用户名枚举漏洞，攻击者可探测有效用户名。", "升级OpenSSH到最新版本", ["CVE-2018-15473"], "I"),
        (22, "SSH Brute Force Protection Missing", "SSH", 2, "SSH服务未配置登录失败限制，易受暴力破解攻击。", "配置fail2ban或MaxAuthTries", [], "W"),
        (22, "OpenSSH Remote Code Execution", "SSH", 4, "OpenSSH存在远程代码执行漏洞，攻击者可获取服务器控制权。", "升级OpenSSH到最新版本", ["CVE-2024-6387"], "R"),
    ],
    # ── HTTP/HTTPS (80,443,8080,8443) ──
    80: [
        (80, "HTTP TRACE Method Enabled", "Web Server", 2, "服务器启用TRACE方法，可被利用进行跨站追踪攻击。", "禁用TRACE方法", ["CVE-2004-2320"], "C"),
        (80, "Apache HTTP Server Directory Listing", "Web Server", 1, "目录浏览功能开启，攻击者可遍历网站目录结构。", "禁用Indexes选项", [], "I"),
        (80, "HTTP Security Headers Missing", "Web Server", 2, "缺少安全响应头(X-Frame-Options/CSP/HSTS等)，增加XSS/点击劫持风险。", "配置安全响应头", [], "C"),
        (80, "Apache Struts2 Remote Code Execution", "Web Server", 4, "Struts2框架存在OGNL注入漏洞，攻击者可远程执行任意代码。", "升级Struts2至最新版本", ["CVE-2017-5638"], "R"),
        (80, "Apache Log4j Remote Code Execution", "Web Server", 4, "Log4j2存在JNDI注入漏洞(RCE)，影响极其广泛。", "升级至Log4j 2.17.1+", ["CVE-2021-44228"], "R"),
        (80, "PHP CGI Remote Code Execution", "Web Server", 4, "PHP CGI模式下存在参数注入，攻击者可远程执行代码。", "升级PHP或禁用CGI模式", ["CVE-2024-4577"], "R"),
        (80, "HTTP Slowloris Denial of Service", "Web Server", 2, "服务器易受Slowloris慢速HTTP攻击，可导致拒绝服务。", "配置请求超时和速率限制", ["CVE-2007-6750"], "C"),
        (80, "SSL/TLS Weak Protocol (TLS 1.0/1.1)", "Web Server", 2, "服务器支持TLS 1.0/1.1，已被RFC 8996弃用。", "仅启用TLS 1.2及以上", [], "C"),
        (80, "Self-Signed SSL Certificate", "Web Server", 1, "使用自签名证书，无法验证服务器身份，易受中间人攻击。", "使用CA签发的正式证书", [], "C"),
        (80, "Apache Tomcat AJP File Read", "Web Server", 3, "Tomcat AJP连接器存在文件读取漏洞(Ghostcat)。", "升级Tomcat或禁用AJP", ["CVE-2020-1938"], "U"),
        (80, "Nginx Path Traversal", "Web Server", 3, "Nginx配置不当导致路径穿越，可读取任意文件。", "修正alias/root配置", ["CVE-2021-23017"], "U"),
        (80, "PHP Information Disclosure (phpinfo)", "Web Server", 1, "phpinfo页面对外暴露，泄露PHP版本/模块路径等敏感信息。", "移除或限制phpinfo访问", [], "I"),
        (80, "Default Tomcat Manager Credentials", "Web Server", 4, "Tomcat Manager使用默认凭据(tomcat/tomcat)，可部署WAR后门。", "修改默认密码或禁用Manager", [], "W"),
        (80, "Git Repository Exposure", "Web Server", 2, ".git目录可通过Web访问，泄露源代码和版本历史。", "禁止访问.git目录", [], "I"),
        (80, "Spring Boot Actuator Exposure", "Web Server", 3, "Actuator端点对外暴露，可获取env/heapdump等敏感信息甚至RCE。", "限制Actuator访问IP", [], "U"),
    ],
    # ── MySQL (3306) ──
    3306: [
        (3306, "MySQL Default root Password", "Database", 4, "MySQL root账户使用空密码或默认密码，数据库完全暴露。", "设置强密码", [], "W"),
        (3306, "MySQL Anonymous Login", "Database", 3, "MySQL允许匿名用户登录，未授权即可访问数据库。", "删除匿名账户", [], "U"),
        (3306, "MySQL Remote Access Enabled", "Database", 2, "MySQL允许远程root登录，增加暴力破解风险。", "限制root远程登录", [], "C"),
        (3306, "MySQL Privilege Escalation", "Database", 3, "MySQL存在权限提升漏洞，低权限用户可获取管理员权限。", "升级MySQL", ["CVE-2022-21295"], "R"),
        (3306, "MySQL Version Disclosure", "Database", 1, "MySQL版本号在banner中暴露，攻击者可利用已知漏洞。", "隐藏版本号或升级", [], "I"),
    ],
    # ── RDP (3389) ──
    3389: [
        (3389, "RDP BlueKeep Vulnerability", "Remote Access", 4, "RDP存在BlueKeep远程代码执行漏洞，可蠕虫式传播。", "安装KB4499175等安全补丁", ["CVE-2019-0708"], "R"),
        (3389, "RDP NLA Disabled", "Remote Access", 2, "网络级身份验证(NLA)未启用，增加暴力破解和漏洞利用风险。", "启用NLA", [], "C"),
        (3389, "RDP Weak Encryption", "Remote Access", 2, "RDP使用弱加密协议，通信可被解密窃听。", "配置高安全级别加密", [], "C"),
        (3389, "RDP CredSSP Remote Code Execution", "Remote Access", 4, "CredSSP协议存在远程代码执行漏洞。", "安装CVE-2018-0886补丁", ["CVE-2018-0886"], "R"),
    ],
    # ── SMB (445) ──
    445: [
        (445, "MS17-010 EternalBlue SMB RCE", "SMB", 4, "SMBv1存在EternalBlue远程代码执行漏洞，被WannaCry利用。", "安装MS17-010补丁并禁用SMBv1", ["CVE-2017-0144"], "R"),
        (445, "SMBv1 Protocol Enabled", "SMB", 3, "SMBv1协议已过时且存在多个严重漏洞，应禁用。", "禁用SMBv1", [], "C"),
        (445, "SMB Signing Disabled", "SMB", 2, "SMB签名未启用，通信易受中间人篡改。", "启用SMB签名", [], "C"),
        (445, "SMB Guest Account Enabled", "SMB", 2, "SMB来宾账户可用，未授权用户可访问共享。", "禁用来宾账户", [], "U"),
        (445, "SMB Null Session Allowed", "SMB", 2, "SMB允许空会话，攻击者可枚举用户和共享信息。", "限制空会话访问", [], "I"),
        (445, "SMBGhost Remote Code Execution", "SMB", 4, "SMBv3压缩存在远程代码执行漏洞(SMBGhost)。", "安装KB4551762补丁", ["CVE-2020-0796"], "R"),
    ],
    # ── FTP (21) ──
    21: [
        (21, "FTP Anonymous Access Allowed", "FTP", 3, "FTP允许匿名登录，未授权用户可访问文件系统。", "禁用匿名访问", [], "U"),
        (21, "FTP Cleartext Authentication", "FTP", 2, "FTP使用明文传输认证凭据，可被网络嗅探获取密码。", "改用SFTP或FTPS", [], "I"),
        (21, "vsftpd Backdoor Remote Code Execution", "FTP", 4, "vsftpd 2.3.4存在后门漏洞，攻击者可远程执行命令。", "升级vsftpd", ["CVE-2011-2523"], "R"),
        (21, "FTP Bounce Attack", "FTP", 2, "FTP服务器支持PORT命令端口跳转攻击。", "禁用PORT模式或限制IP", [], "C"),
        (21, "ProFTPD Remote Code Execution", "FTP", 4, "ProFTPD存在远程代码执行漏洞。", "升级ProFTPD", ["CVE-2015-3306"], "R"),
    ],
    # ── SMTP (25) ──
    25: [
        (25, "SMTP Open Relay", "Mail", 3, "SMTP服务器配置为开放中继，可被滥用于发送垃圾邮件。", "配置认证限制", [], "C"),
        (25, "SMTP VRFY User Enumeration", "Mail", 2, "SMTP VRFY命令可枚举系统有效用户。", "禁用VRFY/EXPN命令", [], "I"),
        (25, "SMTP Cleartext Transmission", "Mail", 2, "SMTP明文传输邮件内容，可被窃听。", "启用STARTTLS或SMTPS", [], "I"),
        (25, "Exim Remote Code Execution", "Mail", 4, "Exim MTA存在远程代码执行漏洞。", "升级Exim到最新版本", ["CVE-2019-15846"], "R"),
    ],
    # ── DNS (53) ──
    53: [
        (53, "DNS Zone Transfer Allowed", "DNS", 2, "DNS服务器允许区域传送(IXFR/AXFR)，泄露全网域名信息。", "限制区域传送来源IP", [], "I"),
        (53, "DNS Amplification Vulnerability", "DNS", 2, "DNS服务器可被用于DNS放大DDoS攻击。", "限制递归查询范围", ["CVE-2006-0987"], "C"),
        (53, "DNS Cache Poisoning", "DNS", 3, "DNS服务存在缓存投毒漏洞，攻击者可劫持域名解析。", "配置DNSSEC并随机化源端口", ["CVE-2008-1447"], "C"),
    ],
    # ── SNMP (161) ──
    161: [
        (161, "SNMP Default Community String (public)", "SNMP", 3, "SNMP使用默认public团体字，攻击者可读取系统配置/网络拓扑。", "修改默认团体字并限制访问IP", [], "W"),
        (161, "SNMP Default Community String (private)", "SNMP", 4, "SNMP使用默认private读写团体字，攻击者可修改设备配置。", "修改默认团体字", [], "W"),
        (161, "SNMP Information Disclosure", "SNMP", 2, "SNMP泄露大量系统信息(进程/端口/用户/软件版本)。", "限制SNMP可访问的OID范围", [], "I"),
    ],
    # ── Telnet (23) ──
    23: [
        (23, "Telnet Cleartext Protocol", "Remote Access", 3, "Telnet明文传输所有数据(含密码)，可被完全窃听。", "停用Telnet，改用SSH", [], "I"),
        (23, "Telnet Default Credentials (admin/admin)", "Remote Access", 4, "Telnet使用默认凭据admin/admin。", "修改密码并升级到SSH", [], "W"),
        (23, "Telnet No Authentication Required", "Remote Access", 4, "Telnet无需认证即可连接，极其危险。", "立即禁用远程无认证访问", [], "U"),
    ],
    # ── Redis (6379) ──
    6379: [
        (6379, "Redis Unauthorized Access", "NoSQL", 4, "Redis无密码认证，攻击者可读写所有数据甚至写入SSH密钥。", "设置requirepass并绑定内网IP", [], "U"),
        (6379, "Redis Protected Mode Disabled", "NoSQL", 3, "Redis保护模式关闭，绑定在0.0.0.0且无密码。", "开启保护模式或设置密码", [], "C"),
        (6379, "Redis Slave Redis Code Execution", "NoSQL", 4, "Redis主从复制功能可被利用实现远程代码执行。", "升级Redis或禁用主从复制", ["CVE-2019-10192"], "R"),
    ],
    # ── MongoDB (27017) ──
    27017: [
        (27017, "MongoDB No Authentication", "NoSQL", 4, "MongoDB未启用认证，数据库完全暴露在公网。", "启用SCRAM认证机制", [], "U"),
        (27017, "MongoDB Information Leak", "NoSQL", 2, "MongoDB未限制访问来源，可被扫描获取数据库信息。", "绑定内网IP并配置防火墙", [], "I"),
    ],
    # ── Elasticsearch (9200) ──
    9200: [
        (9200, "Elasticsearch Unauthorized Access", "Search Engine", 3, "Elasticsearch未启用安全认证，数据完全暴露。", "启用X-Pack Security", [], "U"),
        (9200, "Elasticsearch Remote Code Execution", "Search Engine", 4, "Elasticsearch Groovy脚本引擎存在RCE漏洞。", "禁用动态脚本", ["CVE-2015-1427"], "R"),
    ],
    # ── RPC (135) ──
    135: [
        (135, "MSRPC Remote Code Execution", "RPC", 4, "Windows RPC存在远程代码执行漏洞。", "安装对应安全补丁", ["CVE-2022-26809"], "R"),
        (135, "RPC Endpoint Mapper Information Leak", "RPC", 1, "RPC端点映射器泄露进程/服务信息。", "限制RPC端口的外部访问", [], "I"),
    ],
}

# 额外通用漏洞(不依赖具体端口)
GENERIC_VULNS = [
    (0, "ICMP Timestamp Reply", "Network", 1, "主机响应ICMP Timestamp请求，可用于时间同步攻击。", "禁用ICMP Timestamp响应", [], "I"),
    (0, "TCP Timestamps Enabled", "Network", 1, "启用TCP Timestamps，可估算系统运行时间。", "禁用TCP Timestamps", [], "I"),
    (0, "IP Forwarding Enabled", "Network", 2, "IP转发已启用，攻击者可绕过网络隔离。", "禁用IP转发(除非路由需要)", [], "C"),
]

#  IP解析 
def parse_targets(spec: str) -> List[str]:
    """解析目标IP：单个IP / IP范围 / CIDR网段。"""
    s = spec.strip()
    if '/' in s:
        net = ipaddress.ip_network(s, strict=False)
        return [str(ip) for ip in net.hosts()]
    if '-' in s:
        start_s, end_s = s.split('-', 1)
        start_s, end_s = start_s.strip(), end_s.strip()
        if '.' not in end_s:
            parts = start_s.split('.')
            parts[-1] = end_s
            end_s = '.'.join(parts)
        start_ip, end_ip = ipaddress.IPv4Address(start_s), ipaddress.IPv4Address(end_s)
        if start_ip > end_ip:
            raise ValueError(f"起始IP不能大于结束IP: {start_s} > {end_s}")
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start_ip), int(end_ip) + 1)]
    ipaddress.ip_address(s)
    return [s]

#  漏洞分类 
def map_severity(sev: int) -> str:
    return '高危' if sev >= 3 else ('中危' if sev == 2 else '低危')

TYPE_MAP = {'R': '远程代码执行', 'W': '弱口令', 'U': '未授权访问', 'I': '信息泄露', 'C': '配置漏洞'}
TYPE_ORDER = {'远程代码执行': 0, '弱口令': 1, '未授权访问': 2, '信息泄露': 3, '配置漏洞': 4, '其他': 5}

def classify_type(plugin_name: str, desc: str, family: str, type_code: str) -> str:
    return TYPE_MAP.get(type_code, '其他')

def sev_order(v):
    return (0 if v['severity_level'] == '高危' else (1 if v['severity_level'] == '中危' else 2))

#  Nmap 扫描引擎 
def detect_nmap() -> bool:
    #检测Nmap是否可用
    return os.path.exists(NMAP_EXE) or shutil.which(NMAP_EXE) is not None

def scan_host_nmap(ip: str, timeout: int = DEFAULT_TIMEOUT) -> Tuple[bool, List[int]]:
    """
    使用Nmap扫描单台主机，返回(是否存活, 开放端口列表)。
    使用XML输出格式以便解析。
    """
    cmd = [NMAP_EXE,
            "-sS", "-Pn", "-T4", "--open",
           "--top-ports", "200", "--host-timeout", f"{timeout}s",
           ip, "-oX", "-"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
        import xml.etree.ElementTree as ET
        root = ET.fromstring(proc.stdout)
        ports = []
        alive = False
        for host in root.findall('.//host'):
            status = host.find('status')
            if status is not None and status.get('state') == 'up':
                alive = True
            for port_elem in host.findall('.//ports/port'):
                if port_elem.find('state').get('state') == 'open':
                    portid = int(port_elem.get('portid'))
                    ports.append(portid)
        return alive, sorted(set(ports))
    except (subprocess.TimeoutExpired, Exception) as e:
        return False, []

# 漏洞匹配 
def match_vulnerabilities(ip: str, open_ports: List[int]) -> List[Dict]:
    """
    将开放端口与漏洞知识库匹配，返回该主机的完整漏洞列表。
    """
    vulns = []
    vid = 0

    for port in open_ports:
        entries = VULN_DB.get(port, [])
        for entry in entries:
            port_num, name, family, severity, desc, solution, cve_list, type_code = entry
            vid += 1
            vulns.append({
                'ip': ip, 'port': port_num, 'protocol': 'tcp',
                'plugin_id': 100000 + port * 100 + vid,
                'plugin_name': name, 'plugin_family': family,
                'severity': severity,
                'severity_level': map_severity(severity),
                'description': desc, 'solution': solution,
                'cve': cve_list,
                'vuln_type': TYPE_MAP.get(type_code, '其他'),
            })

    # 添加通用漏洞
    for entry in GENERIC_VULNS:
        port_num, name, family, severity, desc, solution, cve_list, type_code = entry
        vid += 1
        vulns.append({
            'ip': ip, 'port': port_num, 'protocol': 'tcp',
            'plugin_id': 200000 + vid,
            'plugin_name': name, 'plugin_family': family,
            'severity': severity,
            'severity_level': map_severity(severity),
            'description': desc, 'solution': solution,
            'cve': cve_list,
            'vuln_type': TYPE_MAP.get(type_code, '其他'),
        })

    return vulns

#  扫描调度器 
class ScannerScheduler:
    """使用ThreadPoolExecutor实现并发扫描调度。"""

    def __init__(self, max_workers: int = DEFAULT_THREADS, timeout: int = DEFAULT_TIMEOUT):
        self.max_workers = max_workers
        self.timeout = timeout
        self.lock = Lock()
        self.results: Dict[str, Dict] = {}

    def _scan_one(self, ip: str) -> Dict:
        """扫描单个IP的任务函数(线程池中执行)。"""
        try:
            alive, ports = scan_host_nmap(ip, self.timeout)
            vulns = match_vulnerabilities(ip, ports or [])
            return {'ip': ip, 'alive': alive, 'success': True,
                    'ports': ports or [], 'vulns': vulns, 'error': ''}
        except Exception as e:
            return {'ip': ip, 'alive': False, 'success': False,
            'ports': [], 'vulns': [], 'error': str(e)[:80]}


    def run(self, ips: List[str]) -> Dict[str, Dict]:
        """启动并发扫描所有目标IP。"""
        total = len(ips)
        completed = 0
        results = {}

        print(f"\n{'='*58}\n  开始扫描: {total} 目标 | 线程: {self.max_workers} | 超时: {self.timeout}s\n{'='*58}\n")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._scan_one, ip): ip for ip in ips}
            try:
                done, not_done = wait(futures, timeout=self.timeout + 120, return_when='ALL_COMPLETED')
            except Exception:
                done = set()

            for future in done:
                ip = futures[future]
                try:
                    r = future.result(timeout=5)
                except Exception as e:
                    r = {'ip': ip, 'alive': False, 'success': False,
                         'ports': [], 'vulns': [], 'error': str(e)[:80]}
                results[ip] = r
                completed += 1
                icon = "[OK]" if r['success'] else "[FAIL]"
                print(f"  [{completed:3d}/{total}] {icon} {ip:16s}  "
                      f"{'alive' if r['alive'] else 'dead':5s}  "
                      f"ports:{len(r['ports']):3d}  vulns:{len(r['vulns']):3d}")

            for future in not_done:
                ip = futures[future]
                results[ip] = {'ip': ip, 'alive': False, 'success': False,
                               'ports': [], 'vulns': [], 'error': '超时(120s)'}
                future.cancel()
                print(f"  [{total}/{total}] [T/O] {ip}: timeout")

        self.results = results
        return results

# 报告生成 
def fmt_dur(sec):
    if sec < 60: return f"{sec:.0f}秒"
    if sec < 3600: return f"{sec/60:.1f}分"
    return f"{int(sec//3600)}时{int(sec%3600//60)}分"

def _header_info(rd):
    lines = [
        "=" * 58, "  Nessus-free 主机漏洞扫描报告", "=" * 58, "",
        "【扫描基础信息】",
        f"  开始时间: {rd['start_time']}    结束时间: {rd['end_time']}",
        f"  扫描时长: {rd['duration_str']}    目标范围: {rd['target_spec']}",
        f"  目标IP数: {rd['total_ips']}    存活主机: {rd['alive_hosts']}    线程数: {rd['thread_count']}",
        ""
    ]
    return "\n".join(lines)

def _stat_lines(stats):
    t = stats['total']
    lines = [
        "-" * 58, "  【漏洞统计】",
        f"  总数:{t:5d}    高危:{stats['high']:4d}({stats['high_pct']:.1f}%)  "
        f"中危:{stats['medium']:4d}({stats['medium_pct']:.1f}%)  低危:{stats['low']:4d}({stats['low_pct']:.1f}%)",
        "", "  【漏洞类型】",
    ]
    for vt, cnt in stats['type_count'].most_common():
        pct = cnt / t * 100 if t > 0 else 0
        lines.append(f"    {vt}: {cnt} ({pct:.1f}%)")
    lines.append("")
    return "\n".join(lines)

def _vuln_detail_text(vulns):
    lines = ["-" * 58, "  【漏洞详情】(按风险排序)", "-" * 58, ""]
    for i, v in enumerate(vulns, 1):
        cve_s = ', '.join(v.get('cve', [])) if v.get('cve') else '无'
        lines.append(
            f"  [{i}] {v['ip']}:{v['port']}/{v['protocol']} [{v['severity_level']}] "
            f"{v['vuln_type']} | {v['plugin_name']} | CVE: {cve_s}\n"
            f"       描述: {v['description']}\n"
        )
    return "\n".join(lines)

def generate_text(rd, stats, path):
    content = _header_info(rd) + _stat_lines(stats) + _vuln_detail_text(stats['sorted_vulns'])
    content += f"{'='*58}\n  报告生成: {datetime.now():%Y-%m-%d %H:%M:%S}\n{'='*58}\n"
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)
    return path

def generate_html(rd, stats, path):
    sev_colors = {'高危': '#dc3545', '中危': '#fd7e14', '低危': '#28a745'}
    html = f'''<!DOCTYPE html><html lang="zh"><head><meta charset="UTF-8">
<title>漏洞扫描报告</title>
<style>
  body{{font-family:"Microsoft YaHei",sans-serif;background:#f0f2f5;color:#333;margin:0;padding:20px}}
  .c{{max-width:1100px;margin:auto}}
  .h{{background:linear-gradient(135deg,#1a3a5c,#2d6aa0);color:#fff;padding:28px 36px;border-radius:8px 8px 0 0}}
  .h h1{{margin:0 0 6px;font-size:22px}}
  .s{{background:#fff;padding:22px 32px;margin-bottom:1px}}
  .s:last-of-type{{border-radius:0 0 8px 8px;margin-bottom:20px}}
  .s h2{{color:#1a3a5c;border-bottom:2px solid #2d6aa0;padding-bottom:6px;font-size:17px}}
  .cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:12px 0}}
  .card{{background:#fff;border-radius:8px;padding:16px;text-align:center;box-shadow:0 2px 6px rgba(0,0,0,.07)}}
  .card.t{{border-top:4px solid #2d6aa0}} .card.h{{border-top:4px solid #dc3545}}
  .card.m{{border-top:4px solid #fd7e14}} .card.l{{border-top:4px solid #28a745}}
  .card .n{{font-size:32px;font-weight:700}} .card .lab{{color:#666;font-size:13px}}
  table{{width:100%;border-collapse:collapse;font-size:12px}}
  th{{background:#f5f7fa;text-align:left;padding:8px 6px;border-bottom:2px solid #dee2e6;font-weight:600}}
  td{{padding:7px 6px;border-bottom:1px solid #e9ecef;vertical-align:top}}
  tr:hover{{background:#f8f9fa}}
  .badge{{display:inline-block;padding:2px 10px;border-radius:12px;font-size:11px;font-weight:600;color:#fff}}
  .badge-h{{background:#dc3545}} .badge-m{{background:#fd7e14}} .badge-l{{background:#28a745}}
  .cve{{display:inline-block;background:#e7f3ff;color:#1a73e8;padding:1px 5px;border-radius:3px;font-size:10px;margin:1px}}
  .bar{{display:flex;height:20px;border-radius:4px;overflow:hidden;margin:8px 0}}
</style></head><body><div class="c">
<div class="h"><h1>Nessus-free 主机漏洞扫描报告</h1>
<div style="opacity:.8;font-size:13px">生成: {datetime.now():%Y-%m-%d %H:%M:%S}</div></div>
<div class="s"><h2>扫描任务概览</h2>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px 24px;font-size:13px">
<div>扫描开始: {rd['start_time']}</div><div>扫描结束: {rd['end_time']}</div>
<div>总时长: {rd['duration_str']}</div><div>目标范围: {rd['target_spec']}</div>
<div>目标IP: {rd['total_ips']}</div><div>存活主机: {rd['alive_hosts']}</div>
<div>线程数: {rd['thread_count']}</div></div></div>
<div class="s"><h2>漏洞统计</h2>
<div class="cards">
<div class="card t"><div class="n" style="color:#2d6aa0">{stats['total']}</div><div class="lab">漏洞总数</div></div>
<div class="card h"><div class="n" style="color:#dc3545">{stats['high']}</div><div class="lab">高危 ({stats['high_pct']:.1f}%)</div></div>
<div class="card m"><div class="n" style="color:#fd7e14">{stats['medium']}</div><div class="lab">中危 ({stats['medium_pct']:.1f}%)</div></div>
<div class="card l"><div class="n" style="color:#28a745">{stats['low']}</div><div class="lab">低危 ({stats['low_pct']:.1f}%)</div></div></div>
<div class="bar"><div style="background:#dc3545;width:{stats['high_pct']:.1f}%"></div>
<div style="background:#fd7e14;width:{stats['medium_pct']:.1f}%"></div>
<div style="background:#28a745;width:{stats['low_pct']:.1f}%"></div></div>
<h3 style="font-size:15px;color:#666;margin:16px 0 8px">漏洞类型分布</h3>
<table style="width:60%"><tr><th>类型</th><th>数量</th><th>占比</th></tr>'''
    for vt, cnt in stats['type_count'].most_common():
        pct = cnt / stats['total'] * 100 if stats['total'] > 0 else 0
        html += f'<tr><td>{vt}</td><td>{cnt}</td><td>{pct:.1f}%</td></tr>'
    html += '''</table></div>
<div class="s"><h2>漏洞详情 (按风险排序)</h2>
<table><tr><th>#</th><th>IP</th><th>端口</th><th>漏洞名称</th><th>风险</th><th>类型</th><th>CVE</th><th>描述</th></tr>'''
    for i, v in enumerate(stats['sorted_vulns'], 1):
        sc = 'h' if v['severity_level'] == '高危' else ('m' if v['severity_level'] == '中危' else 'l')
        cv = ''.join(f'<span class="cve">{c}</span>' for c in v.get('cve', [])[:3]) or '-'
        html += (f'<tr><td>{i}</td><td><code>{v["ip"]}</code></td>'
                 f'<td>{v["port"]}/{v["protocol"]}</td><td>{v["plugin_name"]}</td>'
                 f'<td><span class="badge badge-{sc}">{v["severity_level"]}</span></td>'
                 f'<td>{v["vuln_type"]}</td><td>{cv}</td><td style="max-width:280px">{(v["description"])[:140]}</td></tr>')
    html += f'</table></div><div style="text-align:center;color:#999;font-size:11px;padding:16px">报告自动生成 | {datetime.now():%Y-%m-%d %H:%M:%S}</div></div></body></html>'
    with open(path, 'w', encoding='utf-8') as f:
        f.write(html)
    return path

def generate_word(rd, stats, path):
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor, Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH

    doc = Document()
    style = doc.styles['Normal']; style.font.size = Pt(11)

    h = doc.add_heading('Nessus-free 主机漏洞扫描报告', 0)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph(f'生成时间: {datetime.now():%Y-%m-%d %H:%M:%S}').alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph()

    doc.add_heading('一、扫描任务概览', 1)
    info = [
        ('扫描开始', rd['start_time']), ('扫描结束', rd['end_time']),
        ('总时长', rd['duration_str']), ('目标范围', rd['target_spec']),
        ('目标IP数', str(rd['total_ips'])), ('存活主机', str(rd['alive_hosts'])),
        ('线程数', str(rd['thread_count'])),
    ]
    t = doc.add_table(rows=len(info), cols=2, style='Light Grid Accent 1')
    for i, (k, v) in enumerate(info):
        t.rows[i].cells[0].text = k; t.rows[i].cells[1].text = v
        t.rows[i].cells[0].width = Cm(3.5)

    doc.add_paragraph()
    doc.add_heading('二、漏洞统计汇总', 1)
    doc.add_heading('2.1 风险等级统计', 2)
    p = doc.add_paragraph()
    p.add_run(f'漏洞总数: {stats["total"]}  ').bold = True
    p.add_run(f'高危: {stats["high"]} ({stats["high_pct"]:.1f}%)  |  ')
    p.add_run(f'中危: {stats["medium"]} ({stats["medium_pct"]:.1f}%)  |  ')
    p.add_run(f'低危: {stats["low"]} ({stats["low_pct"]:.1f}%)')

    doc.add_heading('2.2 漏洞类型统计', 2)
    tt = doc.add_table(rows=len(stats['type_count']) + 1, cols=3, style='Light Grid Accent 1')
    for j, hh in enumerate(['类型', '数量', '占比']):
        tt.rows[0].cells[j].text = hh
        tt.rows[0].cells[j].paragraphs[0].runs[0].bold = True
    for i, (vt, cnt) in enumerate(stats['type_count'].most_common(), 1):
        pct = cnt / stats['total'] * 100 if stats['total'] > 0 else 0
        tt.rows[i].cells[0].text = vt; tt.rows[i].cells[1].text = str(cnt); tt.rows[i].cells[2].text = f'{pct:.1f}%'

    doc.add_paragraph()
    doc.add_heading('三、漏洞详情列表', 1)
    doc.add_paragraph(f'共 {stats["total"]} 个漏洞，按风险等级从高到低排序。')
    headers = ['#', 'IP', '端口', '漏洞名称', '风险', '类型', 'CVE', '描述']
    dt = doc.add_table(rows=1, cols=8, style='Light Grid Accent 1')
    for j, hh in enumerate(headers):
        dt.rows[0].cells[j].text = hh
        for r in dt.rows[0].cells[j].paragraphs[0].runs:
            r.bold = True; r.font.size = Pt(8)

    for i, v in enumerate(stats['sorted_vulns'], 1):
        row = dt.add_row()
        cves = ', '.join(v.get('cve', [])[:3]) if v.get('cve') else '-'
        data = [str(i), v['ip'], f"{v['port']}/{v['protocol']}", v['plugin_name'][:60],
                v['severity_level'], v['vuln_type'], cves, v['description'][:100]]
        for j, val in enumerate(data):
            row.cells[j].text = val
            for r in row.cells[j].paragraphs[0].runs:
                r.font.size = Pt(8)

    doc.add_paragraph()
    doc.add_paragraph(f'--- 报告结束 ---  {datetime.now():%Y-%m-%d %H:%M:%S}')
    doc.save(path)
    return path

# 控制台输出 
BANNER = r"""
 漏洞扫描
"""

def console_summary(rd, stats):
    t = stats['total']
    print(f"\n{'='*58}\n  【扫描汇总统计】\n{'='*58}")
    print(f"  时间: {rd['start_time']} → {rd['end_time']}  耗时: {rd['duration_str']}")
    print(f"  目标: {rd['target_spec']}  总数:{rd['total_ips']}  存活:{rd['alive_hosts']}  线程:{rd['thread_count']}")
    print(f"  {'-'*54}")
    print(f"  漏洞总数: {t}    高危: {stats['high']}({stats['high_pct']:.1f}%)  "
          f"中危: {stats['medium']}({stats['medium_pct']:.1f}%)  低危: {stats['low']}({stats['low_pct']:.1f}%)")
    print(f"  {'-'*54}")
    print("  漏洞类型分布:")
    for vt, cnt in stats['type_count'].most_common():
        print(f"    {vt:10s}: {cnt:4d} ({cnt/t*100:.1f}%)" if t > 0 else f"    {vt:10s}: 0")
    print(f"{'='*58}\n")

def console_table(vulns, high_only=False):
    from tabulate import tabulate
    if high_only:
        vulns = [v for v in vulns if v['severity_level'] == '高危']
        print(f"\n  [仅显示高危漏洞，共 {len(vulns)} 条]\n")
    sorted_v = sorted(vulns, key=sev_order)
    if not sorted_v:
        print("  (无记录)\n"); return
    data = [[i, v['ip'], f"{v['port']}/{v['protocol']}", v['severity_level'],
             v['vuln_type'], v['plugin_name'][:48],
             ', '.join(v.get('cve', [])[:2]) or '-']
            for i, v in enumerate(sorted_v, 1)]
    print(tabulate(data, headers=['#', 'IP', '端口', '风险', '类型', '漏洞名称', 'CVE'],
                   tablefmt='grid', maxcolwidths=[4, 14, 8, 5, 10, 40, 18]))
    print(f"\n  共 {len(sorted_v)} 条记录\n")

#  CLI主入口 
def main():
    global SIMULATION_MODE
    print(BANNER)

    parser = argparse.ArgumentParser(description='Nessus-free 主机漏洞扫描调度程序 v3.0 (基于Nmap+内置漏洞库)',
                                     formatter_class=argparse.RawDescriptionHelpFormatter
                                   )
    parser.add_argument('-t', '--target', required=True, help='目标: 单IP / IP范围(192.168.1.1-50) / CIDR(192.168.1.0/24)')
    parser.add_argument('--threads', type=int, default=DEFAULT_THREADS, help=f'并发线程数({DEFAULT_THREADS})')
    parser.add_argument('--timeout', type=int, default=DEFAULT_TIMEOUT, help=f'单主机超时秒({DEFAULT_TIMEOUT})')
    parser.add_argument('--export', choices=['text', 'html', 'word', 'all'], help='导出格式')
    parser.add_argument('-o', '--output', help='输出文件路径(不含扩展名)')
    parser.add_argument('--high-only', action='store_true', help='仅显示高危漏洞')
    parser.add_argument('--no-details', action='store_true', help='不输出漏洞详情表格')
    args = parser.parse_args()

    # 解析目标
    try:
        ips = parse_targets(args.target)
    except ValueError as e:
        print(f"[错误] 目标解析失败: {e}"); sys.exit(1)
    print(f"[解析] {args.target} → {len(ips)} 个目标IP")

    # 执行扫描
    scheduler = ScannerScheduler(max_workers=args.threads, timeout=args.timeout)
    start_dt = datetime.now()
    try:
        results = scheduler.run(ips)
    except KeyboardInterrupt:
        print("\n[中断] 用户取消"); sys.exit(0)
    end_dt = datetime.now()

    # 汇总
    all_vulns = []
    alive_count = 0
    for r in results.values():
        if r['alive']: alive_count += 1
        all_vulns.extend(r['vulns'])

    sev_c = Counter(v['severity_level'] for v in all_vulns)
    type_c = Counter(v['vuln_type'] for v in all_vulns)
    total = len(all_vulns)
    stats = {
        'total': total,
        'high': sev_c.get('高危', 0), 'medium': sev_c.get('中危', 0), 'low': sev_c.get('低危', 0),
        'high_pct': sev_c.get('高危', 0) / total * 100 if total > 0 else 0,
        'medium_pct': sev_c.get('中危', 0) / total * 100 if total > 0 else 0,
        'low_pct': sev_c.get('低危', 0) / total * 100 if total > 0 else 0,
        'type_count': type_c,
        'sorted_vulns': sorted(all_vulns, key=sev_order),
    }
    rd = {
        'start_time': start_dt.strftime('%Y-%m-%d %H:%M:%S'),
        'end_time': end_dt.strftime('%Y-%m-%d %H:%M:%S'),
        'duration_str': fmt_dur((end_dt - start_dt).total_seconds()),
        'target_spec': args.target, 'total_ips': len(ips),
        'alive_hosts': alive_count, 'thread_count': args.threads,
    }

    console_summary(rd, stats)
    if not args.no_details and all_vulns:
        console_table(all_vulns, high_only=args.high_only)

    # 导出报告
    if args.export:
        if not args.output:
            print("[错误] --export 需配合 -o 指定输出路径"); sys.exit(1)
        exts = {'text': 'txt', 'html': 'html', 'word': 'docx'}
        fmts = list(exts) if args.export == 'all' else [args.export]
        for fmt in fmts:
            path = f"{args.output}.{exts[fmt]}"
            try:
                {'text': generate_text, 'html': generate_html, 'word': generate_word}[fmt](rd, stats, path)
                print(f"[报告] {fmt.upper()} → {os.path.abspath(path)}")
            except Exception as e:
                print(f"[错误] {fmt}报告生成失败: {e}")

    ok = sum(1 for r in results.values() if r['success'])
    print(f"\n{'='*58}\n  完成: {ok}/{len(ips)} 成功 | 总漏洞: {total}\n{'='*58}\n")

if __name__ == '__main__':
    main()
