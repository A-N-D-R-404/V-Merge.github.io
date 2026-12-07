#!/usr/bin/env python3
"""
V-Merge AI Checker: проверка конфигов на доступ к ИИ-сервисам и генерация happ-ссылки.
"""
import base64
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil
import requests
import yaml

# ============================================================
# Пути
# ============================================================
ROOT = Path(__file__).resolve().parent.parent
CONF_PATH = ROOT / "scripts" / "config.json"
SOURCE_MERGED_URL = (
    "https://raw.githubusercontent.com/A-N-D-R-404/V-Merge.github.io/refs/heads/main/output/merged.txt"
)
LOCAL_MERGED_PATH = ROOT / "output" / "merged.txt"

# Выходные файлы для ИИ
OUT_AI_PLAIN = ROOT / "output" / "merged_ai.txt"
OUT_AI_B64 = ROOT / "output" / "merged_ai.base64.txt"
OUT_AI_HAPP = ROOT / "output" / "happ_link_ai.json"

XRAY_BIN = ROOT / "xray" / "xray"
HY2_BIN = ROOT / "hy2" / "hysteria"
XRAY_TMP_DIR = ROOT / "xray"
HY2_TMP_DIR = ROOT / "hy2"

UA_BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

# ============================================================
# Настройки проверки ИИ
# ============================================================
TH_MAX_WORKER = 8  
AI_CHECK_TIMEOUT = 15  
PROXY_TCP_TIMEOUT = 3.0
XRAY_STARTUP_TIMEOUT = 10.0

AI_REQUIRE_MODE = "any" 
AI_TARGETS = ("chatgpt", "gemini", "claude")

APPEND_AI_TAG = True

# Маркеры блокировок (включая русские)
GEO_BLOCK_MARKERS = (
    "unsupported_country",
    "not available in your country",
    "not available in your region",
    "service is not available in your country",
    "you do not have access to chatgpt.com",
    "your account was flagged",
    "claude.ai is not available",
    "unavailable in your region",
    "эта страна не поддерживается",
    "сервис недоступен в вашей стране"
)

# ============================================================
# Управление процессами
# ============================================================
class ProcessManager:
    def __init__(self):
        self.active_processes: Dict[str, int] = {}
        self.lock = threading.Lock()

    def add_process(self, name: str, pid: int):
        with self.lock:
            self.active_processes[name] = pid

    def stop_process(self, name: str):
        with self.lock:
            pid_to_stop = self.active_processes.pop(name, None)
        if not pid_to_stop:
            return
        try:
            if psutil.pid_exists(pid_to_stop):
                os.kill(pid_to_stop, signal.SIGTERM)
                time.sleep(0.5)
                if psutil.pid_exists(pid_to_stop):
                    os.kill(pid_to_stop, signal.SIGKILL)
        except Exception:
            pass

    def stop_all(self):
        with self.lock:
            names = list(self.active_processes.keys())
        for name in names:
            self.stop_process(name)

process_manager = ProcessManager()

# ============================================================
# Парсер конфигов
# ============================================================
@dataclass
class ConfigParams:
    protocol: str
    address: str
    port: int
    security: Optional[str] = ""
    encryption: Optional[str] = "none"
    header_type: Optional[str] = "none"
    network: Optional[str] = "tcp"
    flow: Optional[str] = ""
    sni: Optional[str] = ""
    fp: Optional[str] = ""
    alpn: Optional[str] = None
    pbk: Optional[str] = ""
    sid: Optional[str] = ""
    spx: Optional[str] = ""
    tag: Optional[str] = ""
    id: Optional[str] = ""
    type: Optional[str] = "tcp"
    alter_id: Optional[Any] = 0
    mode: Optional[str] = None
    host: Optional[str] = None
    path: Optional[str] = None
    scy: Optional[str] = ""
    socks_user: Optional[str] = ""
    ss_method: Optional[str] = "chacha20-poly1305"
    ss_password: Optional[str] = ""
    hy2_insecure: Any = False
    hy2_obfs_password: Optional[str] = ""
    hy2_hop_interval: Any = 30
    hy2_pinsha256: Optional[str] = ""
    hy2_obfs: Optional[str] = ""
    wg_reserved: Optional[str] = ""
    wg_public_key: Optional[str] = ""
    wg_endpoint: Optional[str] = ""
    wg_secret_key: Optional[str] = ""
    wg_keep_alive: Optional[int] = 10
    wg_mtu: Optional[int] = 0
    wg_address: Optional[str] = ""
    wnoise: Optional[str] = "quic"
    wnoisecount: Optional[str] = "15"
    wnoisedelay: Optional[str] = "1-3"
    wpayloadsize: Optional[str] = "1-8"

def _parse_query_params(query: str) -> Dict[str, str]:
    params: Dict[str, str] = {}
    for pair in query.split("&"):
        if "=" in pair:
            key, value = pair.split("=", 1)
            params[key] = urllib.parse.unquote(value)
    return params

def _extract_host_port_from_uri(uri: str) -> Tuple[str, int]:
    parsed = urllib.parse.urlparse(uri)
    if parsed.hostname and parsed.port:
        return parsed.hostname.strip("[]"), int(parsed.port)
    if "@" in uri:
        after = uri.split("@", 1)[1]
        host_port = after.split("/", 1)[0].split("?", 1)[0].strip()
        if host_port.startswith("["):
            end_bracket = host_port.find("]")
            if end_bracket != -1:
                host = host_port[1:end_bracket]
                rest = host_port[end_bracket + 1 :]
                if rest.startswith(":") and rest[1:].isdigit():
                    return host, int(rest[1:])
        elif ":" in host_port:
            h, p = host_port.rsplit(":", 1)
            if p.isdigit():
                return h.strip(), int(p)
    return "", 0

def parse_config_params(config: str) -> ConfigParams:
    config = urllib.parse.unquote(config.strip())
    main_config, _, tag = config.partition("#")
    tag = urllib.parse.unquote(tag)

    protocol = next((p for p in ["vless", "vmess", "trojan", "hy2", "hysteria2", "ss", "socks", "wireguard"] if main_config.startswith(p + "://")), None)
    if not protocol:
        raise ValueError("Неизвестный протокол")

    common: Dict[str, Any] = {"protocol": protocol, "tag": tag}
    addr, port = _extract_host_port_from_uri(main_config)

    if protocol in ("vless", "trojan"):
        user_info = ""
        if "@" in main_config:
            prefix = main_config.split("@", 1)[0]
            user_info = prefix.split("://", 1)[1] if "://" in prefix else prefix
        common.update({"id": user_info if protocol == "vless" else "", "address": addr, "port": port})
    elif protocol == "wireguard":
        secret_key = ""
        if "@" in main_config:
            prefix = main_config.split("@", 1)[0]
            secret_key = prefix.split("://", 1)[1] if "://" in prefix else prefix
        common.update({"wg_secret_key": secret_key, "address": addr, "port": port})
    elif protocol in ("hy2", "hysteria2"):
        pwd = ""
        if "@" in main_config:
            prefix = main_config.split("@", 1)[0]
            pwd = prefix.split("://", 1)[1] if "://" in prefix else prefix
        common.update({"ss_password": pwd, "address": addr, "port": port})
    else:
        common.update({"address": addr, "port": port})

    if protocol == "vless":
        query = main_config.split("?", 1)[1] if "?" in main_config else ""
        p = _parse_query_params(query)
        typ = p.get("type", "tcp")
        host_params = {"tcp": p.get("host"), "ws": p.get("host"), "h2": p.get("host"), "httpupgrade": p.get("host"), "xhttp": p.get("host"), "splithttp": p.get("host"), "quic": p.get("quicSecurity"), "grpc": p.get("authority")}
        path_params = {"ws": p.get("path"), "h2": p.get("path"), "httpupgrade": p.get("path"), "splithttp": p.get("path"), "xhttp": p.get("path"), "kcp": p.get("seed"), "grpc": p.get("serviceName"), "quic": p.get("key")}
        return ConfigParams(**common, security=p.get("security", ""), encryption=p.get("encryption", "none"), type=typ, host=host_params.get(typ), path=path_params.get(typ), flow=p.get("flow", ""), sni=p.get("sni", ""), fp=p.get("fp", ""), alpn=p.get("alpn"), pbk=p.get("pbk", ""), sid=p.get("sid", ""), spx=p.get("spx", ""), mode=p.get("mode"))

    if protocol == "vmess":
        try:
            encoded = main_config.split("://")[1]
            encoded += "=" * (-len(encoded) % 4)
            vm = json.loads(base64.b64decode(encoded).decode("utf-8"))
        except Exception:
            raise ValueError("Битый vmess-конфиг")
        return ConfigParams(protocol="vmess", address=str(vm.get("add", "")).strip("[]"), port=int(vm.get("port", 0)), tag=vm.get("ps", ""), security=vm.get("tls", ""), id=vm.get("id", ""), alter_id=int(vm.get("aid", 0)), scy=vm.get("scy", ""), sni=vm.get("sni", ""), fp=vm.get("fp", ""), type=vm.get("net", "tcp"), host=vm.get("host"), path=vm.get("path"), alpn=vm.get("alpn"), mode=vm.get("mode"))

    if protocol == "trojan":
        query = main_config.split("?", 1)[1] if "?" in main_config else ""
        p = _parse_query_params(query)
        pwd = ""
        if "@" in main_config:
            prefix = main_config.split("@", 1)[0]
            pwd = prefix.split("://", 1)[1] if "://" in prefix else prefix
        typ = p.get("type", "tcp")
        host_params = {"tcp": p.get("host"), "ws": p.get("host"), "h2": p.get("host"), "httpupgrade": p.get("host"), "xhttp": p.get("host"), "splithttp": p.get("host"), "quic": p.get("quicSecurity"), "grpc": p.get("authority")}
        path_params = {"ws": p.get("path"), "h2": p.get("path"), "httpupgrade": p.get("path"), "splithttp": p.get("path"), "xhttp": p.get("path"), "kcp": p.get("seed"), "grpc": p.get("serviceName"), "quic": p.get("key")}
        return ConfigParams(**common, security="tls", ss_password=pwd, sni=p.get("sni", ""), fp=p.get("fp", ""), alpn=p.get("alpn"), pbk=p.get("pbk", ""), sid=p.get("sid", ""), type=typ, host=host_params.get(typ), path=path_params.get(typ), spx=p.get("spx", ""), mode=p.get("mode"))

    if protocol in ("hy2", "hysteria2"):
        query = main_config.split("?", 1)[1] if "?" in main_config else ""
        p = _parse_query_params(query)
        return ConfigParams(**common, security="tls", hy2_insecure=p.get("insecure", "0") == "1", hy2_obfs_password=p.get("obfs-password", ""), hy2_hop_interval=int(p.get("hopInterval", 30)), hy2_pinsha256=p.get("pinSHA256", ""), hy2_obfs=p.get("obfs", ""), sni=p.get("sni", common.get("address", "")), alpn=p.get("alpn"))

    if protocol == "ss":
        main_part = main_config.split("ss://", 1)[1].split("#", 1)[0]
        method, password = "chacha20-poly1305", ""
        address, port = common.get("address", ""), common.get("port", 0)
        try:
            if "@" in main_part:
                auth, server = main_part.split("@", 1)
                auth = base64.b64decode(auth + "=" * (-len(auth) % 4)).decode()
                if ":" in auth:
                    method, password = auth.split(":", 1)
                server_clean = server.split("?", 1)[0]
                parsed_addr, parsed_port = _extract_host_port_from_uri(f"ss://{server_clean}")
                if parsed_addr: address = parsed_addr
                if parsed_port: port = parsed_port
            else:
                dec = base64.b64decode(main_part + "=" * (-len(main_part) % 4)).decode()
                if "@" in dec:
                    auth, server = dec.split("@", 1)
                    if ":" in auth:
                        method, password = auth.split(":", 1)
                    server_clean = server.split("?", 1)[0]
                    parsed_addr, parsed_port = _extract_host_port_from_uri(f"ss://{server_clean}")
                    if parsed_addr: address = parsed_addr
                    if parsed_port: port = parsed_port
        except Exception:
            raise ValueError("Битый ss-конфиг")
        common.update({"address": address, "port": port})
        return ConfigParams(**common, ss_method=method, ss_password=password, security="none")

    if protocol == "socks":
        auth = main_config.split("://")[1].split("@")[0]
        try:
            dec = base64.b64decode(auth + "=" * (-len(auth) % 4)).decode()
            user, pwd = dec.split(":", 1)
        except Exception:
            user, pwd = "", ""
        return ConfigParams(**common, socks_user=user, ss_password=pwd, security="none")

    if protocol == "wireguard":
        query = main_config.split("?", 1)[1] if "?" in main_config else ""
        p = _parse_query_params(query)
        return ConfigParams(**common, wg_reserved=p.get("reserved", ""), wg_public_key=p.get("publickey", ""), wg_endpoint=p.get("endpoint", ""), wg_keep_alive=int(p.get("keepalive", 5)), wg_mtu=int(p.get("mtu", 0)), wg_address=p.get("address", ""), wnoise=p.get("wnoise", "quic"), wnoisecount=p.get("wnoisecount", "15"), wnoisedelay=p.get("wnoisedelay", "1-3"), wpayloadsize=p.get("wpayloadsize", "1-8"))

    raise ValueError(f"Неподдерживаемый протокол: {protocol}")

# ============================================================
# Генераторы конфигов Xray / Hysteria
# ============================================================
def build_xray_config(params: ConfigParams, local_port: int) -> str:
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    core = cfg["core"]
    dns_sets = core["dns"]
    mux_sets = core["mux"]
    frag_sets = core["fragment"]
    routing_sets = core["routing_rules"]
    inbound_ports = core["inbound_ports"]
    SOCKS_PORT = inbound_ports["socks"]
    HTTP_PORT = inbound_ports["http"]
    LOGLEVEL = core["log_level"]
    SNIFFING = core["sniffing_enabled"]
    DOMAINSTRATEGY = core["domain_strategy"]
    REMOTEDNS = dns_sets["remote_server"]
    DOMESTICDNS = dns_sets["domestic_server"]
    ENABLELOCALDNS = dns_sets["enabled"]
    ENABLEFAKEDNS = dns_sets["fake_dns_enabled"]
    LOCALDNSPORT = dns_sets["local_port"]
    MUX_ENABLE = mux_sets["enabled"]
    CONCURRENCY = mux_sets["concurrency"]
    FRAGMENT = frag_sets["enabled"]
    PACKETS = frag_sets["packets"]
    LENGTH = frag_sets["length"]
    INTERVAL = frag_sets["interval"]
    ALLOWINCREASE = core["allow_insecure_tls"]

    LOCAL_HOST = f"127.0.0.{local_port}"
    TLS = "tls"
    REALITY = "reality"

    inbounds = [
        {
            "tag": "socks", "port": SOCKS_PORT, "protocol": "socks", "listen": LOCAL_HOST,
            "sniffing": {"enabled": SNIFFING, "destOverride": ["http", "tls"], "routeOnly": False},
            "settings": {"auth": "noauth", "udp": True, "allowTransparent": False},
        },
        {"tag": "http", "port": HTTP_PORT, "protocol": "http", "listen": LOCAL_HOST, "settings": {"userLevel": 8}},
    ]
    if ENABLELOCALDNS:
        inbounds.append({"tag": "dns-in", "listen": LOCAL_HOST, "port": LOCALDNSPORT, "protocol": "dokodemo-door", "settings": {"address": "8.8.8.8", "network": "tcp,udp", "port": 53}})

    stream: Dict[str, Any] = {"network": params.type or "tcp", "security": params.security or ""}
    if params.type == "tcp":
        header: Dict[str, Any] = {"type": params.header_type or "none"}
        if params.header_type == "http" and params.host:
            header["request"] = {"path": [params.path or "/"], "headers": {"Host": [params.host]}}
        stream["tcpSettings"] = {"header": header}
    elif params.type == "ws":
        stream["wsSettings"] = {"path": params.path or "/", "headers": {"Host": params.host or ""}}
    elif params.type == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": params.path or "/", "host": params.host or ""}
    elif params.type == "xhttp":
        stream["xhttpSettings"] = {"path": params.path or "/", "host": params.host or "", "mode": params.mode}
    elif params.type == "splithttp":
        stream["splithttpSettings"] = {"path": params.path or "/", "host": params.host or ""}
    elif params.type == "h2":
        stream["httpSettings"] = {"path": params.path or "/", "host": [params.host] if params.host else []}
    elif params.type == "quic":
        stream["quicSettings"] = {"security": params.host or "none", "key": params.path or "", "header": {"type": params.header_type or "none"}}
    elif params.type == "grpc":
        stream["grpcSettings"] = {"serviceName": params.path or "", "authority": params.host or "", "multiMode": params.mode == "multi"}

    tls_settings: Dict[str, Any] = {"allowInsecure": ALLOWINCREASE, "serverName": params.sni or "", "fingerprint": params.fp or ""}
    if params.alpn:
        tls_settings["alpn"] = [a.strip() for a in params.alpn.split(",") if a.strip()]
    if params.security == REALITY:
        tls_settings.update({"publicKey": params.pbk or "", "shortId": params.sid or "", "spiderX": params.spx or ""})
        stream["realitySettings"] = tls_settings
    elif params.security == TLS:
        stream["tlsSettings"] = tls_settings

    if FRAGMENT:
        stream["sockopt"] = {"dialerProxy": "fragment", "tcpKeepAliveIdle": 100, "mark": 255}

    mux = {"enabled": MUX_ENABLE, "concurrency": CONCURRENCY, "xudpConcurrency": CONCURRENCY, "xudpProxyUDP443": ""}

    if params.protocol == "vless":
        outbound = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": params.address, "port": params.port, "users": [{"id": params.id, "security": "auto", "level": 8, "encryption": params.encryption or "none", "flow": params.flow or "", "alterId": 0}]}]}, "mux": mux, "streamSettings": stream}
    elif params.protocol == "vmess":
        outbound = {"tag": "proxy", "protocol": "vmess", "settings": {"vnext": [{"address": params.address, "port": params.port, "users": [{"id": params.id, "security": params.scy or "auto", "level": 8, "encryption": "", "flow": "", "alterId": params.alter_id or 0}]}]}, "mux": mux, "streamSettings": stream}
    elif params.protocol == "trojan":
        outbound = {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": params.address, "port": params.port, "method": "chacha20-poly1305", "ota": False, "level": 8, "password": params.ss_password}]}, "mux": mux, "streamSettings": stream}
    elif params.protocol == "ss":
        sockopt = {"dialerProxy": "fragment", "tcpKeepAliveIdle": 100, "mark": 255} if FRAGMENT else None
        outbound = {"tag": "proxy", "protocol": "shadowsocks", "settings": {"servers": [{"address": params.address, "method": params.ss_method, "port": params.port, "ota": False, "level": 8, "password": params.ss_password}]}, "mux": mux, "streamSettings": {"network": "tcp", "security": "", **({"sockopt": sockopt} if sockopt else {})}}
    elif params.protocol == "socks":
        outbound = {"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": params.address, "port": params.port, "method": params.ss_method, "ota": False, "level": 8, "password": params.ss_password, **({"users": [{"level": 8, "pass": params.ss_password, "user": params.socks_user}]} if params.socks_user or params.ss_password else {})}]}, "mux": mux, "streamSettings": {"network": "tcp", "security": ""}}
    elif params.protocol == "wireguard":
        reserved = [int(x) for x in params.wg_reserved.split(",")] if params.wg_reserved else []
        outbound = {"tag": "proxy", "protocol": "wireguard", "settings": {"address": params.wg_address.split(",") if params.wg_address else [], "mtu": params.wg_mtu, "reserved": reserved, "secretKey": params.wg_secret_key, "wnoise": params.wnoise, "wnoisecount": params.wnoisecount, "wnoisedelay": params.wnoisedelay, "wpayloadsize": params.wpayloadsize, "keepAlive": params.wg_keep_alive, "peers": [{"endpoint": f"{params.wg_endpoint}:{params.port}", "publicKey": params.wg_public_key}]}}
    else:
        raise ValueError(f"Неподдерживаемый протокол для Xray: {params.protocol}")

    outbounds: List[Dict[str, Any]] = [outbound]
    if FRAGMENT:
        outbounds.append({"tag": "fragment", "protocol": "freedom", "settings": {"fragment": {"packets": PACKETS, "length": LENGTH, "interval": INTERVAL}}, "streamSettings": {"sockopt": {"TcpNoDelay": True, "tcpKeepAliveIdle": 100, "mark": 255}}})
    outbounds.append({"tag": "direct", "protocol": "freedom", "settings": {}})
    outbounds.append({"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}})

    dns_servers: List[Any] = [REMOTEDNS]
    if ENABLELOCALDNS and not ENABLEFAKEDNS:
        dns_servers.insert(0, {"address": DOMESTICDNS, "domains": ["geosite:cn"], "expectIPs": ["geoip:cn"], "port": 53})
    elif ENABLELOCALDNS and ENABLEFAKEDNS:
        dns_servers.insert(0, {"address": DOMESTICDNS, "domains": ["geosite:cn"], "expectIPs": ["geoip:cn"], "port": 53})
        dns_servers.insert(1, {"address": "fakedns", "domains": ["geosite:cn"]})

    dns: Dict[str, Any] = {"hosts": {"domain:googleapis.cn": "googleapis.com", "dns.google": ["8.8.8.8", "8.8.4.4"]}, "servers": dns_servers}
    if ENABLELOCALDNS and ENABLEFAKEDNS:
        dns["fakedns"] = {"ipPool": "198.18.0.0/15", "poolSize": 10000}

    rules = []
    for key, tag in (("proxy", "proxy"), ("direct", "direct"), ("block", "block")):
        val = routing_sets.get(key, "")
        if not val: continue
        domains, ips = [], []
        for item in val.split(","):
            item = item.strip()
            if not item: continue
            if any(ch.isdigit() for ch in item) or "geoip" in item: ips.append(item)
            else: domains.append(item)
        if domains: rules.append({"type": "field", "domain": domains, "outboundTag": tag, "enabled": True})
        if ips: rules.append({"type": "field", "ip": ips, "outboundTag": tag, "enabled": True})

    return json.dumps({"log": {"access": "", "error": "", "loglevel": LOGLEVEL}, "dns": dns, "inbounds": inbounds, "outbounds": outbounds, "routing": {"domainStrategy": DOMAINSTRATEGY, "rules": rules}}, indent=4)

def build_hy2_yaml(params: ConfigParams, local_port: int) -> dict:
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    SOCKS_PORT = cfg["core"]["inbound_ports"]["socks"]
    HTTP_PORT = cfg["core"]["inbound_ports"]["http"]
    LOCAL_HOST = f"127.0.0.{local_port}"

    y: Dict[str, Any] = {"server": f"{params.address}:{params.port}", "auth": params.ss_password, "transport": {"type": "udp", "udp": {"hopInterval": f"{params.hy2_hop_interval}s"}}}
    if params.security == "tls":
        tls: Dict[str, Any] = {"insecure": params.hy2_insecure}
        if params.sni: tls["sni"] = params.sni
        if params.hy2_pinsha256: tls["pinSHA256"] = params.hy2_pinsha256
        y["tls"] = tls
    if params.hy2_obfs == "salamander":
        y["obfs"] = {"type": "salamander", "salamander": {"password": params.hy2_obfs_password}}
    y.update({
        "bandwidth": {"up": "20 mbps", "down": "100 mbps"},
        "quic": {"initStreamReceiveWindow": 8388608, "maxStreamReceiveWindow": 8388608, "initConnReceiveWindow": 20971520, "maxConnReceiveWindow": 20971520, "maxIdleTimeout": "30s", "keepAlivePeriod": "10s", "disablePathMTUDiscovery": False},
        "fastOpen": True, "lazy": True,
        "socks5": {"listen": f"{LOCAL_HOST}:{SOCKS_PORT + 2}"},
        "http": {"listen": f"{LOCAL_HOST}:{HTTP_PORT + 2}"},
    })
    return y

def start_xray(conf_path: Path, idx: int) -> subprocess.Popen:
    if not XRAY_BIN.exists(): raise FileNotFoundError(f"Xray не найден: {XRAY_BIN}")
    proc = subprocess.Popen([str(XRAY_BIN), "run", "-c", str(conf_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    process_manager.add_process(f"xray_ai_{idx}", proc.pid)
    return proc

def start_hy2(yaml_path: Path, idx: int) -> subprocess.Popen:
    if not HY2_BIN.exists(): raise FileNotFoundError(f"Hysteria не найден: {HY2_BIN}")
    proc = subprocess.Popen([str(HY2_BIN), "client", "-c", str(yaml_path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    process_manager.add_process(f"hysteria_ai_{idx}", proc.pid)
    return proc

def _get_http_port() -> int:
    with open(CONF_PATH, "r", encoding="utf-8") as f: cfg = json.load(f)
    return cfg["core"]["inbound_ports"]["http"]

def _wait_for_port(host: str, port: int, timeout: float, proc: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None: return False
        try:
            with socket.create_connection((host, port), timeout=0.5): return True
        except OSError: time.sleep(0.2)
    return False

# ============================================================
# Проверки ИИ (УЖЕСТОЧЕННЫЕ)
# ============================================================
def _has_geo_block(text: str, final_url: str = "") -> bool:
    combined = f"{final_url}\n{text}".lower()
    return any(marker in combined for marker in GEO_BLOCK_MARKERS)

def _test_chatgpt(proxies: Dict[str, str]) -> bool:
    headers = {"User-Agent": UA_BROWSER, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8", "Connection": "close"}
    try:
        r_api = requests.get("https://api.openai.com/v1/models", proxies=proxies, headers=headers, timeout=AI_CHECK_TIMEOUT)
        if _has_geo_block(r_api.text, r_api.url): return False
        if r_api.status_code in (200, 401, 429): return True
    except Exception: pass
    return False

def _test_gemini(proxies: Dict[str, str]) -> bool:
    headers = {"User-Agent": UA_BROWSER, "Accept": "text/html,*/*;q=0.8", "Connection": "close"}
    try:
        r = requests.get("https://gemini.google.com/app", proxies=proxies, headers=headers, timeout=AI_CHECK_TIMEOUT, allow_redirects=True)
        final_url = (r.url or "").lower()
        body = (r.text or "").lower()
        if "gemini.google.com/faq" in final_url or "unsupported" in final_url: 
            return False
        if _has_geo_block(body, final_url): 
            return False
        return r.status_code == 200 and ("gemini" in body or "bard" in body)
    except Exception: 
        return False

def _test_claude(proxies: Dict[str, str]) -> bool:
    headers = {"User-Agent": UA_BROWSER, "Accept": "text/html,*/*;q=0.8", "Connection": "close"}
    try:
        r = requests.get("https://claude.ai/login", proxies=proxies, headers=headers, timeout=AI_CHECK_TIMEOUT, allow_redirects=True)
        final_url = (r.url or "").lower()
        body = (r.text or "").lower()
        if _has_geo_block(body, final_url) or "unavailable in your region" in body: 
            return False
        return r.status_code in (200, 403) and "claude" in body
    except Exception: 
        return False

AI_TEST_FUNCTIONS = {"chatgpt": ("GPT", _test_chatgpt), "gemini": ("Gemini", _test_gemini), "claude": ("Claude", _test_claude)}

# ============================================================
# Бейджи
# ============================================================
def append_ai_badge_to_link(link: str, passed_labels: List[str]) -> str:
    if not APPEND_AI_TAG or not passed_labels: 
        return link
    
    # ИЗМЕНЕНО: объединение через ' | '
    badge = f"🤖 {' | '.join(passed_labels)}"
    
    badge_pattern = re.compile(r"\s*\|\s*🤖[^|#]*$")

    if link.startswith("vmess://"):
        try:
            b64 = link[len("vmess://"):]; b64 += "=" * (-len(b64) % 4)
            raw = base64.b64decode(b64).decode("utf-8", errors="ignore")
            data = json.loads(raw)
            old_ps = badge_pattern.sub("", str(data.get("ps") or "").strip()).strip()
            data["ps"] = f"{old_ps} | {badge}" if old_ps else badge
            return "vmess://" + base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode()
        except Exception: 
            return link

    base, sep, raw_tag = link.partition("#")
    old_tag = urllib.parse.unquote(raw_tag).strip() if sep else ""
    old_tag = badge_pattern.sub("", old_tag).strip()
    new_tag = f"{old_tag} | {badge}" if old_tag else badge
    return f"{base}#{urllib.parse.quote(new_tag)}"

def check_one_config_ai(link: str, idx: int, total: int) -> Optional[str]:
    params: Optional[ConfigParams] = None
    local_port = (idx % 50) + 60
    xray_conf_path = XRAY_TMP_DIR / f"ai_check_{idx}.json"
    hy2_yaml_path = HY2_TMP_DIR / f"ai_check_{idx}.yaml"

    try:
        params = parse_config_params(link)
        if not params.address or not params.port: return None

        if params.protocol in ("hy2", "hysteria2"):
            hy2_yaml = build_hy2_yaml(params, local_port)
            with open(hy2_yaml_path, "w", encoding="utf-8") as f: yaml.dump(hy2_yaml, f)
            start_hy2(hy2_yaml_path, idx)
            socks_port = int(hy2_yaml["socks5"]["listen"].split(":")[-1])
            socks_params = ConfigParams(protocol="socks", address=f"127.0.0.{local_port}", port=socks_port)
            xray_conf = build_xray_config(socks_params, local_port)
        else:
            xray_conf = build_xray_config(params, local_port)

        with open(xray_conf_path, "w", encoding="utf-8") as f: f.write(xray_conf)
        xray_proc = start_xray(xray_conf_path, idx)

        local_host = f"127.0.0.{local_port}"
        http_port = _get_http_port()
        if not _wait_for_port(local_host, http_port, XRAY_STARTUP_TIMEOUT, proc=xray_proc): return None

        proxy_url = f"http://{local_host}:{http_port}"
        proxies = {"http": proxy_url, "https": proxy_url}

        passed_labels: List[str] = []
        for target_key in AI_TARGETS:
            entry = AI_TEST_FUNCTIONS.get(target_key)
            if not entry: continue
            label, fn = entry
            if fn(proxies): passed_labels.append(label)
            elif AI_REQUIRE_MODE == "all": break

        is_ok = len(passed_labels) == len(AI_TARGETS) if AI_REQUIRE_MODE == "all" else len(passed_labels) > 0

        if is_ok: return append_ai_badge_to_link(link, passed_labels)
        return None
    except Exception: return None
    finally:
        for p in (xray_conf_path, hy2_yaml_path):
            try: p.unlink()
            except Exception: pass
        if params and params.protocol in ("hy2", "hysteria2"): process_manager.stop_process(f"hysteria_ai_{idx}")
        process_manager.stop_process(f"xray_ai_{idx}")

def load_merged_links(use_local: bool = False) -> List[str]:
    if use_local and LOCAL_MERGED_PATH.exists():
        raw = LOCAL_MERGED_PATH.read_text(encoding="utf-8", errors="ignore")
    else:
        req = urllib.request.Request(SOURCE_MERGED_URL, headers={"User-Agent": UA_BROWSER})
        with urllib.request.urlopen(req, timeout=30) as r: raw = r.read().decode("utf-8", errors="ignore")

    if "://" not in raw:
        cleaned = re.sub(r"\s+", "", raw); cleaned += "=" * (-len(cleaned) % 4)
        try: raw = base64.b64decode(cleaned).decode("utf-8", errors="ignore")
        except Exception: pass
    return [line.strip() for line in raw.splitlines() if "://" in line and not line.startswith("#")]

# ============================================================
# Happ API
# ============================================================
def encrypt_happ_link(raw_url):
    api_url = "https://crypto.happ.su/api-v2.php"
    payload = json.dumps({"url": raw_url}).encode("utf-8")
    req = urllib.request.Request(
        api_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": UA_BROWSER},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            if response.status == 200:
                data = json.loads(response.read().decode("utf-8"))
                encrypted_link = data.get("encrypted_link")
                if encrypted_link and encrypted_link.startswith("happ://crypt5/"):
                    print("[✓] Ссылка Happ для ИИ успешно создана.")
                    return encrypted_link
                else:
                    print(f"[!] API Happ вернул неожиданный ответ: {data}")
                    return None
            else:
                print(f"[!] Ошибка API Happ: HTTP {response.status}")
                return None
    except Exception as e:
        print(f"[!] Ошибка при запросе к API Happ: {e}")
        return None

def main() -> int:
    use_local = "--local" in sys.argv
    links = load_merged_links(use_local=use_local)
    total = len(links)
    if total == 0: return 0

    results_by_idx: Dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=TH_MAX_WORKER) as executor:
        futures = {executor.submit(check_one_config_ai, link, idx, total): idx for idx, link in enumerate(links)}
        for fut in as_completed(futures):
            idx = futures[fut]
            try:
                checked_link = fut.result()
                if checked_link: results_by_idx[idx] = checked_link
            except Exception: pass

    ai_working_links = [results_by_idx[idx] for idx in sorted(results_by_idx.keys())]
    current_time = datetime.now().strftime("%d.%m.%Y %H:%M")
    metadata_header = (
        "#profile-title: V-Merge AI 🤖\n"
        f"#announce: Обновлено: {current_time} | AI-конфигов: {len(ai_working_links)} | Режим: {AI_REQUIRE_MODE}\n"
        "#profile-web-page-url: https://a-n-d-r-404.github.io/V-Merge.github.io/\n"
        "#support-url: https://t.me/V_Merge_VPN\n"
        "#profile-update-interval: 1\n"
    )

    text = metadata_header + "\n".join(ai_working_links)
    if ai_working_links: text += "\n"

    OUT_AI_PLAIN.parent.mkdir(parents=True, exist_ok=True)
    OUT_AI_PLAIN.write_text(text, encoding="utf-8")
    
    b64_text = base64.b64encode(text.encode("utf-8")).decode("utf-8")
    OUT_AI_B64.write_text(b64_text, encoding="utf-8")

    # --- Генерация Happ Link для ИИ ---
    print("[i] Запрос к API Happ для шифрования ИИ-ссылки...")
    raw_ai_url = "https://raw.githubusercontent.com/A-N-D-R-404/V-Merge.github.io/refs/heads/main/output/merged_ai.txt"
    encrypted_link = encrypt_happ_link(raw_ai_url)
    if not encrypted_link:
        encrypted_link = raw_ai_url

    happ_data = {
        "encrypted_link": encrypted_link,
        "updated_at": current_time,
        "config_count": len(ai_working_links)
    }

    OUT_AI_HAPP.write_text(
        json.dumps(happ_data, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )
    
    print(f"\n🎉 Рабочих ИИ: {len(ai_working_links)}")
    print(f"[✓] Сохранено: {OUT_AI_PLAIN.name}")
    print(f"[✓] Сохранено: {OUT_AI_B64.name}")
    print(f"[✓] Сохранено: {OUT_AI_HAPP.name}")
    return 0

if __name__ == "__main__":
    try: sys.exit(main())
    finally: process_manager.stop_all()