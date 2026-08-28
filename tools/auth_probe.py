#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import ipaddress
import json
import os
import secrets
import subprocess
import threading
import time
from pathlib import Path

import psutil

PAE_GROUP = bytes.fromhex("0180c2000003")
RUIJIE_GROUP = bytes.fromhex("01d0f8000003")
ETH_P_PAE = b"\x88\x8e"
HEADER_DNS = bytes((202, 115, 39, 9))
CAMPUS_DNS = bytes((202, 115, 39, 6))


def log(message):
    line = f"{time.strftime('%H:%M:%S')}  {message}"
    print(line, flush=True)
    with LOG_PATH.open("a", encoding="utf-8") as stream:
        stream.write(line + "\n")


def pick_iface(requested):
    if requested:
        return requested
    for name, status in psutil.net_if_stats().items():
        low = name.lower()
        if status.isup and not any(x in low for x in ("wlan", "wi-fi", "virtual", "bluetooth")):
            for address in psutil.net_if_addrs().get(name, []):
                if address.family == psutil.AF_LINK and len(address.address.split(":")) == 6:
                    return name
    raise RuntimeError("未找到已连接的有线网卡")


def iface_values(iface):
    mac = None
    ip = bytes(4)
    mask = bytes(4)
    for address in psutil.net_if_addrs().get(iface, []):
        if address.family == psutil.AF_LINK:
            mac = bytes.fromhex(address.address.replace(":", "").replace("-", ""))
        elif getattr(address.family, "value", address.family) == 2:
            ip = bytes(map(int, address.address.split(".")))
            mask = bytes(map(int, address.netmask.split(".")))
    if not mac:
        raise RuntimeError(f"无法获取 {iface} 的 MAC")

    command = (
        "$alias='"
        + iface.replace("'", "''")
        + "'; $c=Get-NetIPConfiguration -InterfaceAlias $alias; "
        + "$v6=Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue; "
        + "$r6=Get-NetRoute -InterfaceAlias $alias -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Select-Object -First 1; "
        + "[pscustomobject]@{Gateway=$c.IPv4DefaultGateway.NextHop; "
        + "V6Gateway=$r6.NextHop; "
        + "V6Local=($v6 | Where-Object {$_.IPAddress -like 'fe80::*'} | Select-Object -First 1 -ExpandProperty IPAddress); "
        + "V6Global=($v6 | Where-Object {$_.IPAddress -notlike 'fe80::*'} | Select-Object -First 1 -ExpandProperty IPAddress)} | ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    values = json.loads(result.stdout)
    gateway_text = values.get("Gateway") or "0.0.0.0"
    gateway = bytes(map(int, gateway_text.split(".")))
    to_v6 = lambda value: ipaddress.IPv6Address((value or "::").split("%", 1)[0]).packed
    return (
        mac,
        ip,
        mask,
        gateway,
        to_v6(values.get("V6Gateway")),
        to_v6(values.get("V6Local")),
        to_v6(values.get("V6Global")),
    )


def reverse_not(value):
    result = 0
    for _ in range(8):
        result = (result << 1) | (value & 1)
        value >>= 1
    return (~result) & 0xff


def network_header(ip, mask, gateway):
    raw = bytearray(23)
    raw[2:5] = b"\x13\x11\x01"
    raw[5:9] = bytes(4)  # DHCP 模式与官方包一致，不上报租约 IP
    raw[9:13] = mask
    raw[13:17] = gateway
    raw[17:21] = HEADER_DNS
    crc = 0
    for value in raw[:21]:
        crc ^= value << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xffff if crc & 0x8000 else (crc << 1) & 0xffff
    raw[21:23] = crc.to_bytes(2, "big")
    return bytes(map(reverse_not, raw))


def executable_code(path):
    image = Path(path).read_bytes()
    pe = int.from_bytes(image[0x3c:0x40], "little")
    if image[pe:pe + 4] != b"PE\0\0":
        raise RuntimeError("8021x.exe PE 头无效")
    count = int.from_bytes(image[pe + 6:pe + 8], "little")
    optional_size = int.from_bytes(image[pe + 20:pe + 22], "little")
    first = pe + 24 + optional_size
    for index in range(count):
        header = first + index * 40
        size = int.from_bytes(image[header + 16:header + 20], "little")
        offset = int.from_bytes(image[header + 20:header + 24], "little")
        flags = int.from_bytes(image[header + 36:header + 40], "little")
        if flags & (0x20000000 | 0x20):
            return image[offset:offset + size]
    raise RuntimeError("8021x.exe 中没有可执行代码段")


def v2_value(seed, code, mode):
    if mode == "random":
        return secrets.token_hex(16).encode()
    if mode == "zero":
        return b"0" * 32
    part = len(code) // 8
    table = bytearray(144)
    for index in range(8):
        digest = hashlib.md5(seed + code[index * part:(index + 1) * part]).digest()
        table[index * 18] = seed[index * 2]
        table[index * 18 + 1:index * 18 + 17] = digest
        table[index * 18 + 17] = seed[index * 2 + 1]
    return hashlib.md5(table).hexdigest().encode()


def private_password(identity, password, seed):
    mask = hashlib.md5(identity + seed).digest()
    plain = password[:16].ljust(16, b"\0")
    return bytes(a ^ b for a, b in zip(plain, mask))


def add_property(buffer, kind, value):
    buffer += bytes((0x1a, len(value) + 8))
    buffer += b"\0\0\x13\x11" + bytes((kind, len(value) + 2)) + value


def padded(value, size):
    return value[:size].ljust(size, b"\0")


def private_trailer(
    stage, mac, ip, mask, gateway, ipv6_gateway, ipv6_local, ipv6_global,
    identity, password, seed, service, code, v2_mode, session_fingerprint,
):
    seed = seed[:16].ljust(16, b"\0")
    result = bytearray(network_header(ip, mask, gateway))
    result += b"\0\0\x13\x11" + padded(b"8021x.exe", 32)
    result += b"\x06\x52\0\0"
    result += bytes((0x2d if stage == "identity" else 1,))
    result += b"\0\0\x13\x11\0\0"
    block_length_at = len(result) - 2

    fingerprint = v2_value(seed, code, v2_mode) if stage == "md5" else session_fingerprint
    add_property(result, 0x17, fingerprint)
    add_property(result, 0x18, b"\0\0\0\1")
    add_property(result, 0x2d, mac)
    add_property(result, 0x2f, private_password(identity, password, seed))
    add_property(result, 0x35, b"\2")
    add_property(result, 0x36, ipv6_gateway)
    add_property(result, 0x38, ipv6_local)
    add_property(result, 0x4e, ipv6_global)
    # 官方 Start 为全零；Identity/MD5 是 56CF40 对运行时代码区计算的 128B 完整性值。
    # 该算法尚未完成，先显式置零，避免把随机值误当成兼容实现。
    add_property(result, 0x4d, bytes(128))
    add_property(result, 0x39, padded(service.encode("gbk"), 32))
    add_property(result, 0x54, padded(b"Static:AB45A862", 64))
    add_property(result, 0x62, b"\0")
    add_property(result, 0x6b, b"\0")
    add_property(result, 0x7e, b"\0\0\1\0\0\x0c\0\0")
    add_property(result, 0x70, b"\x40")
    add_property(result, 0x6f, b"\0")
    add_property(result, 0x79, b"\2")
    add_property(result, 0x76, b"202.115.39.6")
    result[block_length_at:block_length_at + 2] = (len(result) - block_length_at - 2).to_bytes(2, "big")
    return bytes(result)


def eapol(dst, src, packet_type, body=b""):
    return dst + src + ETH_P_PAE + bytes((1, packet_type)) + len(body).to_bytes(2, "big") + body


def eap_response(ident, method, value):
    body = bytes((2, ident)) + (5 + len(value)).to_bytes(2, "big") + bytes((method,)) + value
    return body


def main():
    from scapy.all import AsyncSniffer, Ether, sendp, wrpcap

    parser = argparse.ArgumentParser()
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--service", default="电信出口")
    parser.add_argument("--iface")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--v2", choices=("mentohust", "random", "zero"), default="random")
    parser.add_argument("--client", default=r"E:\Ruijie Networks\Ruijie Supplicant\8021x.exe")
    parser.add_argument("--log", default=str(Path.home() / "Desktop" / "scu_python_probe.log"))
    parser.add_argument("--pcap", default=str(Path.home() / "Desktop" / "scu_python_probe.pcap"))
    args = parser.parse_args()

    global LOG_PATH
    LOG_PATH = Path(args.log)
    LOG_PATH.write_text("", encoding="utf-8")
    user = args.user or os.environ.get("SCU_AUTH_USER") or input("测试账号: ").strip()
    password_text = args.password or os.environ.get("SCU_AUTH_PASSWORD") or getpass.getpass("测试密码: ")
    identity = user.split("@", 1)[0].encode("utf-8")
    password = password_text.encode("utf-8")
    iface = pick_iface(args.iface)
    mac, ip, mask, gateway, ipv6_gateway, ipv6_local, ipv6_global = iface_values(iface)
    code = executable_code(args.client) if args.v2 == "mentohust" else b""
    session_fingerprint = secrets.token_hex(16).upper().encode()
    done = threading.Event()
    result = {"value": "timeout"}

    log(f"接口={iface} MAC={mac.hex(':')} service={args.service} V2={args.v2}")
    log(f"网络 IP={ip.hex('.')} MASK={mask.hex('.')} GW={gateway.hex('.')}")

    def transmit(frame, label):
        sendp(Ether(frame), iface=iface, verbose=False)
        log(f"> {label} len={len(frame)} dst={frame[:6].hex(':')}")

    def receive(packet):
        raw = bytes(packet)
        if len(raw) < 18 or raw[12:14] != ETH_P_PAE or raw[6:12] == mac:
            return
        packet_type = raw[15]
        eapol_length = int.from_bytes(raw[16:18], "big")
        if packet_type != 0 or eapol_length < 4:
            log(f"< EAPOL type={packet_type} len={eapol_length}")
            return
        body = raw[18:18 + eapol_length]
        code_value, ident = body[0], body[1]
        eap_length = int.from_bytes(body[2:4], "big")
        method = body[4] if code_value in (1, 2) and eap_length >= 5 else 0
        log(f"< EAP code={code_value} id={ident} method={method} len={eap_length} src={raw[6:12].hex(':')}")

        if code_value == 1 and method == 1:
            response = eap_response(ident, 1, identity)
            frame = eapol(raw[6:12], mac, 0, response)
            frame += private_trailer(
                "identity", mac, ip, mask, gateway, ipv6_gateway, ipv6_local, ipv6_global,
                identity, password, b"", args.service, code, args.v2, session_fingerprint,
            )
            transmit(frame, "Response Identity")
        elif code_value == 1 and method == 4 and len(body) >= 6:
            value_size = body[5]
            challenge = body[6:6 + value_size]
            digest = hashlib.md5(bytes((ident,)) + password + challenge).digest()
            response = eap_response(ident, 4, bytes((16,)) + digest + identity)
            frame = eapol(raw[6:12], mac, 0, response)
            frame += private_trailer(
                "md5", mac, ip, mask, gateway, ipv6_gateway, ipv6_local, ipv6_global,
                identity, password, challenge, args.service, code, args.v2, session_fingerprint,
            )
            transmit(frame, f"Response MD5 challenge={challenge.hex()} v2={v2_value(challenge, code, args.v2).decode()}")
        elif code_value == 3:
            result["value"] = "success"
            log("认证成功 EAP-Success")
            done.set()
        elif code_value == 4:
            result["value"] = "failure"
            log(f"认证失败 payload={body[4:eap_length].hex()}")
            done.set()

    sniffer = AsyncSniffer(iface=iface, filter="ether proto 0x888e", prn=receive, store=True)
    sniffer.start()
    time.sleep(0.3)
    try:
        start = eapol(PAE_GROUP, mac, 1)
        transmit(start, "Standard Start")
        vendor = eapol(RUIJIE_GROUP, mac, 1)
        vendor += private_trailer(
            "start", mac, ip, mask, gateway, ipv6_gateway, ipv6_local, ipv6_global,
            identity, password, b"", args.service, code, args.v2, session_fingerprint,
        )
        transmit(vendor, "Ruijie Start")
        done.wait(args.timeout)
    finally:
        packets = sniffer.stop()
        wrpcap(args.pcap, packets)
        log(f"抓包已保存: {args.pcap}")
    log(f"结果={result['value']}")
    raise SystemExit(0 if result["value"] == "success" else 1)


if __name__ == "__main__":
    main()
