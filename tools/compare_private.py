#!/usr/bin/env python3
import argparse
import getpass
import json
import os
import runpy
import subprocess
from pathlib import Path


def capture_frame(tshark, capture, number):
    result = subprocess.run(
        [tshark, "-r", capture, "-Y", f"frame.number == {number}", "-T", "json", "-x"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    packet = json.loads(result.stdout)[0]["_source"]["layers"]
    return bytes.fromhex(packet["frame_raw"][0])


def properties(trailer):
    output = {}
    pos = 70
    while pos + 8 <= len(trailer) and trailer[pos] == 0x1a:
        total = trailer[pos + 1]
        if total < 8 or pos + total > len(trailer):
            break
        kind = trailer[pos + 6]
        length = trailer[pos + 7] - 2
        output[kind] = trailer[pos + 8:pos + 8 + length]
        pos += total
    return output


def main():
    parser = argparse.ArgumentParser(description="离线比较官方与 Python 锐捷私有字段")
    parser.add_argument("--capture", default=str(Path.home() / "Desktop" / "official_eapol.pcapng"))
    parser.add_argument("--tshark", default=r"D:\wireshark\tshark.exe")
    parser.add_argument("--client", default=r"E:\Ruijie Networks\Ruijie Supplicant\8021x.exe")
    parser.add_argument("--iface", default="以太网")
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--service", default="电信出口")
    args = parser.parse_args()

    auth = runpy.run_path(str(Path(__file__).with_name("auth_probe.py")))
    identity = (args.user or os.environ.get("SCU_AUTH_USER") or input("测试账号: ")).split("@", 1)[0].encode()
    password = (args.password or os.environ.get("SCU_AUTH_PASSWORD") or getpass.getpass("测试密码: ")).encode()
    mac, ip, mask, gateway, v6_gateway, v6_local, v6_global = auth["iface_values"](args.iface)
    client_code = auth["executable_code"](args.client)

    packets = {
        "start": (capture_frame(args.tshark, args.capture, 4), 18),
        "identity": (capture_frame(args.tshark, args.capture, 8), 36),
        "md5": (capture_frame(args.tshark, args.capture, 12), 53),
    }
    md5_request = capture_frame(args.tshark, args.capture, 11)
    challenge_size = md5_request[23]
    challenge = md5_request[24:24 + challenge_size]
    official_session = properties(packets["start"][0][packets["start"][1]:])[0x17]

    generated = {}
    for stage in ("start", "identity", "md5"):
        stage_seed = challenge if stage == "md5" else b""
        generated[stage] = auth["private_trailer"](
            stage,
            mac,
            ip,
            mask,
            gateway,
            v6_gateway,
            v6_local,
            v6_global,
            identity,
            password,
            stage_seed,
            args.service,
            client_code,
            "mentohust",
            official_session,
        )

    labels = {
        0x17: "client-check",
        0x18: "dhcp",
        0x2d: "mac",
        0x2f: "password-block",
        0x35: "client-flag",
        0x36: "ipv6-gateway",
        0x38: "ipv6-local",
        0x4e: "ipv6-global",
        0x4d: "runtime-integrity",
        0x39: "service",
        0x54: "client-id",
        0x62: "flag-62",
        0x6b: "flag-6b",
        0x7e: "network-mode",
        0x70: "client-mode",
        0x6f: "flag-6f",
        0x79: "flag-79",
        0x76: "dns-text",
    }

    print("stage       field              official generated result")
    for stage, (packet, trailer_at) in packets.items():
        official = packet[trailer_at:]
        current = generated[stage]
        official_props = properties(official)
        current_props = properties(current)
        header_result = "MATCH" if official[:70] == current[:70] else "DIFF"
        print(f"{stage:<11} {'header':<18} {len(official):>8} {len(current):>9} {header_result}")
        if header_result == "DIFF":
            offsets = [str(i) for i, (left, right) in enumerate(zip(official[:70], current[:70])) if left != right]
            print(f"{'':<11} {'header offsets':<18} {' '.join(offsets)}")
            print(f"{'':<11} {'official[55:65]':<18} {official[55:65].hex()}")
            print(f"{'':<11} {'generated[55:65]':<18} {current[55:65].hex()}")
        for kind, expected in official_props.items():
            actual = current_props.get(kind)
            result = "MATCH" if expected == actual else "DIFF"
            if kind == 0x4d and stage != "start":
                result = "TODO(runtime algorithm)"
            elif kind == 0x17 and stage == "md5" and result == "DIFF":
                result = "TODO(runtime code hash)"
            print(
                f"{stage:<11} {labels.get(kind, f'0x{kind:02x}'):<18} "
                f"{len(expected):>8} {len(actual) if actual is not None else -1:>9} {result}"
            )


if __name__ == "__main__":
    main()
