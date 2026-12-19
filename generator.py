# -*- coding: utf-8 -*-
#!/usr/bin/env python3


import argparse
import hashlib
import hmac
import random
import string
from binascii import hexlify, unhexlify



def pbkdf2_sha1(password: str, ssid: bytes,
                iterations: int = 4096, dklen: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha1", password.encode("utf-8"), ssid, iterations, dklen
    )


def prf_512(key: bytes, label: bytes, data: bytes) -> bytes:
    prefix = label + b"\x00" + data
    result = b""
    for i in range(4):
        result += hmac.new(key, prefix + bytes([i]), hashlib.sha1).digest()
    return result


def calculate_kck(pmk: bytes, ap_mac: bytes, cli_mac: bytes,
                  anonce: bytes, snonce: bytes) -> bytes:
    macs = sorted([ap_mac, cli_mac])
    nonces = sorted([anonce, snonce])
    data = b"".join(macs) + b"".join(nonces)
    ptk = prf_512(pmk, b"Pairwise key expansion", data)
    return ptk[0:16]


def create_eapol_frame(snonce: bytes, mic: bytes = None) -> bytes:
    if mic is None:
        mic = b"\x00" * 16

    rsn_ie = unhexlify("30140100000fac040100000fac040100000fac028000")
    data_len = len(rsn_ie).to_bytes(2, "big")

    header    = unhexlify("01030075")
    desc_type = b"\x02"
    key_info  = unhexlify("010a")
    key_len   = b"\x00\x00"
    replay    = b"\x00" * 7 + b"\x01"
    key_nonce = snonce
    key_iv    = b"\x00" * 16
    key_rsc   = b"\x00" * 8
    key_id    = b"\x00" * 8
    body = (desc_type + key_info + key_len + replay + key_nonce +
            key_iv + key_rsc + key_id + mic + data_len + rsn_ie)
    return header + body



def generate_pmkid(ssid: str, password: str,
                   ap_mac_hex: str, cli_mac_hex: str) -> str:
    ssid_bytes = ssid.encode("utf-8")
    pmk = pbkdf2_sha1(password, ssid_bytes)
    ap_mac = unhexlify(ap_mac_hex)
    cli_mac = unhexlify(cli_mac_hex)

    pmkid = hmac.new(pmk, b"PMK Name" + ap_mac + cli_mac,
                     hashlib.sha1).digest()[:16]

    essid_hex = hexlify(ssid_bytes).decode()
    return f"WPA*01*{pmkid.hex()}*{ap_mac_hex}*{cli_mac_hex}*{essid_hex}***"



def generate_eapol(ssid: str, password: str,
                   ap_mac_hex: str, cli_mac_hex: str) -> str:
    ssid_bytes = ssid.encode("utf-8")
    pmk = pbkdf2_sha1(password, ssid_bytes)
    ap_mac = unhexlify(ap_mac_hex)
    cli_mac = unhexlify(cli_mac_hex)

    anonce = unhexlify(
        "561815e0306c26c6460ab0e2d45b4d64"
        "bfbaeedadf3bf0a3998c34d3e7399eeb"
    )
    snonce = unhexlify(
    "3c17105e3168ca45f2ff68f200000000"
    "00000000000000000000000000000000"
)
    assert len(anonce) == 32 and len(snonce) == 32

    eapol_zeroed = create_eapol_frame(snonce)
    assert len(eapol_zeroed) == 121

    kck = calculate_kck(pmk, ap_mac, cli_mac, anonce, snonce)
    mic = hmac.new(kck, eapol_zeroed, hashlib.sha1).digest()[:16]

    eapol_final = create_eapol_frame(snonce, mic)

    essid_hex = hexlify(ssid_bytes).decode()
    anonce_hex = hexlify(anonce).decode()
    eapol_hex = hexlify(eapol_zeroed).decode()

    return (f"WPA*02*{mic.hex()}*{ap_mac_hex}*{cli_mac_hex}*{essid_hex}"
            f"*{anonce_hex}*{eapol_hex}*02")


def generate_realistic_wordlist(password: str, size: int = 1000) -> list:

    base_words = [
        "password", "qwerty", "admin", "welcome", "letmein",
        "monkey", "dragon", "football", "iloveyou", "sunshine",
        "princess", "abc123", "master", "shadow", "superman",
        "test", "user", "login", "wifi", "home", "internet",
        "router", "network", "guest", "default", "changeme",
        "123456", "1234567", "12345678", "123456789", "1234567890",
    ]
    names = [
        "ivan", "petr", "anna", "maria", "alex", "sergey",
        "olga", "dmitry", "natalia", "andrey", "elena", "maxim",
    ]
    years = [str(y) for y in range(1990, 2026)]
    suffixes = ["", "1", "12", "123", "1234", "!", "!!", "2024", "2025"]

    words = set()

    for w in base_words:
        for s in suffixes:
            words.add(w + s)
            words.add(w.capitalize() + s)
            words.add(w.upper() + s)

    for n in names:
        for y in random.sample(years, 10):
            words.add(n + y)
            words.add(n.capitalize() + y)
        for s in ["123", "1234", "1", "!"]:
            words.add(n + s)

    for tpl in ["qwerty", "asdfgh", "zxcvbn", "1q2w3e4r", "qazwsx"]:
        for s in suffixes:
            words.add(tpl + s)

    alphabet = string.ascii_letters + string.digits
    while len(words) < size - 1:
        length = random.randint(6, 12)
        words.add("".join(random.choice(alphabet) for _ in range(length)))

    words = list(words)
    random.shuffle(words)

    insert_pos = random.randint(0, len(words))
    words.insert(insert_pos, password)

    return words[:size]



def main():
    parser = argparse.ArgumentParser(
        description="Генератор тестовых данных WPA2 для Hashcat (режим 22000)"
    )
    parser.add_argument("--mode", choices=["pmkid", "eapol"], required=True)
    parser.add_argument("--ssid", default="TestLab")
    parser.add_argument("--password", default="superpassword123")
    parser.add_argument("--ap-mac", default="3c17105e3168")
    parser.add_argument("--cli-mac", default="ca45f2ff68f2")
    parser.add_argument("--out", default="test.hc22000")
    parser.add_argument("--wordlist", default="pass.txt")
    parser.add_argument("--wordlist-size", type=int, default=1000,
                        help="Размер словаря (по умолчанию 1000)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Seed для воспроизводимости словаря")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    if args.mode == "pmkid":
        hash_line = generate_pmkid(args.ssid, args.password,
                                   args.ap_mac, args.cli_mac)
    else:
        hash_line = generate_eapol(args.ssid, args.password,
                                   args.ap_mac, args.cli_mac)

    with open(args.out, "w") as f:
        f.write(hash_line + "\n")

    wordlist = generate_realistic_wordlist(args.password, args.wordlist_size)
    with open(args.wordlist, "w", encoding="utf-8") as f:
        for w in wordlist:
            f.write(w + "\n")

    print("[+] Сгенерирована строка hc22000:")
    print(f"    {hash_line[:120]}{'...' if len(hash_line) > 120 else ''}")
    print(f"[+] Файл хеша:   {args.out}")
    print(f"[+] Словарь:     {args.wordlist} ({len(wordlist)} строк)")
    print(f"\nПроверка через Hashcat:")
    print(f"    hashcat -m 22000 -a 0 --potfile-disable "
          f"{args.out} {args.wordlist}")


if __name__ == "__main__":
    main()




