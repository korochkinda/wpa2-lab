# -*- coding: utf-8 -*-
#!/usr/bin/env python3


import argparse
import hashlib
import hmac
import sys
import time
from binascii import unhexlify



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



def check_pmkid(fields: list, password: str) -> bool:
    expected_pmkid = unhexlify(fields[2])
    ap_mac         = unhexlify(fields[3])
    cli_mac        = unhexlify(fields[4])
    ssid_bytes     = unhexlify(fields[5])

    pmk = pbkdf2_sha1(password, ssid_bytes)
    calc = hmac.new(pmk, b"PMK Name" + ap_mac + cli_mac,
                    hashlib.sha1).digest()[:16]
    return hmac.compare_digest(calc, expected_pmkid)



def check_eapol(fields: list, password: str) -> bool:
   
    expected_mic = unhexlify(fields[2])
    ap_mac       = unhexlify(fields[3])
    cli_mac      = unhexlify(fields[4])
    ssid_bytes   = unhexlify(fields[5])
    anonce       = unhexlify(fields[6])
    eapol_frame  = unhexlify(fields[7])   

    snonce = eapol_frame[17:49]

    eapol_zeroed = eapol_frame[:81] + b"\x00" * 16 + eapol_frame[97:]

    pmk = pbkdf2_sha1(password, ssid_bytes)
    kck = calculate_kck(pmk, ap_mac, cli_mac, anonce, snonce)
    calc_mic = hmac.new(kck, eapol_zeroed, hashlib.sha1).digest()[:16]
    return hmac.compare_digest(calc_mic, expected_mic)


def main():
    parser = argparse.ArgumentParser(
        description="Собственный проверяльщик паролей WPA2 (hc22000)"
    )
    parser.add_argument("hash_file", help="Файл .hc22000")
    parser.add_argument("wordlist", help="Словарь паролей")
    parser.add_argument("--progress", type=int, default=1000,
                        help="Печатать прогресс каждые N попыток")
    args = parser.parse_args()

    with open(args.hash_file, "r") as f:
        hash_line = f.readline().strip()

    if not hash_line.startswith("WPA*"):
        print("[-] Файл не содержит строку hc22000 (WPA*01 или WPA*02).")
        sys.exit(1)

    fields = hash_line.split("*")
    hash_type = fields[1]

    if hash_type == "01":
        check_func = check_pmkid
        label = "PMKID (WPA*01)"
    elif hash_type == "02":
        check_func = check_eapol
        label = "EAPOL (WPA*02)"
    else:
        print(f"[-] Неизвестный тип хеша: {hash_type}")
        sys.exit(1)

    print(f"[*] Тип хеша: {label}")
    print(f"[*] Словарь:  {args.wordlist}")
    print("[*] Начинаю перебор...\n")

    start = time.time()
    attempts = 0

    with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            password = line.rstrip("\n\r")
            if not password:
                continue
            attempts += 1

            if check_func(fields, password):
                elapsed = time.time() - start
                print(f"[+] ПАРОЛЬ НАЙДЕН: {password}")
                print(f"[*] Позиция в словаре: {attempts}")
                print(f"[*] Время: {elapsed:.3f} с "
                      f"({attempts / elapsed:.1f} попыток/с)")
                return

            if args.progress and attempts % args.progress == 0:
                elapsed = time.time() - start
                print(f"    ... {attempts} попыток за {elapsed:.1f} с "
                      f"({attempts / elapsed:.1f}/с)")

    elapsed = time.time() - start
    print(f"[-] Пароль не найден в словаре.")
    print(f"[*] Проверено: {attempts} за {elapsed:.1f} с "
          f"({attempts / elapsed:.1f}/с)")


if __name__ == "__main__":
    main()