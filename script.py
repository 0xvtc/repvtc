

from __future__ import annotations

import base64
import re
import secrets
import signal
import subprocess
import sys
import threading

try:
    from Crypto.Cipher import AES
except ImportError:
    sys.stderr.write("[-] pycryptodome required: pip install pycryptodome\n")
    sys.exit(1)

# ---------------- config ----------------
RELAY_PATH     = "./cmd/relay/relay.go"
CONTROLLER_CMD = ["./turnt-controller", "-config", "config.yaml", "-verbose"]
READ_TIMEOUT_S = 60
# ----------------------------------------


class OfferExtractor:

    def __init__(self) -> None:
        self.offer: str | None = None
        self.done  = threading.Event()
        self._header_found = False
        self._lines: list[str] = []
        self._lock = threading.Lock()

    def process_line(self, line: str) -> None:
        if self.done.is_set():
            return
        with self._lock:
            if self.done.is_set():
                return
            s = line.strip()
            if not self._header_found:
                if "BASE64 ENCODED OFFER PAYLOAD" in s:
                    self._header_found = True
                return
            # Dòng đóng là một dãy dài toàn '=' (>= 10 cái)
            if len(s) >= 10 and all(c == "=" for c in s):
                self.offer = "".join(self._lines)
                self.done.set()
                return
            if s:
                self._lines.append(s)


def encrypt_offer(offer_b64: str) -> tuple[str, str]:
    key    = secrets.token_bytes(32)
    nonce  = secrets.token_bytes(12)
    aesgcm = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = aesgcm.encrypt_and_digest(offer_b64.encode("utf-8"))
    blob   = nonce + ct + tag
    return base64.b64encode(blob).decode("ascii"), key.hex()


def patch_relay(path: str, enc_b64: str, key_hex: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()

    src, n1 = re.subn(r'\b(encryptedOfferB64\b\s*=\s*)"[^"]*"',
                      lambda m: f'{m.group(1)}"{enc_b64}"', src)
    src, n2 = re.subn(r'\b(aesKeyHex\b\s*=\s*)"[^"]*"',
                      lambda m: f'{m.group(1)}"{key_hex}"', src)

    if n1 != 1:
        raise RuntimeError(f"expected exactly 1 encryptedOfferB64 assignment, got {n1}")
    if n2 != 1:
        raise RuntimeError(f"expected exactly 1 aesKeyHex assignment, got {n2}")

    with open(path, "w", encoding="utf-8") as f:
        f.write(src)


def main() -> None:
    print(f"[*] Launching: {' '.join(CONTROLLER_CMD)}")
    proc = subprocess.Popen(
        CONTROLLER_CMD,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    extractor = OfferExtractor()

    def reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            extractor.process_line(line)

    threading.Thread(target=reader, daemon=True).start()

    if not extractor.done.wait(READ_TIMEOUT_S):
        print(f"\n[-] Timed out after {READ_TIMEOUT_S}s waiting for offer")
        try:
            proc.send_signal(signal.SIGINT)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        sys.exit(1)

    offer = extractor.offer or ""
    print(f"\n[+] Offer captured ({len(offer)} chars)")

    enc_b64, key_hex = encrypt_offer(offer)
    patch_relay(RELAY_PATH, enc_b64, key_hex)
    print(f"[+] AES key    : {key_hex}")
    print(f"[+] Ciphertext : {len(enc_b64)} chars")
    print(f"[+] Patched    : {RELAY_PATH}")
    print("[i] Controller keeps running. Press Ctrl+C to stop.")


    try:
        proc.wait()
        print(f"\n[*] Controller exited with code {proc.returncode}.")
    except KeyboardInterrupt:
        print("\n[*] Interrupt received, stopping controller...")

        old = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGINT)
                except ProcessLookupError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            signal.signal(signal.SIGINT, old)
        print("[*] Controller stopped.")


if __name__ == "__main__":
    main()