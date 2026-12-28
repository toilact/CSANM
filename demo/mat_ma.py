"""Các thuật toán mật mã dùng trong demo: SHA-256, PKCE, RSA, RS256, JWT.

Viết bằng thư viện chuẩn để đọc được từng bước. Sản phẩm thật phải dùng thư viện
đã được kiểm định (PyJWT, Authlib, cryptography...), không tự viết như ở đây.
"""
import base64
import hashlib
import hmac
import json
import math
import secrets


# ---------- Base64URL: chỉ là cách viết byte thành chữ, KHÔNG phải mã hóa ----------
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------- PKCE (RFC 7636) ----------
def pkce_challenge(verifier: str) -> str:
    """code_challenge = BASE64URL(SHA-256(code_verifier))"""
    return b64url(hashlib.sha256(verifier.encode()).digest())


# ---------- RSA ----------
def is_prime(n: int, rounds: int = 40) -> bool:
    """Kiểm tra số nguyên tố bằng Miller-Rabin."""
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    if n < 2:
        return False
    r, d = 0, n - 1
    while d % 2 == 0:              # viết n - 1 = 2^r * d, với d lẻ
        r, d = r + 1, d // 2
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False           # chắc chắn là hợp số
    return True


def random_prime(bits: int) -> int:
    while True:
        # Hai bit cao nhất = 1 để tích p*q đủ độ dài; bit thấp nhất = 1 để là số lẻ
        n = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_prime(n):
            return n


def rsa_generate(bits: int = 2048) -> dict:
    """Tạo khóa: n, e là khóa công khai; d là khóa bí mật."""
    e = 65537
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            return {"n": p * q, "e": e, "d": pow(e, -1, phi)}   # e * d chia phi dư 1


# ---------- RS256 = RSA + SHA-256 (RFC 8017, PKCS#1 v1.5) ----------
SHA256_NAME = bytes.fromhex("3031300d060960864801650304020105000420")


def pkcs1_pad(message: bytes, size: int) -> bytes:
    """00 01 FF..FF 00 | tên thuật toán SHA-256 | 32 byte băm, đủ `size` byte."""
    tail = SHA256_NAME + hashlib.sha256(message).digest()
    return b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail


def rs256_sign(message: bytes, key: dict) -> bytes:
    size = (key["n"].bit_length() + 7) // 8
    m = int.from_bytes(pkcs1_pad(message, size), "big")
    return pow(m, key["d"], key["n"]).to_bytes(size, "big")      # s = m^d mod n


def rs256_verify(message: bytes, signature: bytes, n: int, e: int) -> bool:
    size = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != size or s >= n:
        return False
    recovered = pow(s, e, n).to_bytes(size, "big")               # m = s^e mod n
    return hmac.compare_digest(recovered, pkcs1_pad(message, size))


# ---------- JWT: header.payload.signature ----------
def jwt_encode(payload: dict, key: dict, kid: str) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    body = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(payload).encode())
    return body + "." + b64url(rs256_sign(body.encode(), key))


def jwt_parts(token: str):
    """Tách token. Hàm này CHƯA kiểm tra gì, chưa được tin nội dung."""
    head, body, sig = token.split(".")
    return (json.loads(b64url_decode(head)), json.loads(b64url_decode(body)),
            (head + "." + body).encode(), b64url_decode(sig))


# ---------- Lưu mật khẩu: băm chậm có muối, không lưu mật khẩu gốc ----------
def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


if __name__ == "__main__":     # tự kiểm tra với số liệu in trong chuẩn
    assert pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == \
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert pow(4, 7, 33) == 16 and pow(16, 3, 33) == 4           # ví dụ trong slide
    k = rsa_generate()
    s = rs256_sign(b"xin chao", k)
    assert k["n"].bit_length() == 2048
    assert rs256_verify(b"xin chao", s, k["n"], k["e"])
    assert not rs256_verify(b"xin chap", s, k["n"], k["e"])
    print("mat_ma.py: tất cả kiểm tra đều đạt")
