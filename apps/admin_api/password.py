"""Generate a local operator password hash without echoing the password."""
import getpass
import hashlib
import hmac
import os


def _digest(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64*1024**2, dklen=32)


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 256:
        raise ValueError("Choose a password between 12 and 256 characters")
    salt = os.urandom(16)
    return f"scrypt-v1:{salt.hex()}:{_digest(password, salt).hex()}"


def parse_hash(encoded: str) -> tuple[bytes, bytes]:
    fields = encoded.strip().split(":")
    if len(fields) != 3 or fields[0] != "scrypt-v1" or len(fields[1]) != 32 or len(fields[2]) != 64:
        raise ValueError("Invalid admin password hash")
    return bytes.fromhex(fields[1]), bytes.fromhex(fields[2])


def matches(password: str, verifier: tuple[bytes, bytes]) -> bool:
    return hmac.compare_digest(_digest(password, verifier[0]), verifier[1])


if __name__ == "__main__":
    passwd = getpass.getpass("New local admin password: ")
    if passwd != getpass.getpass("Confirm password: "):
        raise SystemExit("Passwords do not match")
    print(hash_password(passwd))
