#!/usr/bin/env python3
import socket
import struct
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import sys
import os

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 5001
PASSWORD = b'my_shared_password'  # must match server's password
PBKDF2_ITER = 200_000
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
CHUNK = 64 * 1024  # 64 KB


def recvall(sock, n):
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            raise ConnectionError("Socket closed prematurely")
        data.extend(packet)
    return bytes(data)


def send_file(path):
    filesize = os.path.getsize(path)
    fname = os.path.basename(path).encode('utf-8')

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        # Step 1: receive salt from server
        salt = recvall(s, SALT_LEN)
        # Derive key
        key = PBKDF2(PASSWORD, salt, dkLen=32, count=PBKDF2_ITER, hmac_hash_module=SHA256)

        # Create nonce and header
        nonce = get_random_bytes(NONCE_LEN)

        # Header format:
        # [2 bytes filename length][filename][8 bytes filesize][nonce]
        s.sendall(struct.pack("!H", len(fname)))
        s.sendall(fname)
        s.sendall(struct.pack("!Q", filesize))
        s.sendall(nonce)

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

        # Stream file, encrypt chunks and send ciphertext
        sent = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                ct = cipher.encrypt(chunk)
                s.sendall(ct)
                sent += len(chunk)
                # simple progress
                print(f"\rSent {sent}/{filesize} bytes", end="", flush=True)
        # finalize and send tag
        tag = cipher.digest()
        s.sendall(tag)
        print("\nFile sent; tag sent. Done.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python secure_file_client.py <path-to-file>")
        sys.exit(1)
    send_file(sys.argv[1])
