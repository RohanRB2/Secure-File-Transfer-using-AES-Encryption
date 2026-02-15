#!/usr/bin/env python3
import socket
import struct
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import os

HOST = '0.0.0.0'   # listen on all interfaces
PORT = 5001
PASSWORD = b'my_shared_password'  # PRE-SHARED password (bytes) - change this in real deployment
PBKDF2_ITER = 200_000
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
CHUNK = 64 * 1024  # 64 KB


def recvall(sock, n):
    """Receive exactly n bytes or raise."""
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            raise ConnectionError("Socket closed prematurely")
        data.extend(packet)
    return bytes(data)


def handle_client(conn, addr):
    print(f"Connection from {addr}")

    # Step 1: send salt
    salt = get_random_bytes(SALT_LEN)
    conn.sendall(salt)
    print("Sent salt to client.")

    # Now expect header from client:
    # - filename length: unsigned short (2 bytes)
    # - filename: variable
    # - filesize: unsigned long long (8 bytes)
    # - nonce: NONCE_LEN bytes
    hdr = recvall(conn, 2)
    (fname_len,) = struct.unpack("!H", hdr)
    fname = recvall(conn, fname_len).decode('utf-8')
    filesize_bytes = recvall(conn, 8)
    (filesize,) = struct.unpack("!Q", filesize_bytes)
    nonce = recvall(conn, NONCE_LEN)

    print(f"Receiving file: {fname} ({filesize} bytes)")

    # Derive key
    key = PBKDF2(PASSWORD, salt, dkLen=32, count=PBKDF2_ITER, hmac_hash_module=SHA256)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # We'll receive exactly `filesize` bytes of ciphertext (GCM doesn't add stream padding),
    # then TAG_LEN bytes of tag.
    remaining = filesize
    out_path = os.path.basename(fname)
    tmp_path = out_path + ".part"

    try:
        with open(tmp_path, "wb") as f:
            while remaining > 0:
                to_read = CHUNK if remaining >= CHUNK else remaining
                chunk = recvall(conn, to_read)
                plaintext = cipher.decrypt(chunk)
                f.write(plaintext)
                remaining -= len(chunk)
        # after ciphertext, read tag
        tag = recvall(conn, TAG_LEN)
        # verify
        cipher.verify(tag)
    except Exception as e:
        # cleanup on failure
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        print("Transfer or verification failed:", str(e))
        conn.close()
        return

    # rename to final file
    os.replace(tmp_path, out_path)
    print(f"Received and verified file saved as: {out_path}")
    conn.close()


def main():
    print(f"Starting secure file server on {HOST}:{PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen(1)
        while True:
            conn, addr = s.accept()
            try:
                handle_client(conn, addr)
            except Exception as e:
                print("Error handling client:", e)
                try:
                    conn.close()
                except:
                    pass


if __name__ == "__main__":
    main()
