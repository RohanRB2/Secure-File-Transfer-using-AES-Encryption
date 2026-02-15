# encryption_utils.py
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import os

KEY = b'ThisIsASecretKey'  # 16 bytes for AES-128

def pad(data):
    return data + b"\0" * (AES.block_size - len(data) % AES.block_size)

def encrypt(data):
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(pad(data))

def decrypt(data):
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.decrypt(data).rstrip(b"\0")