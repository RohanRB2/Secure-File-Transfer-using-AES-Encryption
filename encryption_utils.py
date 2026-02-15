from Crypto.Cipher import AES

def pad(data):
    return data + b' ' * (16 - len(data) % 16)

def encrypt(data, key):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(pad(data))

def decrypt(data, key):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.decrypt(data).rstrip(b' ')