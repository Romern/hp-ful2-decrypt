from Crypto.Cipher import AES
import hashlib
from pathlib import Path
import struct
import sys
import zlib

if len(sys.argv) < 3:
    print(f'Usage: {sys.argv[0]} [usrdata.enc] [password]')
    exit()

data = Path(sys.argv[1]).read_bytes()
password = sys.argv[2].encode("utf-8")

# 0x00: "BKST" (0x54534b42)
# 0x04: timer values
# 0x10: 32-byte SHA256 outer MAC
# 0x30: inner magic (0x91129215)
file_size = struct.unpack_from("<I", data, 0x34)[0]
timer = struct.unpack_from("<I", data, 0x38)[0]
iv  = data[0x40:0x50]
ciphertext = data[0x50:]

aes_key = hashlib.sha256(
    struct.pack("<I", file_size) +
    struct.pack("<I", timer) +
    b"Is_Th1s=9-Gd(S8c$et*K3y?" +
    password
).digest()


cipher  = AES.new(aes_key, AES.MODE_CBC, iv=iv)
plaintext = cipher.decrypt(ciphertext)

# hmac = plaintext[0:32] # is usually verified, we do not need it
content = plaintext[32:32 + file_size]
plaintext = zlib.decompress(content, zlib.MAX_WBITS|16)
print(plaintext.decode())
