import xmltodict
import base64
from pathlib import Path
import sys
import hashlib
from Crypto.Cipher import AES
import zlib

if len(sys.argv) < 2:
    print(f'Usage: {sys.argv[0]} [firmware.ful2]')
    exit()

input_file_name = sys.argv[1]
data = Path(input_file_name).read_bytes()

# parse XML
xml_start = data.index(b'<?xml')
xml_end = data.index(b'</manifest>\n')+len(b'</manifest>\n')
xml = data[xml_start:xml_end]
parsed_xml = xmltodict.parse(xml)

# get firmware specific secrets
fw_model = parsed_xml['manifest']['signedInfo']['updated_revision'].lower()[:6]
secret = '@* WebFWUpdate'

cur_data_end = xml_end

for blob in ['LBI_blob', 'rootfs_blob']:
    # get blob specific digest
    blob_digest_uncompressed = base64.b64decode(parsed_xml['manifest']['signedInfo'][blob]['blob_digest_uncompressed'])
    # calculate key and setup AES
    key_material = hashlib.sha256((secret + fw_model).encode() + blob_digest_uncompressed).digest()
    aes_key = key_material[:16]
    iv = bytes(16)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)

    # for each blob, the encrypted size in hex comes first, then a newline
    size_end = data.index(b'\n',cur_data_end)
    size = int(data[cur_data_end:size_end],16)
    cur_data_end = size_end+1+size
    cur_data = data[size_end+1:cur_data_end]

    # decompress and save blob
    compressed = cipher.decrypt(cur_data)
    plaintext = zlib.decompress(compressed, wbits=-15)
    Path(f'{input_file_name}_{blob}.bin').write_bytes(plaintext)
