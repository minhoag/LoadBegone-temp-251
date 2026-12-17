import bisect
import json
from pathlib import Path
import struct

game = Path("/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077/bin/x64")
image = (game / "Cyberpunk2077.exe").read_bytes()
pe = struct.unpack_from("<I", image, 0x3C)[0]
section_count = struct.unpack_from("<H", image, pe + 6)[0]
optional_size = struct.unpack_from("<H", image, pe + 20)[0]
sections = []
for index in range(section_count):
    header = pe + 24 + optional_size + index * 40
    name, size, rva, raw_size, raw = struct.unpack_from("<8sIIII", image, header)
    sections.append((name.rstrip(b"\0").decode(), rva, raw, raw_size))

addresses = json.loads((game / "cyberpunk2077_addresses.json").read_text())["Addresses"]
text_section = sections[0]
text = image[text_section[2]:text_section[2] + text_section[3]]
entries = sorted(
    (int(entry["offset"].split(":")[1], 16), entry["hash"])
    for entry in addresses if entry["offset"].startswith("0001:")
)
starts = [entry[0] for entry in entries]

def describe(offset):
    index = bisect.bisect_right(starts, offset) - 1
    start, address_hash = entries[index]
    return f"VA={0x140000000 + text_section[1] + offset:x} nearest_hash={int(address_hash):08x} delta={offset-start:x}"

for name in ["skipStartScreen", "skipStartScreenDataReload"]:
    value = 0xcbf29ce484222325
    for char in name.encode():
        value = ((value ^ char) * 0x100000001b3) & 0xffffffffffffffff
    pattern = struct.pack("<Q", value)
    position = 0
    while (position := text.find(pattern, position)) != -1:
        print(name, hex(value), describe(position), "bytes", text[position-2:position+100].hex())
        position += 1

pattern = struct.pack("<Q", 0x20cfe0ec2febb403)
position = 0
while (position := text.find(pattern, position)) != -1:
    print("loading-screen-name", describe(position), "bytes", text[position-8:position+28].hex())
    position += 1

for start, address_hash in entries:
    if 0x30f5800 <= start <= 0x30f8000 and text[start:start+2] == b"\x80\xb9":
        print("intro-flag-candidate", describe(start), text[start:start+32].hex())
