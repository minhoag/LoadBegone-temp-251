import hashlib
from pathlib import Path
import struct
import sys

root = Path("/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077")
plugin = root / "red4ext/plugins/LoadBegone/LoadBegone.dll"
original = plugin.with_name("LoadBegone.dll.original")
image = bytearray(plugin.read_bytes())
if hashlib.sha256(image).hexdigest() != "88ee9de17eaae1a95545d1a626b41d8f0db5c40a825e9f0eaf1b9e491095d851":
    raise SystemExit("Installed DLL differs from the inspected patch; nothing changed.")
if hashlib.sha256(original.read_bytes()).hexdigest() != "ccc43cfc383dd2bf9cf9c78751d8473e48fe6c082f6499308e3a368673d27e5a":
    raise SystemExit("Original backup differs; nothing changed.")
if hashlib.sha256((root / "bin/x64/Cyberpunk2077.exe").read_bytes()).hexdigest() != "d9e567071cf23b4d7ba2cc6c2e9c2333da43292aba3a5a5405c4752b90d299b2":
    raise SystemExit("Game differs from the inspected 2.51 executable; nothing changed.")
for process in Path("/proc").glob("[0-9]*/comm"):
    try:
        name = process.read_text().strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        continue
    if name.lower().startswith("cyberpunk2077"):
        raise SystemExit("Close Cyberpunk before patching; nothing changed.")

pe = struct.unpack_from("<I", image, 0x3C)[0]
optional = pe + 24
section_table = optional + struct.unpack_from("<H", image, pe + 20)[0]
section_count = struct.unpack_from("<H", image, pe + 6)[0]
sections = [
    struct.unpack_from("<8sIIII", image, section_table + index * 40)
    for index in range(section_count)
]


def file_offset(rva):
    for name, size, start, raw_size, raw in sections:
        if start <= rva < start + raw_size:
            return raw + rva - start
    raise SystemExit(f"Unmapped RVA {rva:x}; nothing changed.")


# What: Restore global function construction without the obsolete constructor hash.
# Why: Hooks initialize before script registration, which still requests that hash.
# How: Call the resolved base constructor, then mirror the game's global-function
# initialization at VA 0x141e5fdae: vtable, registration counter, handler and index.
# All game pointers are relative to that resolved constructor, preserving ASLR.
shim_rva = 0x2E000
constructor_slot = 0x28BA0
shim = bytearray.fromhex("5356574883ec20488bd9498bf1")
shim += bytes.fromhex("488b3d")
shim += struct.pack("<i", constructor_slot - (shim_rva + len(shim) + 4))
shim += bytes.fromhex("4881ef20be300041b903000000ff15")
shim += struct.pack("<i", constructor_slot - (shim_rva + len(shim) + 4))
shim += bytes.fromhex(
    "488d87906f4104488903"
    "8b87c41bf4048d90ff000000ffc08987c41bf404"
    "4889b4d7301ef4048993f0000000488bc34883c4205f5e5bc3"
)
shim_end = shim_rva + len(shim)
unwind_offset = (len(shim) + 3) & ~3
payload = shim + bytes(unwind_offset - len(shim))
# What: Describe the shim's saved registers and stack allocation to Windows.
# Why: Stack walking must work through its call to the game constructor.
# How: Record the 7-byte prologue: push RBX/RSI/RDI, then allocate 32 bytes.
payload += bytes.fromhex("010704000732037002600130")
if "--inspect-only" in sys.argv:
    Path("/tmp/opencode/loadbegone-registration-shim.bin").write_bytes(shim)
    print("Shim bytes:", len(shim), "VA:", hex(0x180000000 + shim_rva))
    raise SystemExit(0)

new_header = section_table + section_count * 40
if any(image[new_header:new_header + 40]):
    raise SystemExit("No unused PE section header; nothing changed.")
file_alignment = struct.unpack_from("<I", image, optional + 36)[0]
raw_start = (len(image) + file_alignment - 1) & -file_alignment
raw_size = (len(payload) + file_alignment - 1) & -file_alignment
struct.pack_into(
    "<8sIIIIIIHHI", image, new_header,
    b".lbfix\0\0", len(payload), shim_rva, raw_size, raw_start,
    0, 0, 0, 0, 0x60000020,
)
struct.pack_into("<H", image, pe + 6, section_count + 1)
struct.pack_into("<I", image, optional + 4, struct.unpack_from("<I", image, optional + 4)[0] + raw_size)
struct.pack_into("<I", image, optional + 56, 0x2F000)
struct.pack_into("<I", image, optional + 64, 0)

exception_directory = optional + 112 + 3 * 8
pdata_rva, pdata_size = struct.unpack_from("<II", image, exception_directory)
pdata_end = file_offset(pdata_rva) + pdata_size
if pdata_size % 12 or any(image[pdata_end:pdata_end + 12]):
    raise SystemExit("Unexpected exception table padding; nothing changed.")
struct.pack_into("<III", image, pdata_end, shim_rva, shim_end, shim_rva + unwind_offset)
struct.pack_into("<I", image, exception_directory + 4, pdata_size + 12)
pdata_section_index = next(index for index, section in enumerate(sections) if section[2] == pdata_rva)
struct.pack_into("<I", image, section_table + pdata_section_index * 40 + 8, pdata_size + 12)

hash_offset = file_offset(0x1FAA)
if image[hash_offset:hash_offset + 5] != bytes.fromhex("b9d0246bfa"):
    raise SystemExit("Unexpected constructor lookup; nothing changed.")
image[hash_offset + 1:hash_offset + 5] = struct.pack("<I", 3595897725)
call_offset = file_offset(0x1F79)
if image[call_offset:call_offset + 6] != bytes.fromhex("ff15216c0200"):
    raise SystemExit("Unexpected constructor call; nothing changed.")
image[call_offset:call_offset + 6] = b"\xe8" + struct.pack("<i", shim_rva - (0x1F79 + 5)) + b"\x90"
image += bytes(raw_start - len(image)) + payload + bytes(raw_size - len(payload))
with plugin.open("r+b") as output:
    output.write(image)
print("Patched SHA256:", hashlib.sha256(image).hexdigest())
print("Constructor shim RVA:", hex(shim_rva), "bytes:", len(shim))
print("Resolved base constructor hash:", hex(3595897725))
print("Original backup preserved:", original)
