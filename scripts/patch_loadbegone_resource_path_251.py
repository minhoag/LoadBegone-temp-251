import hashlib
from pathlib import Path
import struct
import sys

root = Path("/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077")
plugin = root / "red4ext/plugins/LoadBegone/LoadBegone.dll"
image = bytearray(plugin.read_bytes())
if hashlib.sha256(image).hexdigest() != "02ea79b452b1f8d8ae249676ed64a7a9e841aaca0c872733f7227c41a51a8bde":
    raise SystemExit("Installed DLL changed; nothing modified.")
if hashlib.sha256(plugin.with_name("LoadBegone.dll.original").read_bytes()).hexdigest() != "ccc43cfc383dd2bf9cf9c78751d8473e48fe6c082f6499308e3a368673d27e5a":
    raise SystemExit("Original backup changed; nothing modified.")
if hashlib.sha256((root / "bin/x64/Cyberpunk2077.exe").read_bytes()).hexdigest() != "d9e567071cf23b4d7ba2cc6c2e9c2333da43292aba3a5a5405c4752b90d299b2":
    raise SystemExit("Game changed; nothing modified.")
for process in Path("/proc").glob("[0-9]*/comm"):
    try:
        name = process.read_text().strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        continue
    if name.lower().startswith("cyberpunk2077"):
        raise SystemExit("Close Cyberpunk before patching; nothing modified.")

pe = struct.unpack_from("<I", image, 0x3C)[0]
optional = pe + 24
section_table = optional + struct.unpack_from("<H", image, pe + 20)[0]
sections = [
    struct.unpack_from("<8sIIII", image, section_table + index * 40)
    for index in range(struct.unpack_from("<H", image, pe + 6)[0])
]


def file_offset(rva):
    for name, size, start, raw_size, raw in sections:
        if start <= rva < start + raw_size:
            return raw + rva - start
    raise SystemExit(f"Unmapped RVA {rva:x}; nothing modified.")


adapter_rva = 0x2E0B0
target_slot = 0x29AD0
# What: Adapt path-only resource loading to the game's surviving request API.
# Why: The old path overload has no address-map entry in this executable.
# How: Build the exact 0x30-byte default request observed at game VA 0x14337fae4:
# path, zero options, flag 0x19=true, archive handle=-1, zero trailing fields.
# RCX/RDX remain the loader/output arguments; R8 becomes the request pointer.
adapter = bytearray.fromhex(
    "4883ec58"
    "4c89442420"
    "31c0"
    "4889442428"
    "4889442430"
    "4889442438"
    "c7442440ffffffff"
    "89442444"
    "4889442448"
    "c644243901"
    "4c8d442420"
    "ff15"
)
adapter += struct.pack("<i", target_slot - (adapter_rva + len(adapter) + 4))
adapter += bytes.fromhex("4883c458c3")
resolver_rva = (adapter_rva + len(adapter) + 15) & ~15

# What: Return the adapter from each existing lazy relocation initializer.
# Why: Five independent caches expect a path-taking function pointer.
# How: Resolve the real request API once per original cache initialization, save
# its address in an aligned DLL data slot, then return this adapter's address.
resolver = bytearray.fromhex("4883ec28e8")
resolver += struct.pack("<i", 0x52A0 - (resolver_rva + len(resolver) + 4))
resolver += bytes.fromhex("488905")
resolver += struct.pack("<i", target_slot - (resolver_rva + len(resolver) + 4))
resolver += bytes.fromhex("488d05")
resolver += struct.pack("<i", adapter_rva - (resolver_rva + len(resolver) + 4))
resolver += bytes.fromhex("4883c428c3")
payload = adapter + bytes(resolver_rva - adapter_rva - len(adapter)) + resolver
unwind_rva = (adapter_rva + len(payload) + 3) & ~3
payload += bytes(unwind_rva - adapter_rva - len(payload))
payload += bytes.fromhex("0104010004a20000")  # Allocate 88 bytes; 4-byte prologue.
payload += bytes.fromhex("0104010004420000")  # Allocate 40 bytes; 4-byte prologue.
if "--inspect-only" in sys.argv:
    Path("/tmp/opencode/loadbegone-resource-adapter.bin").write_bytes(adapter)
    Path("/tmp/opencode/loadbegone-resource-resolver.bin").write_bytes(resolver)
    print("Adapter VA:", hex(0x180000000 + adapter_rva), "bytes:", len(adapter))
    print("Resolver VA:", hex(0x180000000 + resolver_rva), "bytes:", len(resolver))
    raise SystemExit(0)

payload_offset = file_offset(adapter_rva)
if any(image[payload_offset:payload_offset + len(payload)]):
    raise SystemExit("Compatibility section padding changed; nothing modified.")
image[payload_offset:payload_offset + len(payload)] = payload
fix_index = next(index for index, section in enumerate(sections) if section[0].rstrip(b"\0") == b".lbfix")
if adapter_rva - 0x2E000 + len(payload) > sections[fix_index][3]:
    raise SystemExit("Adapter exceeds compatibility section; nothing modified.")
struct.pack_into("<I", image, section_table + fix_index * 40 + 8, adapter_rva - 0x2E000 + len(payload))

# Reserve one zero-initialized pointer after the existing .data virtual extent.
data_index = next(index for index, section in enumerate(sections) if section[0].rstrip(b"\0") == b".data")
if sections[data_index][1] != 0x1AC8:
    raise SystemExit("Data section extent changed; nothing modified.")
struct.pack_into("<I", image, section_table + data_index * 40 + 8, target_slot + 8 - 0x28000)

for rva in [0x7F8E, 0x82BE, 0xEE22, 0x10146, 0x10D4C]:
    offset = file_offset(rva)
    if image[offset:offset + 6] != bytes.fromhex("b98035864ae8"):
        raise SystemExit(f"Resource lookup changed at {rva:x}; nothing modified.")
    if rva + 10 + struct.unpack_from("<i", image, offset + 6)[0] != 0x52A0:
        raise SystemExit(f"Resource resolver changed at {rva:x}; nothing modified.")
    struct.pack_into("<I", image, offset + 1, 2365013187)
    struct.pack_into("<i", image, offset + 6, resolver_rva - (rva + 10))

# Keep the checkpoint availability check honest: require the request API now used.
table_offset = file_offset(0x1C634)
if struct.unpack_from("<I", image, table_offset)[0] != 1250309504:
    raise SystemExit("Checkpoint dependency table changed; nothing modified.")
struct.pack_into("<I", image, table_offset, 2365013187)

exception_directory = optional + 112 + 24
pdata_rva, pdata_size = struct.unpack_from("<II", image, exception_directory)
pdata_end = file_offset(pdata_rva) + pdata_size
if pdata_size % 12 or any(image[pdata_end:pdata_end + 24]):
    raise SystemExit("Exception table padding changed; nothing modified.")
struct.pack_into("<III", image, pdata_end, adapter_rva, adapter_rva + len(adapter), unwind_rva)
struct.pack_into("<III", image, pdata_end + 12, resolver_rva, resolver_rva + len(resolver), unwind_rva + 8)
struct.pack_into("<I", image, exception_directory + 4, pdata_size + 24)
pdata_index = next(index for index, section in enumerate(sections) if section[2] == pdata_rva)
struct.pack_into("<I", image, section_table + pdata_index * 40 + 8, pdata_size + 24)
with plugin.open("r+b") as output:
    output.write(image)
print("Patched SHA256:", hashlib.sha256(image).hexdigest())
print("Five path-loading caches and the checkpoint dependency updated.")
print("Original backup untouched; cancellation lookup remains unresolved.")
