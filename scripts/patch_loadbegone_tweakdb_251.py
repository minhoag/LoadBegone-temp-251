import hashlib
from pathlib import Path
import struct
import sys

root = Path("/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077")
plugin = root / "red4ext/plugins/LoadBegone/LoadBegone.dll"
image = bytearray(plugin.read_bytes())
if hashlib.sha256(image).hexdigest() != "e56c52d890e9918401f2a7c08932c632ea53743aa3adb25b8887bd4d17276493":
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


# What: Return the actual TweakDB singleton instead of calling its obsolete getter.
# Why: The game now inlines the getter, but its initializer still resolves by hash.
# How: Mirror the game's read/null-check/initialize/read sequence observed in the
# LoadOptimized caller. Derive ASLR-adjusted pointers from that initializer.
shim_rva = 0x2E070
initializer_slot = 0x29040
shim = bytearray.fromhex("534883ec20488b1d")
shim += struct.pack("<i", initializer_slot - (shim_rva + len(shim) + 4))
shim += bytes.fromhex("4881eb10e95701488b8328a523054885c07500")
branch_offset = len(shim) - 1
shim += bytes.fromhex("ff15")
shim += struct.pack("<i", initializer_slot - (shim_rva + len(shim) + 4))
shim += bytes.fromhex("488b8328a52305")
shim[branch_offset] = len(shim) - (branch_offset + 1)
shim += bytes.fromhex("4883c4205bc3")
unwind_offset = (len(shim) + 3) & ~3
payload = shim + bytes(unwind_offset - len(shim))
# Describe push RBX and the 32-byte shadow-space allocation for Windows unwinding.
payload += bytes.fromhex("0105020005320130")
if "--inspect-only" in sys.argv:
    Path("/tmp/opencode/loadbegone-tweakdb-shim.bin").write_bytes(shim)
    print("Shim VA:", hex(0x180000000 + shim_rva), "bytes:", len(shim))
    raise SystemExit(0)

shim_offset = file_offset(shim_rva)
if any(image[shim_offset:shim_offset + len(payload)]):
    raise SystemExit("Compatibility section padding changed; nothing modified.")
image[shim_offset:shim_offset + len(payload)] = payload
fix_index = next(index for index, section in enumerate(sections) if section[0].rstrip(b"\0") == b".lbfix")
struct.pack_into("<I", image, section_table + fix_index * 40 + 8, shim_rva - 0x2E000 + len(payload))

hash_offset = file_offset(0xFA27)
if image[hash_offset:hash_offset + 5] != bytes.fromhex("b9e40d8036"):
    raise SystemExit("Getter lookup changed; nothing modified.")
image[hash_offset + 1:hash_offset + 5] = struct.pack("<I", 2614037038)
jump_offset = file_offset(0xFA0B)
if image[jump_offset:jump_offset + 7] != bytes.fromhex("48ff252e960100"):
    raise SystemExit("Getter tail jump changed; nothing modified.")
image[jump_offset:jump_offset + 7] = b"\xe9" + struct.pack("<i", shim_rva - (0xFA0B + 5)) + b"\x90\x90"

exception_directory = optional + 112 + 24
pdata_rva, pdata_size = struct.unpack_from("<II", image, exception_directory)
pdata_end = file_offset(pdata_rva) + pdata_size
if pdata_size % 12 or any(image[pdata_end:pdata_end + 12]):
    raise SystemExit("Exception table padding changed; nothing modified.")
struct.pack_into("<III", image, pdata_end, shim_rva, shim_rva + len(shim), shim_rva + unwind_offset)
struct.pack_into("<I", image, exception_directory + 4, pdata_size + 12)
pdata_index = next(index for index, section in enumerate(sections) if section[2] == pdata_rva)
struct.pack_into("<I", image, section_table + pdata_index * 40 + 8, pdata_size + 12)
with plugin.open("r+b") as output:
    output.write(image)
print("Patched SHA256:", hashlib.sha256(image).hexdigest())
print("TweakDB initializer hash:", hex(2614037038))
print("Original backup untouched.")
