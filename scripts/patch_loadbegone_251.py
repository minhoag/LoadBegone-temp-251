import hashlib
from pathlib import Path
import shutil
import struct

root = Path("/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077")
plugin = root / "red4ext/plugins/LoadBegone/LoadBegone.dll"
backup = plugin.with_name("LoadBegone.dll.original")
original = plugin.read_bytes()
original_hash = "ccc43cfc383dd2bf9cf9c78751d8473e48fe6c082f6499308e3a368673d27e5a"
if hashlib.sha256(original).hexdigest() != original_hash:
    raise SystemExit("Installed DLL differs from the inspected original; nothing changed.")
if backup.exists():
    raise SystemExit("Original backup already exists; nothing changed.")

for process in Path("/proc").iterdir():
    if not process.name.isdecimal():
        continue
    try:
        executable = (process / "comm").read_text().strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        continue
    if executable.lower().startswith("cyberpunk2077"):
        raise SystemExit("Close Cyberpunk 2077 before applying the patch; nothing changed.")

pe = struct.unpack_from("<I", original, 0x3C)[0]
section_count = struct.unpack_from("<H", original, pe + 6)[0]
optional_size = struct.unpack_from("<H", original, pe + 20)[0]
sections = []
for index in range(section_count):
    header = pe + 24 + optional_size + index * 40
    size, rva, raw_size, raw = struct.unpack_from("<4I", original, header + 8)
    sections.append((rva, raw, raw_size, header, size))

patched = bytearray(original)
edits = []


def replace(rva, expected, replacement, reason):
    # What: Change only inspected bytes. Why: A different DLL must not receive this patch.
    # How: Translate its RVA through the PE section table and require an exact match.
    if len(expected) != len(replacement):
        raise SystemExit("Patch changes file layout; nothing changed.")
    section = next(section for section in sections if section[0] <= rva < section[0] + section[2])
    offset = section[1] + rva - section[0]
    if original[offset:offset + len(expected)] != expected:
        raise SystemExit(f"Unexpected bytes at RVA {rva:x}; nothing changed.")
    patched[offset:offset + len(expected)] = replacement
    edits.append((rva, expected.hex(), replacement.hex(), reason))


# The start-screen constructor grew, and the reload flag now uses R10 instead of RBX.
# Keep the original pattern checks; extend only their bounded search ranges.
replace(0x16E3B, bytes.fromhex("483d00020000"), bytes.fromhex("483d00040000"), "start-screen search range")
replace(0x16E65, bytes.fromhex("4183c260"), bytes.fromhex("4183c27f"), "start-screen global flag range")
replace(0x16ED7, bytes.fromhex("807afe48"), bytes.fromhex("807afe49"), "reload flag REX prefix")
replace(0x16EDD, bytes.fromhex("807affbb"), bytes.fromhex("807affba"), "reload flag register")
replace(0x16EF2, bytes.fromhex("483d00030000"), bytes.fromhex("483d00060000"), "reload flag search range")

# The loading-screen callback has a new address hash and uses different registers.
replace(0xBF24, bytes.fromhex("b9271b0d90"), bytes.fromhex("b91923aeb8"), "loading-screen callback hash")
replace(0xC0A0, bytes.fromhex("807afe48"), bytes.fromhex("807afe4c"), "type pointer REX prefix")
replace(0xC0AC, bytes.fromhex("803a79"), bytes.fromhex("803a71"), "type pointer register")
replace(0xC127, bytes.fromhex("807c3a0180"), bytes.fromhex("807c3a0183"), "loading completion flag register")

# The intro skip routine now begins with a Boolean-argument check. Its flag CMP
# moved four bytes forward; derive the field offset from that CMP as before.
replace(0x164FF, bytes.fromhex("b9661c164a"), bytes.fromhex("b9da2085c9"), "intro skip function hash")
guard_rva = 0x1653E
guard = bytearray(bytes.fromhex("488d400466813880b9"))
guard += b"\x0f\x85" + struct.pack("<i", 0x16623 - (guard_rva + len(guard) + 6))
guard += bytes.fromhex("80780600")
guard += b"\x0f\x85" + struct.pack("<i", 0x16623 - (guard_rva + len(guard) + 6))
guard += bytes.fromhex("8b4002")
guard += b"\x90" * (32 - len(guard))
replace(
    guard_rva,
    bytes.fromhex("8038800f85dc000000807801b90f85d2000000807806000f85c80000008b4002"),
    bytes(guard),
    "intro flag layout check",
)

# What: Supply true to the new intro-skip argument without changing the caller's stack.
# Why: The old DLL left DL unspecified. How: Call a leaf thunk in existing section padding.
thunk_rva = 0x19FF0
thunk = bytes.fromhex("b201ff25") + struct.pack("<i", 0x29430 - (thunk_rva + 8))
replace(thunk_rva, b"\0" * len(thunk), thunk, "intro Boolean argument thunk")
call_rva = 0x166DD
call = b"\xe8" + struct.pack("<i", thunk_rva - (call_rva + 5)) + b"\x90"
replace(call_rva, bytes.fromhex("ff154d2d0100"), call, "intro thunk call")

# Include the thunk's existing raw padding in .text's declared virtual size.
text_section = sections[0]
if text_section[0] != 0x1000 or text_section[4] != 0x18FE3 or text_section[2] != 0x19000:
    raise SystemExit("Unexpected code section layout; nothing changed.")
struct.pack_into("<I", patched, text_section[3] + 8, 0x19000)

# Create the single original backup exclusively; never overwrite it or make more copies.
with backup.open("xb") as saved:
    saved.write(original)
shutil.copystat(plugin, backup)
with plugin.open("r+b") as output:
    output.write(patched)

for rva, before, after, reason in edits:
    print(f"{rva:05x}: {before} -> {after} ({reason})")
print("Backup:", backup)
print("Original SHA256:", original_hash)
print("Patched SHA256:", hashlib.sha256(patched).hexdigest())
print("Dogtown resource hooks were left unchanged and remain unavailable on 2.51.")
