import hashlib
from pathlib import Path
import struct

root = Path("/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077")
plugin = root / "red4ext/plugins/LoadBegone/LoadBegone.dll"
image = bytearray(plugin.read_bytes())
assert hashlib.sha256(image).hexdigest() == "65f141f9cd79a3117b8b7b1704b88da3356125781dd81130b9ed1a4813dc3956"
assert hashlib.sha256(plugin.with_name("LoadBegone.dll.original").read_bytes()).hexdigest() == "ccc43cfc383dd2bf9cf9c78751d8473e48fe6c082f6499308e3a368673d27e5a"
assert hashlib.sha256((root / "bin/x64/Cyberpunk2077.exe").read_bytes()).hexdigest() == "d9e567071cf23b4d7ba2cc6c2e9c2333da43292aba3a5a5405c4752b90d299b2"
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
    raise ValueError(f"Unmapped RVA {rva:x}")


start_rva = 0x2E120
global_slot = 0x29AD8
job_slot = 0x29AE0
free_slot = 0x29AE8
# What: Restore pending-resource cancellation without the removed SDK function.
# Why: Dogtown's availability check refuses the unresolved cancellation lookup.
# How: Mirror the game's token release at 0x1402c74aa, including shutdown,
# invalid archive, already-cancelled, and optional notifier checks.
cancel = bytearray.fromhex("488b05")
cancel += struct.pack("<i", global_slot - (start_rva + len(cancel) + 4))
cancel += bytes.fromhex("f6000875004883b988000000ff740080b996000000007500c6819600000001488b49384885c97400488b01ff6010c3")
for index in [11, 21, 30, 46]:
    assert cancel[index - 1] in [0x74, 0x75]
    cancel[index] = len(cancel) - 1 - (index + 1)

# What: Resolve an existing game function to obtain the ASLR-adjusted global.
# Why: The cancellation logic is inlined, not independently hash-addressable.
# How: The mapped token-release entry and shutdown global have a fixed delta
# in the exact game executable whose digest was checked above.
cancel_resolver_rva = start_rva + len(cancel)
cancel_resolver = bytearray.fromhex("4883ec28e8")
cancel_resolver += struct.pack("<i", 0x52A0 - (cancel_resolver_rva + len(cancel_resolver) + 4))
cancel_resolver += bytes.fromhex("4805") + struct.pack("<I", 0x4FD3CE8 - 0x2C7470)
cancel_resolver += bytes.fromhex("488905")
cancel_resolver += struct.pack("<i", global_slot - (cancel_resolver_rva + len(cancel_resolver) + 4))
cancel_resolver += bytes.fromhex("488d05")
cancel_resolver += struct.pack("<i", start_rva - (cancel_resolver_rva + len(cancel_resolver) + 4))
cancel_resolver += bytes.fromhex("4883c428c3")

# What: Release the resource token's job through the game's job move assignment.
# Why: Its old JobHandle destructor hash is also missing.
# How: Move an empty job into the destination; the game's own code decrements
# the old job reference and returns the last reference to its dispatcher.
job_rva = cancel_resolver_rva + len(cancel_resolver)
job = bytearray.fromhex("4883ec3831c04889442420488d542420ff15")
job += struct.pack("<i", job_slot - (job_rva + len(job) + 4))
job += bytes.fromhex("4883c438c3")
job_resolver_rva = job_rva + len(job)
job_resolver = bytearray.fromhex("4883ec28e8")
job_resolver += struct.pack("<i", 0x52A0 - (job_resolver_rva + len(job_resolver) + 4))
job_resolver += bytes.fromhex("488905")
job_resolver += struct.pack("<i", job_slot - (job_resolver_rva + len(job_resolver) + 4))
job_resolver += bytes.fromhex("488d05")
job_resolver += struct.pack("<i", job_rva - (job_resolver_rva + len(job_resolver) + 4))
job_resolver += bytes.fromhex("4883c428c3")
free_rva = job_resolver_rva + len(job_resolver)
# What: Return engine-allocated tokens through the game's matching allocator.
# Why: The SDK's generic vault-free hash is missing on the token deletion path.
# How: The engine-specific wrapper receives an allocation record in RDX;
# pass its raw pointer to the native engine-free routine traced in token release.
free = bytearray.fromhex("488b0aff25")
free += struct.pack("<i", free_slot - (free_rva + len(free) + 4))
free_resolver_rva = free_rva + len(free)
free_resolver = bytearray.fromhex("4883ec28e8")
free_resolver += struct.pack("<i", 0x52A0 - (free_resolver_rva + len(free_resolver) + 4))
free_resolver += bytes.fromhex("488905")
free_resolver += struct.pack("<i", free_slot - (free_resolver_rva + len(free_resolver) + 4))
free_resolver += bytes.fromhex("488d05")
free_resolver += struct.pack("<i", free_rva - (free_resolver_rva + len(free_resolver) + 4))
free_resolver += bytes.fromhex("4883c428c3")
payload = cancel + cancel_resolver + job + job_resolver + free + free_resolver
unwind_rva = (start_rva + len(payload) + 3) & ~3
payload += bytes(unwind_rva - start_rva - len(payload))
payload += bytes.fromhex("01040100044200000104010004620000")
assert start_rva + len(payload) <= 0x2E200
offset = file_offset(start_rva)
assert not any(image[offset:offset + len(payload)])
image[offset:offset + len(payload)] = payload
fix_index = next(i for i, s in enumerate(sections) if s[0].rstrip(b"\0") == b".lbfix")
struct.pack_into("<I", image, section_table + fix_index * 40 + 8, start_rva + len(payload) - 0x2E000)
data_index = next(i for i, s in enumerate(sections) if s[0].rstrip(b"\0") == b".data")
assert sections[data_index][1] == 0x1AD8
struct.pack_into("<I", image, section_table + data_index * 40 + 8, free_slot + 8 - 0x28000)

for rva in [0x8AF3, 0x8CE3, 0x8ED3, 0xE1D3, 0xE3C3, 0xE5B3, 0x91B7]:
    offset = file_offset(rva)
    old_hash = 2655521326 if rva == 0x91B7 else 4142009574
    new_hash = 3875015552 if rva == 0x91B7 else 2582323196
    resolver = job_resolver_rva if rva == 0x91B7 else cancel_resolver_rva
    assert image[offset] == 0xB9 and image[offset + 5] == 0xE8
    assert struct.unpack_from("<I", image, offset + 1)[0] == old_hash
    assert rva + 10 + struct.unpack_from("<i", image, offset + 6)[0] == 0x52A0
    struct.pack_into("<I", image, offset + 1, new_hash)
    struct.pack_into("<i", image, offset + 6, resolver - (rva + 10))
offset = file_offset(0x1C638)
assert struct.unpack_from("<I", image, offset)[0] == 4142009574
struct.pack_into("<I", image, offset, 2582323196)

# What: Restore the weak-reference decrement used when a token loses ownership.
# Why: Enabling checkpoints reaches this missing SDK lookup during cleanup.
# How: Use the mapped game weak-reference destructor, verified to decrement
# the same +4 counter and free its control block through 0x14028da70.
weak_sites = []
for section_name, size, rva, raw_size, raw in sections:
    if section_name.rstrip(b"\0") != b".text":
        continue
    for position in range(raw, raw + raw_size - 10):
        if image[position:position + 6] == bytes.fromhex("b904143b33e8"):
            call_rva = rva + position - raw + 5
            target = call_rva + 5 + struct.unpack_from("<i", image, position + 6)[0]
            assert target in [0x52A0, 0xB7C0]
            weak_sites.append(position)
assert len(weak_sites) == 40
for position in weak_sites:
    struct.pack_into("<I", image, position + 1, 3868203017)
offset = file_offset(0xABE0)
assert image[offset:offset + 6] == bytes.fromhex("b932134233e8")
struct.pack_into("<I", image, offset + 1, 2540310654)
struct.pack_into("<i", image, offset + 6, free_resolver_rva - (0xABE0 + 10))

exception_directory = optional + 136
pdata_rva, pdata_size = struct.unpack_from("<II", image, exception_directory)
pdata_end = file_offset(pdata_rva) + pdata_size
assert not any(image[pdata_end:pdata_end + 48])
for index, (begin, size, unwind) in enumerate([
    (start_rva, len(cancel), 0),
    (cancel_resolver_rva, len(cancel_resolver), unwind_rva),
    (job_rva, len(job), unwind_rva + 8),
    (job_resolver_rva, len(job_resolver), unwind_rva),
    (free_resolver_rva, len(free_resolver), unwind_rva),
]):
    # Leaf cancellation has no stack changes and needs no runtime-function row.
    if index:
        struct.pack_into("<III", image, pdata_end + (index - 1) * 12, begin, begin + size, unwind)
struct.pack_into("<I", image, exception_directory + 4, pdata_size + 48)
pdata_index = next(i for i, s in enumerate(sections) if s[2] == pdata_rva)
struct.pack_into("<I", image, section_table + pdata_index * 40 + 8, pdata_size + 48)
Path("/tmp/opencode/loadbegone-dogtown-shims.bin").write_bytes(payload)
print("Shim entries:", *map(hex, [start_rva, cancel_resolver_rva, job_rva, job_resolver_rva]))
import sys
if "--inspect-only" not in sys.argv:
    with plugin.open("r+b") as output:
        output.write(image)
    print("Patched SHA256:", hashlib.sha256(image).hexdigest())
    print("Original backup untouched.")
