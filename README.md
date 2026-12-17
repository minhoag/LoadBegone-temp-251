# LoadBegone-temp-251
A temporary patch to make LoadBegone works on Cyberpunk 2.5.1

## Patch history

These are the original Python scripts used during the Cyberpunk 2077 **2.51**
compatibility investigation, preserved unchanged for transparency. This is a
binary compatibility patch, not a rebuild of Load Begone's source.

In application order:

1. `scripts/patch_loadbegone_251.py`: start-screen, intro, and loading-screen
   pattern updates, replacement address hashes, and the intro Boolean-argument thunk.
2. `scripts/patch_loadbegone_registration_251.py`: global script-function
   construction using the game's base constructor; adds the `.lbfix` section.
3. `scripts/patch_loadbegone_tweakdb_251.py`: TweakDB singleton getter adapter.
4. `scripts/patch_loadbegone_resource_path_251.py`: path-to-request resource-loading
   adapter across five call sites and the checkpoint dependency table.
5. `scripts/patch_loadbegone_dogtown_251.py`: pending-resource cancellation across
   six call sites, job cleanup, 40 weak-reference lookup replacements, and
   engine-allocated token freeing.

`scripts/inspect_game_hooks.py` is the read-only address-map/pattern inspection
helper. Additional investigation used REA/Ghidra and interactive one-off commands;
these scripts are not a complete transcript of that investigation. Game binaries,
extracted game-code fragments, and raw analysis dumps are not included.

## Before running the scripts

- These are historical, installation-specific scripts, not a portable installer.
  They hardcode the game root
  `/mnt/Games/SteamLibrary/steamapps/common/Cyberpunk 2077` and some inspection
  outputs under `/tmp/opencode`. Adjust those paths for your installation and
  ensure the inspection-output directory exists.
- Use Python 3 on Linux and close the game first. The scripts inspect `/proc`
  for a running game. Do not run with `python -O`: the Dogtown script uses
  assertions as patch preconditions.
- Each stage expects a specific input DLL digest. Do not remove digest checks
  or apply the scripts to another game/mod build.
- The first script creates `LoadBegone.dll.original` exclusively. Subsequent
  scripts require that untouched original backup. Do not rerun the sequence
  against an already-patched DLL or overwrite the backup.
- To apply a stage, run `python3 scripts/<script-name>.py` in the order above.
  `--inspect-only`, where supported, is an inspection mode, not a patch stage.
  Older scripts' messages about unresolved dependencies describe that stage,
  not the final DLL.

## Artifact identity

SHA-256 values used in this investigation:

| Artifact | SHA-256 |
| --- | --- |
| Original LoadBegone DLL | `ccc43cfc383dd2bf9cf9c78751d8473e48fe6c082f6499308e3a368673d27e5a` |
| Cyberpunk 2077 executable | `d9e567071cf23b4d7ba2cc6c2e9c2333da43292aba3a5a5405c4752b90d299b2` |
| Final patched LoadBegone DLL | `08a12dd1570cc076057ebc2de8273c422f0de141a0ba93d52795b9c8f841047a` |

To install the patched DLL supplied separately, back up your existing mod DLL,
close the game, and replace
`red4ext/plugins/LoadBegone/LoadBegone.dll`. This patch is specific to the
executable and original mod DLL identified above; it is not a general SDK update.
