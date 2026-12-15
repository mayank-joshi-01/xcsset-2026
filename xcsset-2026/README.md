# XCSSET 2026: detections, IOCs and decoding tools

Companion files for **[Inside a 2026 XCSSET campaign](https://mayankjoshi.dev/research/xcsset-2026/)**: static analysis of a live XCSSET delivery chain captured on 23 November 2026, its 16 modules, and the boundary tests run against macOS.

Nothing in this folder is malware. There are no samples, no decoded payloads and no proof-of-concept code here.

## Check your Mac and your projects

```bash
# read it first: it changes nothing and sends nothing
bash detections/xcsset_check.sh ~/path/to/projects   # defaults to $HOME
```

It looks at shell profiles, the malware's `defaults` domains, look-alike apps (Finder, Terminal, Reminders, System Settings, Launchpad, Safari), temp artefacts, LaunchDaemons and SoftwareUpdate tampering, then scans Xcode (`project.pbxproj`), Gradle (`build.gradle`, `build.gradle.kts`) and git `pre-commit` hooks for encoded shell stubs. Exit code `1` means something needs review.

Quick greps if you only want to check projects:

```bash
grep -RnE 'ENABLE_USER_SCRIPT_SANDBOXING = NO' --include=project.pbxproj ~
grep -RnlE 'base64 --decode|xxd -p -r' --include=project.pbxproj ~
grep -RnE 'tasks\.all\s*\{' --include='build.gradle*' ~      # then look for preBuild + sh -c
find ~ -path '*/.git/hooks/pre-commit' -exec grep -lE 'base64|xxd' {} +
```

## What's here

| Path | What it is |
|---|---|
| `detections/xcsset_check.sh` | Read-only host and project check (macOS, bash). |
| `detections/iocs.csv` | 50 indicators: C2 domains, the C2 host IP, URL paths, hashes, on-disk paths, `defaults` keys, spoofed bundle IDs, SoftwareUpdate tampering. Columns: `type,value,context,first_seen_utc,source`. |
| `tools/deobfuscate_strings.py` | Finds a module's string decoder (keyed 52-letter alphabet + shift) and rewrites every call as its plain literal. Text processing only. |
| `tools/decrypt_stage4_blob.py` | Decrypts the stage-4 argument the way `/tmp/yr` does (AES-256-CBC, IV from the blob, key = fixed prefix + UTC month). You supply the prefix from your own sample via `XCSSET_KEY_PREFIX`; it isn't published here. |
| `tools/decrypt_dylib_strings.py` | Statically decrypts the XOR-protected strings of the Safari-hijack dylib. Reads bytes only, never loads the binary. Needs `otool`. |
| `article/` | The write-up in Markdown, with its three figures. |

Run the Python tools with `python3 -I`, from a folder that contains nothing but your sample.

## What is not here, and why

- **Samples and raw C2 responses.** These are live malware. Vetted researchers can ask for hashes or samples through the contact below.
- **Decoded module source.** It would hand a working copy of the toolkit to anyone.
- **Proof-of-concept code for the `SafariForWebKitDevelopment` injection.** Held until the vendor notification window closes.
- **The names of infected public repositories.** Their owners are victims; they are being contacted privately.
- **How the modules were fetched from the C2.** Describing what was observed is useful to defenders. A how-to is useful to the operators.

## Prior work

Trend Micro (2020), Microsoft Threat Intelligence (March and September 2025) and Palo Alto Networks Unit 42 ("XCSSET v40", July 2026) documented much of this family. The article credits each of them and lists what I believe is new. If you have seen earlier reporting on anything I call new, open an issue and I will correct it.

## Contact

Mayank Joshi · [mayankjoshi.dev](https://mayankjoshi.dev) · sayhi@mayankjoshi.dev

## License

Code (`detections/`, `tools/`) is MIT-licensed; see `LICENSE`. The article and figures are © Mayank Joshi, shared under CC BY 4.0.
