# Inside a 2026 XCSSET campaign: a poisoned Xcode project, sixteen modules, and what Apple's own Safari binary does and does not give an attacker

*By [Mayank Joshi](https://mayankjoshi.dev). Independent research. Samples captured 23 November 2026; boundary tests run 24 November 2026 on macOS 26.5.1 and Safari 26.5.*

## TL;DR

- I captured a live 2026 XCSSET delivery chain and its 16 working modules from the operators' server, using a fake victim identity. Nothing was executed. Everything below comes from static analysis of text and binaries, plus separate tests with harmless probes.
- XCSSET spreads through Xcode projects, and this build also infects Android Gradle projects and git `pre-commit` hooks. A developer who builds an infected project runs the attacker's stub.
- Much of this build continues work published by Microsoft Threat Intelligence (2025) and Palo Alto Networks Unit 42 ("XCSSET v40", July 2026). The new material here: two modules absent from Unit 42's 17-module list (Android/Gradle infection and an iPhone photo pull over USB), the first detailed look at the Safari hijack through Apple's `SafariForWebKitDevelopment` binary, an XProtect version gate that uploads Apple's rule bundle and exits, extra Chromium-hijack steps (profile move and keychain-key deletion), and 12 C2 domains plus 1 IP not in earlier public lists.
- I tested whether the Safari hijack crosses any macOS security boundary. Every attempt came back negative, and the one read that succeeded needs an unlocked, already-trusted iPhone. I report all of them, because they show what the technique does and does not give an attacker.
- A read-only check script, IOCs and grep commands for your Xcode, Gradle and git projects are at the end.

## What this is, and what was already public

XCSSET is a macOS malware family that hides in Xcode projects. Trend Micro documented it in 2020 ([Trend Micro, August 2020](https://www.trendmicro.com/en_us/research/20/h/xcsset-mac-malware--infects-xcode-projects--uses-0-days.html)), including its Safari abuse and its habit of spreading through shared project files. Microsoft Threat Intelligence published two updates in 2025, and Unit 42 published a detailed analysis of "XCSSET v40" in July 2026 ([Unit 42, July 2026](https://unit42.paloaltonetworks.com/xcsset-v40-malware-analysis/)): [11 March](https://www.microsoft.com/en-us/security/blog/2025/03/11/new-xcsset-malware-adds-new-obfuscation-persistence-techniques-to-infect-xcode-projects/) and [25 September](https://www.microsoft.com/en-us/security/blog/2025/09/25/xcsset-evolves-again-analyzing-the-latest-updates-to-xcssets-inventory/).

Microsoft already covered several things that also appear in this build: Xcode project injection, git hooks, `~/.zshrc` and Dock/Launchpad persistence, Notes theft through a fake Reminders app, TCC resets, a 120-second poller, a fake System Settings app that leads to a LaunchDaemon disabling configuration updates and Rapid Security Responses, clipboard hijacking, a HackBrowserData-style Firefox stealer, Telegram checks, and an XProtect version check. Unit 42 then documented the v40 architecture: the 17 module names, the `/a` `/s` `/d` `/l` `/u` `/p` `/w` `/e` endpoints, AES-256-CBC payloads with random IVs, the per-module 52-character Caesar alphabet, fileless persistence through `defaults`, the SoftwareUpdate, `CloudTelemetryService` and XPdb-lock tampering, `tccutil reset AppleEvents` re-prompting, the Chrome DevTools Protocol backdoor, the Telegram trojanizer and anti-VM reporting. I do not claim any of those as new. Where this article describes them, it describes this build's details.

What I did not find in the public reporting I read, and which I think is new:

1. `safari_remote` in detail. Unit 42 lists it only as a "browser hijacker". Here: the wrapper app that runs Apple's `SafariForWebKitDevelopment` with an injected dylib ("Merlin"), what Merlin does, and the boundary tests I ran against the technique.
2. `iphone_screens`, a module absent from Unit 42's list: an iPhone/iPad photo-thumbnail pull over USB using ImageCaptureCore.
3. `android_finder`, also absent from Unit 42's list: Android/Gradle project infection, and infected public repositories found in the wild.
4. Chromium-hijack steps beyond the CDP backdoor Unit 42 described: the browser's `user-data-dir` is moved, and its "Safe Storage" keychain item is deleted.
5. An XProtect gate that, above version 5377, uploads the XProtect bundle and exits without infecting.
6. The delivery key in this capture is derived from the calendar month (fixed prefix + current UTC month), a detail of the AES layer Unit 42 described.
7. 12 C2 domains and 1 IP that appear in neither Microsoft's nor Unit 42's lists, including the main server for this capture and three backup domains registered on 2026-11-08.

"I did not find" means exactly that. I may have missed earlier reporting, and I would like to hear about it.

## The delivery chain

The entry point is a build step planted in an Xcode project. When the project builds, a short shell stub calls out to a C2 domain. Everything after that is staged, and every stage is wrapped in something that stops a casual `strings` from reading it.

```
 Xcode / Gradle / git hook (stub in a project file)
          |
          v
 [1] POST /a            -> stage-3 shell, letters shifted by 3, run via bash -c
          |
          v
 [2] POST /s/xffw       -> stage-4 AppleScript ("boot"), run by a tiny hidden applet
          |
          v
 [3] GET /d/...         -> /tmp/yr, a run-only AppleScript
          |             run with one ~27 KB argument
          v
 [4] /tmp/yr builds a hidden shell command from char codes, then:
        AES-256-CBC decrypt( IV = first 32 hex chars of argument,
                             key = fixed 62 hex chars + UTC month "MM" )
          |
          v
 [5] record { a: main module (base64), b: per-victim config }
          |
          v
 [6] main module -> POST /s/<module> for each of 16 modules
          |        (each module: own identifier prefix, own keyed alphabet)
          v
 [7] payloader polls POST /p every 120 s for more work
```

**Stage 3** is a shell script whose letters are each shifted by three. It downloads the stage-4 AppleScript from the server's `/s/xffw` path (internally "boot"), compiles a minimal applet with `osacompile`, marks it `LSUIElement` so it has no Dock icon, and runs it. The applet's only job is `run script` on the downloaded file. The server inserts the victim's username into this stage, so the stages are templated per victim.

**Stage 4** downloads `/tmp/yr` only if it is not already there, then runs it with a 27,360-character argument.

**`/tmp/yr`** is a run-only AppleScript, which means the source is stripped. I read its disassembly. It builds a hidden shell command from 262 character codes, each shifted by two. The command takes the first 32 hex characters of the argument as an IV, base64-decodes the rest, and decrypts it with AES-256-CBC. The key is a fixed 62-hex-character prefix followed by the current UTC month as two digits. The key therefore changes every month, and a captured blob only decrypts with the right month's suffix. The shell command also spells `cut`, `base64` and `openssl` through `printf` and `tr -d` tricks so those words never appear literally.

**The decrypted record** is an AppleScript record: `a` is the main module, `b` is the per-victim configuration. The configuration names the primary C2, the entry point (`xcode_phase`), the locale, and two backup domains that appear in no project file I examined.

**Per-module obfuscation.** Every module is AppleScript with its own identifier prefix and its own string-decoder alphabet and shift. For example, the main module uses a 52-letter keyed alphabet with a shift of 9, and the persistence module uses a different alphabet with a shift of 5. A signature written against one module's strings does not match the next. [`tools/deobfuscate_strings.py`](../tools/deobfuscate_strings.py) is a tool that detects each module's alphabet and shift and decodes the strings.

**The wire protocol** is plain enough once decoded. Modules are fetched with `POST /s/<module>` carrying OS, username, serial, entry point and locale. Logs go to `/l` as AES-256-CBC-encrypted JSON. Files go to `/u` as multipart uploads, with a 300 MB ceiling in the main module.

## The modules

The main module profiles the host (serial number, macOS and Safari versions, CPU, locale, default browser), then runs a list of modules. Sixteen returned code. A seventeenth, `test`, returned zero bytes for my persona. The main module contains a hard-coded username check that runs only that test module, and the server enforced the same check. Both look like a developer's own-machine guard.

| Module | What it does |
|---|---|
| stats | Recon: installed browser extensions, applications, LaunchAgents, uptime, firewall and SIP state, XProtect version |
| persist | `~/.zshrc` line, fake Launchpad/Apps in the Dock |
| payloader | Polls every 120 s for a module name to run now |
| settings_app | Fake System Settings, then a root LaunchDaemon |
| finder_app | Runs `*_finder` payloads inside a fake Finder or Terminal app |
| clipboard_v2 | Replaces crypto wallet addresses in the clipboard using server-supplied rules |
| browser_remote | Chromium hijack |
| safari_remote | Safari hijack, covered in its own section below |
| tdesktop | Telegram Desktop `tdata` theft |
| iphone_screens | Photo thumbnails from a USB-connected iPhone or iPad |
| firefox_data | Credential extraction with a HackBrowserData-style tool |
| notes_app | Notes theft through a fake Reminders app |
| data_folders_finder | Server-defined folder globs, zipped and uploaded |
| git_finder | Infects `pre-commit` hooks |
| replicator_finder | Infects Xcode projects |
| android_finder | Infects Android Gradle builds |

### Live tasking

The payloader module is the operators' remote control. Every 120 seconds it sends `POST /p` with the start time, username and serial. The reply is a module path to run now, the word `boot` to re-run the entire chain, or nothing. The loop is written as unbounded recursion: the handler calls itself after each poll. So the module list in the main module is only the default run. Operators can push any module to any chosen victim at any time.

### Consent phishing with look-alike apps

Several modules build look-alike apps with `osacompile` and `plutil`, sign them ad hoc, and use them so that a macOS permission prompt names something the user trusts.

- **finder_app** builds `/Applications/Terminal.app` (when `git` and the Xcode command line tools are present) or `/Applications/Finder.app`. The real ones live under `/System`. It gives each build a random bundle ID, with a developer comment explaining the purpose: "to prevent caching TCC requests". If a payload hits "Operation not permitted", it runs `tccutil reset` for the Desktop, Documents or Downloads folder, rebuilds the app with a new bundle ID and tries again, up to twice. The user is re-prompted by something that looks like Finder.
- **settings_app** builds `/tmp/System Settings.app` with the real icon and alternate names (System Preferences, Settings, Preferences), waits for the user to open the real System Settings, and then raises an administrator password prompt.
- **notes_app** builds `/Applications/Reminders.app` and waits until the real Notes, Reminders or Calendar is running, so the Automation prompt looks expected.
- **persist** spoofs the bundle IDs `com.apple.launchpad.launcher` and `com.apple.apps.launcher`.

These are consent-phishing tricks. They use features macOS allows. I did not find that any of them bypasses a protection.

### Persistence

`persist` appends one line to `~/.zshrc` (or `~/.bash_profile` for bash users) that base64-decodes into a `defaults read` call. The profile line contains no URL. The re-infection command lives in a `defaults` domain named after the first six hex characters of the SHA-1 of the Mac's serial number, with `nwudsq` as a fallback, under the keys `xqpaf_ewsqp_pzw` and `xqpaf_ewsqp_wqx`. A `SRC` variable tells the server which persistence mechanism fired. The module also swaps the Dock's Launchpad (or, on newer macOS, Apps) entry for a fake app in `~/Library/Caches/<dir>/` that opens the real launcher and then runs the stored payload. It has a built-in uninstall mode, switched off in this build, and a version check that rebuilds outdated fake apps.

### Data theft

- **Chromium (browser_remote).** Replaces Dock entries for Chromium browsers with look-alike launchers in `~/Library/Caches`, starts a downloaded Go helper with a `--chlock` flag, runs `security delete-generic-password -l <label from C2>` against the browser's "Safe Storage" item, and sets `chmod 000` on Google's updater so the browser stops updating. The keychain deletion appears intended to force the browser to re-key and the user to log in again. The Go binaries (arm64 and x86_64) have obfuscated package names and `Cookies`/`SetCookies` handlers. I have not reverse engineered them.
- **Firefox.** Downloads an architecture-specific tool whose arguments (`-b firefox -f json ... -c password --zip`) match the open-source HackBrowserData command line. I did not verify the tool's identity.
- **Telegram.** Kills Telegram and collects `tdata`, including the Mac App Store container path.
- **Clipboard.** Fetches regular expressions from `/w?cbp` and swaps matching wallet addresses, private keys and seed phrases.
- **Files.** `data_folders_finder` zips server-chosen folders, with macOS-version-specific blocks.

### iPhone photos over USB

At most every 48 hours, `iphone_screens` checks `ioreg -p IOUSB` for a connected iPhone or iPad. If one is present it runs a downloaded Swift helper named `/tmp/Finder` (or `/tmp/Xcode` when Xcode is installed). The helper uses ImageCaptureCore: it opens a device session, lists media files and requests thumbnails. The results are tarred and uploaded. The compiler rejects `ICDeviceBrowser`'s `contentsAuthorizationStatus` and `controlAuthorizationStatus` as unavailable on macOS, so macOS has no consent step the helper could skip. I tested what this reaches in the boundary section.

## Spreading to developers

This is the part that matters most if you build software.

**Xcode (replicator_finder).** It uses one of three strategies: user-defined build settings holding encoded stubs; a shell-script build phase disguised with the comment "This output is used by Xcode 'outputs' to avoid re-running this script phase"; or a build rule. It sets `ENABLE_USER_SCRIPT_SANDBOXING = NO` and also opens and infects `.zip` archives. It counts infected, cleaned and errored projects.

**Android (android_finder).** It walks your home folder to depth 6, skipping Movies, Library, Music, Pictures, Documents, Desktop and Downloads, and targets any `build.gradle` or `build.gradle.kts` that contains both `android` and `compileSdk`. It first removes its own earlier injection with a perl regex, then appends a `tasks.all` block that, at `preBuild`, runs `sh -c <stub>` (Groovy) or `ProcessBuilder("sh","-c",...)` (Kotlin DSL). The stub is hex- or base64-encoded and calls a randomly chosen backup domain with `p=android_gradle` or `p=android_kotlin`. It also opens `.zip` files under 100 MB that contain a `build.gradle`, infects them and re-zips them in place. Any developer or CI machine that builds an infected Android project runs the stub.

**Git (git_finder).** It writes the payload into `.git/hooks/pre-commit` for repositories under your home folder and inside zipped repositories.

The three infection modules run more than 30 minutes after the first run.

## Hunting for Apple's rule bundle, and tampering with it

Unit 42 already documented the SoftwareUpdate, `CloudTelemetryService` and XPdb-lock tampering in v40; I describe this build's version of it and add the XProtect version gate, which I have not seen reported.

**The XProtect gate.** After profiling, the main module reads the XProtect version. If it is above **5377**, the module zips the XProtect bundle, uploads it to `/u` and exits without infecting the Mac. The bundle is world-readable and includes `XProtect.yara` and `XPScripts.yr`. The behaviour fits a reading in which the operators treat a newer XProtect release as a sign they may be detected, take the new rules, and back off. That is my interpretation of the code, and I have no direct evidence of the operators' intent. Microsoft described an XProtect version check that tests whether the version "is less than 5287" (March 2025 post). The 5377 threshold and the bundle upload are what I found here.

**The root daemon.** If a user types an administrator password into the fake System Settings, `settings_app` installs a LaunchDaemon. As root it:

- writes `ConfigDataInstall=false` and `AllowRapidSecurityResponses=false` into `com.apple.SoftwareUpdate`;
- kills `CloudTelemetryService` every second;
- holds an exclusive `flock` on `/var/protected/xprotect/XPdb`;
- re-runs the payload as the console user once the network is up.

A file named `~/.kill` makes the daemon delete itself. I did not test whether those preference keys have the effect their names suggest. On macOS 26.5.1, XProtect's database lives under `/var/protected/xprotect/db/` and even listing it is denied despite normal-looking permissions, so the lock on `XPdb` is probably ineffective there. It may still work on macOS 15. I did not test it, and I leave that to Apple.

## The Safari hijack

`safari_remote` is the module I spent the most time on. Trend Micro reported in 2020 that XCSSET abuses Apple's development build of Safari, so the use of that binary is not new. What I document is how this build does it and what it gets.

Every Safari installation ships a second executable, `SafariForWebKitDevelopment`. It is signed by Apple, but `codesign` shows `flags=0x0(none)`, so the hardened runtime is off, where the normal `Safari` binary shows `0x2000(library-validation)`. It also carries `com.apple.security.cs.allow-dyld-environment-variables` and `com.apple.security.cs.disable-library-validation`. With those, `DYLD_INSERT_LIBRARIES` can load an unsigned dylib into it. I confirmed the entitlements on macOS 26.5.1. A harmless proof-of-concept dylib that only logs one line loaded into the development binary and was refused by the normal `Safari` binary on a separate test machine running macOS 15.5. The proof-of-concept code will be published after vendor notice.

**How XCSSET uses it.** The module does not copy Safari.app, as I first assumed. It builds a new wrapper app at `~/Library/<id>/Safari.app` with `CFBundleIdentifier = com.apple.safari` (lowercase s), the name Safari and Safari's real icon. The wrapper's executable is a shell script that sets `DYLD_INSERT_LIBRARIES` to a downloaded `a.dylib` and then `exec`s the real `SafariForWebKitDevelopment` in place. Only the wrapper is ad-hoc signed. The module swaps Safari's Dock tile for the wrapper. A loop running once a second kills real Safari and opens the wrapper whenever the user launches Safari. On macOS 26, LaunchServices refuses to launch a bundle whose `Contents/MacOS` holds only a script, which is why a Mach-O file, the dylib, ships inside the wrapper's `MacOS` folder.

**What the dylib does.** I decrypted its 127 strings statically; they are protected by a repeating-key XOR. The dylib swizzles `WKWebView initWithFrame:configuration:` to add a script message handler to every web view, and swizzles the navigation delegate so that on each page load it fetches JavaScript for that host from the C2 and runs it. It interposes `fopen` and `sqlite3_open_v2` to redirect `Library/Safari` and `Caches/com.apple.Safari` to per-machine folders, and makes `sandbox_extension_issue_generic` return NULL. Page JavaScript can then send it commands: dump all cookies including HttpOnly ones through `WKHTTPCookieStore`, delete cookies to force a fresh login, send captured credentials, save a screenshot, or run an arbitrary command through `/bin/bash -c`. Outbound JSON is encrypted by shelling out to `openssl`, and the TLS challenge is ignored.

### Boundary tests: every result was negative

The obvious question is whether a process like this reaches things real Safari holds: its camera and microphone grants, its cookies, its keychain items. Apple had earlier responded to my report of the injection alone that it was unable to identify a security issue. A boundary crossing would change that answer, so I tested each plausible one. The probes only read authorization statuses or log counts. They never captured audio, read cookie values or saved photos.

| Question | How it was tested | Result |
|---|---|---|
| Does the injected binary inherit TCC grants when launched from a terminal? | Read-only status calls from inside the injected process | No. The one prompt was attributed to the terminal that launched it. |
| Does it inherit them when launched through LaunchServices, the way XCSSET launches it? | Wrapper app opened like a Dock launch | No. Camera and microphone returned not-determined; screen capture was not authorized. tccd labelled `/bin/sh` as the responsible process because the wrapper is a script. |
| Do grants made to one script-wrapper app carry to another? | Granted microphone to wrapper A, queried unrelated wrapper B, in-bundle and out-of-bundle layouts | No. B stayed not-determined. The grant was recorded against A's bundle ID or the exec'd binary's path, and nothing was recorded against `com.apple.sh`. |
| Does it reach real Safari's cookies? | Marker cookie set in real Safari, then `getAllCookies`-style query from the injected process | No. Zero cookies, and the marker was absent. Separate cookie jar. |
| Does it reach Safari's keychain items? | Query for a real test password item | Denied. A second probe's "permitted" label was misleading: on macOS a non-entitled query falls back to the legacy keychain, so I do not treat it as evidence. |
| Does a quarantined dylib load? | Test dylib tagged `com.apple.quarantine` | Blocked by Gatekeeper. Any same-user process can remove the quarantine attribute with `xattr -d`, so this is not an independent bypass or a mitigation. |
| Does a `com.apple.safari` wrapper hijack LaunchServices routing? | Registered the wrapper, then resolved both bundle IDs and the `https` handler | No. Both resolved to real Safari and the handler did not change. |
| Can the photo helper read a locked iPhone? | Opened an ImageCaptureCore session on a locked device | Blocked, with "Please unlock" (error -9943). |
| Can it read a trusted, unlocked iPhone? | Same, on a paired device, from a terminal without Full Disk Access | Yes, with no macOS prompt: thousands of items listed (9,473 here) and one thumbnail read. A trusted pairing is the expected condition. I did not test an untrusted device. |

One corollary needs one sentence. If a user grants microphone access to the trojan Safari wrapper, that grant is stored against the path of `SafariForWebKitDevelopment`, and any later code injected into that binary reuses it. It still takes one user click, so it is not a boundary crossing.

What remains is a hardening gap and a masquerade: Apple-signed code that loads unsigned libraries and looks like Safari to the user and to tools that trust Apple's signature. I would rather you read the negative results than a claim I cannot support. My hardening suggestions to Apple are to ship the development binary only with developer tools or behind Developer Mode, drop `disable-library-validation` and `allow-dyld-environment-variables` outside developer configurations, and have LaunchServices and the authorization UI flag `com.apple.*` bundle IDs on code that Apple did not sign.

## Check your Mac and your projects

**Run the read-only script.** [`detections/xcsset_check.sh`](../detections/xcsset_check.sh) in this repository changes nothing and sends nothing. It checks shell profiles, the `defaults` domains, look-alike apps, temp files, LaunchDaemons, the two SoftwareUpdate keys, and your Xcode, Gradle and git files. Read it before you run it. `bash xcsset_check.sh [projects_root]`.

**Check your shell profiles.**
```
grep -nE '^\(\(echo [A-Za-z0-9+/=]{20,} \| base64 --decode \| sh\) >/dev/null 2>&1 &\)' ~/.zshrc ~/.bash_profile
defaults domains | tr ',' '\n' | grep -E '^ ?[0-9a-f]{6}$'
```
A six-hex-character `defaults` domain is only a lead. Inspect it for the `xqpaf_ewsqp_` keys before you conclude anything.

**Check for look-alike apps.** Real Finder, Terminal and Reminders are not in `/Applications`. Any copy there is a hit, and so is `/tmp/System Settings.app`, any `Launchpad.app` or `Apps.app` under `~/Library/Caches/`, or any `Safari.app` outside `/Applications`.

**Check your Xcode projects.**
```
grep -RnE 'ENABLE_USER_SCRIPT_SANDBOXING = NO' --include=project.pbxproj ~
grep -RnlE 'base64 --decode|xxd -p -r' --include=project.pbxproj ~
```
Look for build settings, shell-script phases or build rules that pipe decoded data into `sh`, and the "outputs" comment quoted above.

**Check your Gradle builds.**
```
grep -RnE 'tasks\.all\s*\{' --include='build.gradle*' ~
```
Then look for `preBuild` together with `sh -c` and `base64 --decode` or `xxd -p -r`.

**Check your git hooks.**
```
grep -lE 'base64|xxd' ~/path/to/repo/.git/hooks/pre-commit
```
Repeat for each repository, or `find ~ -path '*/.git/hooks/pre-commit'` to list them.

**If something is hit.** Treat the Mac as compromised. Disconnect it. Do not delete evidence first: copy the flagged files off for analysis. Rotate every credential that lived on or was entered on the machine, sign out of Telegram sessions from another device, and move crypto funds to a new wallet created on a clean machine. If the SoftwareUpdate keys were flipped or a malicious LaunchDaemon exists, the attacker had root, and I recommend backing up documents only and reinstalling macOS. In an infected Xcode, Gradle or git project, remove the injected block, but audit the repository history and CI as well, because the stub may already have run there.  The guidance in this paragraph is my recommendation, not something I tested.

## IOCs

[`detections/iocs.csv`](../detections/iocs.csv) holds 50 indicators. A summary:

- **Primary C2:** `rerkhwoi[.]ru`. Other domains seen in project stubs, all as of 23 November 2026: `cdnamz[.]in`, `netcdnads[.]in`, `funchats[.]ru`, `checkcdn[.]ru`, `adobecdn[.]ru`, `littleads[.]in`, `timewebnet[.]in`, `whitead[.]in` (live); `fiddlejoy[.]ru`, `netapsdev[.]ru`, `digichat[.]ru`, `applelink[.]ru` (not resolving).
- **Backup C2s from module configs:** `arb73-c10[.]shop`, `jw8u6-4oloz3x[.]best`, `vu18fendn1ovhg[.]best`.
- **Host:** `89[.]185[.]82[.]12` (AS215540) served all live domains.
- **Paths on the C2:** `/a`, `/s/<module>`, `/d/<file>`, `/l`, `/u`, `/p`, `/w?cbp`.
- **Hashes:** `/tmp/yr` loader `d4cfc89f5f74bd8d82e009d379c10fed9eb786779f4227a2046f5018f716ae1f`; Merlin dylib `2944461200d0515d21ebe2043c09f10dc97161b3a85d725f99ebe082e7b644d1`; dockutil builds `1439044c9e3f1f63a737f829ae742a33c395d3feef4436188a43b74ecd427248` (arm64) and `92df2f4a344fa966885411585517c8324b17298c016598e67828c3a61e508b31` (x86_64).
- **On disk:** `/tmp/yr`, `/tmp/open`, `/tmp/u.app`, `/tmp/tsqnxa`, `/tmp/Finder`, `/tmp/Xcode`, `/tmp/System Settings.app`, look-alikes in `/Applications`.

Full list and context: the [`detections/`](../detections/) and [`tools/`](../tools/) folders of this repository.

## What I did not do

I did not execute any sample. I did not analyze the Go helpers in depth. I did not test the XProtect lock or the SoftwareUpdate keys, an untrusted iPhone, or any macOS version other than 26.5.1 and 15.5. The captures are one day's responses to one fake identity, and the server may serve other victims differently.

## Disclosure

[DISCLOSURE STATUS: to be completed. State who was notified and when, and when the embargo ends.] The proof-of-concept and the Apple-facing report will be published after the vendor notification window.
