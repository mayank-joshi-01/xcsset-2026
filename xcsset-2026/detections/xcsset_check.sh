#!/bin/bash
# xcsset_check.sh — READ-ONLY check for the XCSSET variant analysed on 2026-11-23.
# Changes nothing, sends nothing. Prints findings; exit code 1 if anything suspicious is found.
# Usage: bash xcsset_check.sh [projects_root]   (default projects_root = $HOME)

ROOT="${1:-$HOME}"
HITS=0
hit () { echo "[!] $*"; HITS=$((HITS+1)); }
ok  () { echo "[ok] $*"; }

echo "== Shell profiles"
for f in "$HOME/.zshrc" "$HOME/.bash_profile"; do
  [ -f "$f" ] || continue
  if grep -nE '^\(\(echo [A-Za-z0-9+/=]{20,} \| base64 --decode \| sh\) >/dev/null 2>&1 &\)' "$f"; then
    hit "base64-pipe-sh line in $f"
  else ok "$f"; fi
done

echo "== defaults domains"
SERIAL=$(ioreg -k IOPlatformSerialNumber | awk -F'"' '/IOPlatformSerialNumber/{print $4}')
DOM=$(printf '%s' "$SERIAL" | shasum | cut -c1-6)
for d in "$DOM" nwudsq; do
  if defaults read "$d" >/dev/null 2>&1; then
    defaults read "$d" 2>/dev/null | grep -qE 'xqpaf_ewsqp_(wqx|pzw)' && hit "defaults domain '$d' holds re-infection stubs" || echo "[?] defaults domain '$d' exists (review)"
  fi
done

echo "== Look-alike apps"
for a in "/Applications/Finder.app" "/Applications/Terminal.app" "/Applications/Reminders.app" "/tmp/System Settings.app" "/tmp/u.app"; do
  [ -e "$a" ] && hit "unexpected $a"
done
for p in "$HOME"/Library/Caches/*/Launchpad.app "$HOME"/Library/Caches/*/Apps.app; do
  [ -e "$p" ] && hit "fake Dock launcher $p"
done
for p in "$HOME"/Library/*/Safari.app; do
  [ -e "$p" ] && hit "Safari copy outside /Applications: $p"
done

echo "== Temp artefacts"
for f in /tmp/yr /tmp/open /tmp/tsqnxa /tmp/gojmsy_syy_gohs /tmp/Finder /tmp/Xcode; do
  [ -e "$f" ] && hit "temp artefact $f"
done

echo "== LaunchDaemons / SoftwareUpdate"
grep -lirE 'echo.*base64.*sh' /Library/LaunchDaemons/ 2>/dev/null | while read -r f; do echo "[!] LaunchDaemon with base64-pipe-sh: $f"; done
[ "$(defaults read /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall 2>/dev/null)" = "0" ] && hit "SoftwareUpdate ConfigDataInstall disabled"
[ "$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AllowRapidSecurityResponses 2>/dev/null)" = "0" ] && hit "Rapid Security Responses disabled"

echo "== Projects under $ROOT (Xcode / Gradle / Git), depth 6"
find "$ROOT" -maxdepth 6 \( -type d \( -name Library -o -name node_modules \) -prune \) -o \
  -type f \( -name project.pbxproj -o -name 'build.gradle' -o -name 'build.gradle.kts' -o -path '*/.git/hooks/pre-commit' \) -print 2>/dev/null |
while read -r f; do
  if grep -qE '(base64 --decode|xxd -p -r|`printf .b.?a.?s.?e64)' "$f" && grep -qE '\| *sh|"sh", *"-c"|sh -c' "$f"; then
    echo "[!] suspicious encoded shell in $f"
  fi
  case "$f" in *.pbxproj) grep -q 'ENABLE_USER_SCRIPT_SANDBOXING = NO' "$f" && grep -qE 'base64 --decode|xxd -p -r' "$f" && echo "[!] sandboxing disabled + encoded stub: $f";; esac
done

echo
[ "$HITS" -gt 0 ] && { echo "Findings: $HITS (plus any [!] lines above). Review before cleaning."; exit 1; }
echo "No XCSSET indicators from this variant found (lines marked [!] above, if any, still need review)."
