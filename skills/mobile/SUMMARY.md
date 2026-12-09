# Mobile Static Analysis — Summary

**Phase:** 1 / 2 / 3 / 4b | **Tools:** REA `inspect_android_package`, `decode_android_resources`, `open_binary`; `js_analyzer.py`, `scope_guard.py`, `android_emulator.sh`

Static-first Android APK and iOS IPA analysis:

1. **Scope** — download only from a program-approved source; hash the artifact and bind it to a `scope_guard` decision.
2. **Android** — manifest flags, permissions, exported components, intent filters, deep links, providers, backup/cleartext settings.
3. **iOS** — Mach-O metadata, `Info.plist`, URL schemes, associated domains, ATS, entitlements, frameworks.
4. **Resources/secrets** — endpoints, masked keys, pinning configuration, debug/anti-tamper indicators.
5. **Hypotheses** — exported components and deep links are inventory, never proof of reachability.
6. **Dynamic lab (4b, optional)** — only in-scope APKs, verify hash/signature/ABI, local lab account only, loopback-only emulator, no `--privileged`, capture logcat/screenshot, then stop/reset. arm64-only APK on the x86_64 emulator is a documented blocker, not a reason to repackage.

Rules: static first; cite `ev_` IDs and `rea_status` used/degraded/not_applicable;
every claim needs an oracle or a typed blocker. No real-user credentials or token/cookie
exfiltration.

Load the full `SKILL.md` for the phase checkpoints and negative-verdict rules.
