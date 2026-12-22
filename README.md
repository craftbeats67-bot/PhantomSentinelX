# PHANTOM SENTINEL X 2.0 (v2.0.0)

Defensive Android security app. Developer: **PHANTOM TEAM** | Created by **MrKrrish** | Idea given by **MrRaunak** | Member of **Phantom Team**

Kotlin + Jetpack Compose, Room, WorkManager, foreground service, VpnService. Pure black / red neon UI with animated radar and holographic shield.
Min Android 10 (API 29), target API 34. No root needed.

## Build status: READ THIS FIRST

| Item | Status |
|---|---|
| Source code | Complete (all 10 modules implemented, no TODO / placeholder functions) |
| `tools/offline_analyzer.py` | **Tested** (`python3 tools/test_offline_analyzer.py` passes) |
| Gradle build / APK | **NOT yet built or run.** The authoring sandbox had no Android SDK and blocked Google/Maven hosts, so nothing was compiled and nothing was tested on a device. The code was desk-reviewed only. |

Expect that the first build may show a few compile errors. Send the error log back and they get fixed. Nothing in this README claims a feature "works on device" until you have run it.

## Get the APK (easiest: GitHub Actions)

1. Create a GitHub repository and upload this whole folder (keep `.github/workflows/build.yml`).
2. Open the **Actions** tab, run **Build APK** (it also runs on every push).
3. When it finishes, download the artifact **PhantomSentinelX-APK** (`PhantomSentinelX-2.0.0-debug.apk` + `SHA256.txt`).
4. Copy to the phone, allow "Install unknown apps" for your file manager, install.

## Build locally (Android Studio)

1. Android Studio Koala or newer, JDK 17, Android SDK 34.
2. File > Open > this folder, let Gradle sync.
3. Run on a device, or `./gradlew assembleDebug` -> `app/build/outputs/apk/debug/app-debug.apk`.

## What each module really does

| Module | Implementation | Limits |
|---|---|---|
| Sentinel Core | Foreground service (type specialUse) with persistent notification; full scan every 5-60 min (device settings, app risk, analyzer); package-install receiver | Android/OEM may stop it; Force Stop disables all background work until you reopen the app |
| Phantom Firewall | `VpnService`. **DNS Shield**: intercepts all DNS lookups, blocks domains from threat feeds/custom list and answers that resolve to botnet C2 IPs, logs which app asked (via `getConnectionOwnerUid`), forwards the rest to 1.1.1.1 / 9.9.9.9 / 8.8.8.8 / AdGuard. **App Block**: cuts internet for selected apps. **Lockdown**: blackholes everything except Phantom | DNS Shield cannot see DNS-over-HTTPS/TLS (disable Private DNS) or traffic to hard-coded IPs; DNS-over-TCP not handled; only one VPN at a time; app attribution is best-effort |
| Zero-Day Watch | Real PackageManager scan: dangerous permission combos, sideloaded installs, enabled accessibility / notification-listener / device-admin, debuggable builds, new installs; real device checks (screen lock, encryption, patch age, USB debugging, Play Protect, root indicators, Private DNS, battery exemption) | Heuristic. Does **not** detect every zero-day. No per-app runtime behaviour tracing without special access |
| Hydra Sandbox | **Static** analysis: copy to private cache, SHA-256/SHA-1/MD5, manifest/permissions/signer/components via PackageManager archive parser, ZIP checks, DEX string scan, URL hosts checked against feeds, optional VirusTotal *hash* lookup. File is never executed or installed and the copy is deleted | Not a dynamic malware sandbox; packed/obfuscated malware can evade string scanning |
| IP Intelligence | Records IPs from DNS answers, dropped lockdown/app-block traffic and `/proc/net` when readable; lookup via ipwho.is (ASN, org, approx. location) + feed reputation + optional AbuseIPDB | An IP is **not** an identity. `/proc/net` is blocked for apps on most Android 10+ devices (UI says so) |
| Phishing Defense | Feed lookup (URLhaus, OpenPhish) + heuristics (brand look-alikes, punycode, IP host, `@` trick, shorteners, bad TLDs) + optional deep page check for fake login forms. Share any link to Phantom to check it | "No indicators" is not "safe". Deep check contacts the site |
| AI Threat Analyzer | On-device rule engine correlating events, per-app DNS, app risk, device settings -> severity, report, recommended actions; optional auto-lockdown on CRITICAL | Rule-based, not a cloud/LLM model. Only as good as the logs it sees |
| Background Guard | Foreground service + boot receiver + 15-min WorkManager watchdog (restarts service, or scans by itself if Android blocks the restart) | Android 12+ blocks background service starts; see limits above |
| Digital Forensics | Room timeline; details AES-256-GCM encrypted with Android Keystore key; export TXT / JSON / PDF to Downloads/PhantomSentinelX + share; SHA-256 of each export shown | Titles, IPs, domains and package names are stored unencrypted so they can be queried |
| Emergency Defense | One-tap lockdown, optional auto-lockdown, recovery guide | Needs VPN permission granted once |

Threat feeds are downloaded from abuse.ch (URLhaus, Feodo Tracker) and OpenPhish. If a feed is unreachable the app shows the failure; nothing is invented.

## Permissions

`INTERNET`, `ACCESS_NETWORK_STATE` (feeds, lookups) | `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE` (background protection) | `POST_NOTIFICATIONS` (alerts) | `RECEIVE_BOOT_COMPLETED` (restart after reboot) | `QUERY_ALL_PACKAGES` (list installed apps for Zero-Day Watch) | `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (keep service alive) | VPN consent dialog (firewall). `QUERY_ALL_PACKAGES` is restricted on Google Play; this build is intended for sideloading.

## Privacy

Everything stays on the device. Network calls only go to: the threat feed hosts, ipwho.is (IP you look up), optional AbuseIPDB / VirusTotal (only if you add a key; VirusTotal gets only a file hash), and the page you ask to deep-check. No analytics, no accounts, backups disabled.

## Optional offline analysis (Python)

Export JSON in Digital Forensics, copy to a PC:
`python3 tools/offline_analyzer.py PhantomSentinelX_report_*.json -o summary.md`
(finds blocked-lookup patterns, beaconing, DGA-like bursts). Self-test: `python3 tools/test_offline_analyzer.py`.

## Ethics

Detect, monitor, isolate, report. No retaliation, no hacking back, no tracing individuals. Use the IP data only to report to your ISP / cybercrime.gov.in (India) / 1930.

## Visual engine (OpenGL ES 2.0)

The UI uses a GPU-rendered red sci-fi look. This is **design only**; it changes no app logic.

- **Backdrop** (`ui/gl/BackdropScene`): full-screen fragment shader (hex grid, scan beam, drifting embers, vignette) behind every screen. Half-resolution, 30 fps, paused when the app is in the background.
- **Hero** (`ui/gl/HeroScene`): radar shader plus a rotating 3D holographic shield and orbiting particles. Radar blips are drawn only from real logged events (none are invented).
- **Fallback:** if OpenGL ES fails to start, the app switches to the earlier Canvas radar/shield and a static dark-red gradient.
- Shaders were checked for compile/link and appearance in a WebGL harness. The Android GL code itself has **not** been run on a device in the authoring sandbox; verify on your phone.

## 2.0 additions

- **Sound engine** (`sound/SoundEngine.kt`): 15 original synthesized effects (no samples, no third-party audio; regenerate with `python3 tools/gen_sounds.py`). Every button, navigation, module screen, scan start/finish, analyzer run, feed download, firewall start, threat alert (only when the real count of high-severity events grows), protection stop (shutdown) and the startup intro has a sound. Master mute, volume slider and a switch per sound group are in **Settings > Sound engine**. Only one effect plays at a time and urgent ones are never cut off by clicks.
- **Retina Scanner** (dashboard): a touch-responsive eye whose pupil follows your finger. Tapping it runs the **real** device/app scan; the beam shows only while a scan runs and no scores are invented.
- **Neural graph** (AI Core): a diagram of the on-device rule engine; pulses animate only while the analyzer is really running.
- **Buttons:** press animation, neon glow, optional loading state, click sound. Toasts play a success or error sound.
- **Module cards** use the 2.0 names (Phantom AI Core, Malware Lab, Aegis Firewall, Network Radar, Phishing Guard, Vulnerability Watch, Digital Forensics).
- Folders `ai_engine/` (Python offline analyzer), `assets/`, `database/` added.

### Not included (on purpose)
- **Rust + JNI engine, Rive and Media3:** not added. They could not be built or tested in the authoring environment and would risk the working build. The security engine stays in Kotlin; sounds use SoundPool (better for short effects). The design mock-up's numbers (e.g. "Global Threats 12,846", "Blocked 3,729", fixed CPU/RAM values, a percentage that counts to 87%) are **not** reproduced because they would be fabricated; the app only shows real values.
- Voice assistant, System Cleaner, App Lock, Safe Browser, Privacy Guard from the mock-up are not implemented.
- Nothing here was run on a device in the authoring environment.

### Electric look and touch effect (design + sound only)
- Blue + crimson lighting: GPU backdrop and radar now mix electric blue with red, flashing lightning arcs cross the background, and a crackling electric ring surrounds the 3D shield.
- **Every touch anywhere** shows a blue/red lightning burst with a synthesized zap sound (two variants, `snd_zap1/2`). Touches are only observed, never consumed, so buttons behave exactly as before. It can be switched off in **Settings > Sound engine > Electric touch effect**; drawing stops completely when no burst is alive.
