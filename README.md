# Adthink

Adthink is a new DNS VPN and ad blocker for Android. It has a new app, a new UI and a new engine. The engine uses AdGuard dnsproxy v0.87.1.

This repo was Rethink Boosted before. It is now the Adthink project.

Beta repo (experimental QoS, anti-censorship, storage and RAM work): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta

## Download

- Stable APK v1.0.4: https://github.com/EEEEEEEEEEEEE3/Adthink/releases/download/v1.0.4/app-debug.apk (86,754,044 bytes)
- SHA-256: `9fa2c17e8c534abd642c4ba3ef7e07a585babd1aeac03966e3582c699d3ffab9`
- Web page: https://eeeeeeeeeeeee3.github.io/Adthink/
- Beta APKs v1.1.0-beta3: https://github.com/EEEEEEEEEEEEE3/Adthink-Beta/releases

### What changed in v1.0.4

Bug fixes so the VPN and DNS work completely:

- Guard `setMetered(false)` for Android 10+ (API 29). The app still supports Android 8 and 9 (minSdk 26), where the old call could crash on Connect.
- Fix a stop/start race: if you disconnect while the tunnel is starting, the engine now stops too and the service no longer marks itself active after stop.
- Last-resort DNS fallback: if every configured upstream fails (and the TCP fallback pass also fails), the engine tries the configured bootstrap DNS servers as plain DNS. The query log shows `fallback <server>`. If all fail, you still get one clear error and SERVFAIL.
- Start mode is now `START_NOT_STICKY`. A system restart with a null intent stops the service instead of opening a tunnel without your action.
- `allowFamily` for IPv4/IPv6 now also applies on Android 10-12 (guard lowered from API 33 to API 29).

### What changed in v1.0.3

Fixes for "VPN on blocks everything" and DoH3 errors on Samsung One UI 9 / Android 16:

- The VPN now excludes Adthink's own DNS engine (`addDisallowedApplication`). The engine's DoH/DoH3/DoQ sockets no longer go into the tunnel, so DNS keeps working.
- `allowBypass`, `setMetered(false)`, a default network callback with `setUnderlyingNetworks`, and `allowFamily` for IPv4 and IPv6 in DNS-only mode.
- Manifest: `SUPPORTS_LOCKDOWN` is now `false`. A DNS-only VPN cannot carry other apps' traffic in lockdown. If lockdown is already on, the app shows a clear message and does not start a tunnel that blocks the device.
- DNS engine: if the parallel pool (DoQ + DoH3 + DoH) fails, a TCP fallback pass retries DoH, DoT and TCP DNS servers in order. Errors are one clear summary instead of a raw H3 error.
- Gaming and Streaming profiles no longer prefer IPv6 by default.
- The service stops cleanly if the foreground notification fails, and catches `NullPointerException` from `VpnService.prepare()` on some OEM builds.

### What changed in v1.0.2

The VPN service now matches Rethink DNS, which works on One UI 9 and Android 16:

- Service declaration: `exported=true`, foreground types `systemExempted|connectedDevice`, `stopWithTask=false`, always-on meta-data.
- Start with `startForegroundService`; call `startForeground` at once with type `systemExempted` (fallback `connectedDevice`).
- Builder: `setConfigureIntent`, `allowFamily` for IPv4 and IPv6 in DNS-only mode, `establish()` on the main thread.
- First-time in-app info dialog before the Android VPN connection request.
- Clear error messages for lockdown mode, cancelled consent and start failures. Logcat tag `AdthinkVPN`.

### What changed in v1.0.1

- Fix: the VPN connection request now shows when you tap Connect. The app no longer asks for notification permission first.

## Features

- Protocols: DoH (https://), DoH3 (h3://), DoQ (quic://), DoT (tls://), DNSCrypt (sdns://), plain DNS (udp:// / tcp://).
- Ports are optional. Adthink uses the default port for each protocol: 443, 853 or 53.
- DNS pools: two or more servers. Modes: Fastest answer or Failover in order.
- Default AdGuard DNS pools use DoQ + DoH3 + DoH, so DNS still works when a network blocks QUIC. If every server fails, a TCP fallback pass retries DoH, DoT and TCP DNS.
- Blocklists: import hosts files or domain lists (up to 10 MB each). Enable or delete them. Add an allowlist.
- Query log with blocked and allowed domains, latency and result.
- QoS profiles: Balanced, Gaming, Streaming, Battery saving.
- More QoS: query timeout, prefer IPv6, allow insecure TLS, DNS cache on/off, cache entries, minimum and maximum TTL, custom bootstrap DNS servers.
- Presets: AdGuard DNS, AdGuard Family, Cloudflare, Quad9, Google.

## Beta

Beta builds are in a separate repo: https://github.com/EEEEEEEEEEEEE3/Adthink-Beta

Current beta: v1.1.0-beta3 (arm64-v8a and x86_64 APKs, R8-minified, same debug key as stable). It includes the 1.0.3 and 1.0.4 fixes.

- Low-level settings: a Post-quantum cryptography toggle (X25519 + ML-KEM-768 for DoH, DoT and DoQ, on by default), like AdGuard Android Low-level settings.
- Experimental QoS: round-robin DNS pools, serve-stale answers, cache-hit and stale counters.
- Anti-censorship: auto proxy for Orbot/Tor, manual SOCKS5/HTTP proxy, encrypted DNS only.
- More detail: top queried and blocked domains on Home, search and filters in Logs, custom blocked domains in Rules.
- Storage and RAM: hashed block rules, custom vector icons, smaller per-CPU APKs.

## Source layout

- `adthink-engine/`: Go engine (TUN DNS loop, rules, pools, QoS, AdGuard dnsproxy).
- `adthink-app/`: Android app (Kotlin, Compose). The VPN service is `adthink-app/app/src/main/java/com/adthink/vpn/AdthinkVpnService.kt`, declared in `adthink-app/app/src/main/AndroidManifest.xml`.
- `docs/`: landing page.

## Build from source

1. Install Go, gomobile, Android SDK (API 37), NDK and JDK 17.
2. Build the engine library:
   `cd adthink-engine && gomobile bind -target=android -androidapi 24 -javapkg=com.adthink -o build/adthink-engine.aar ./engine`
3. Copy it into the app: `cp build/adthink-engine.aar ../adthink-app/app/libs/adthink-engine.aar`
4. Build the app: `cd adthink-app && ./gradlew assembleDebug`

Set `ANDROID_HOME` to your Android SDK first. The APK is in `adthink-app/app/build/outputs/apk/debug/`.

## Tests

- Go engine unit tests pass (rules, cache, TTL clamp, QoS validation, loopback DoQ/DoH3, TCP upstream fallback).
- Tested on an Android 17 (API 37) x86_64 emulator: VPN connect/consent, allowed queries over DoH, blocked queries, allowlist override, blocklist import, QoS bootstrap error banner, disconnect/reconnect, logs.
- v1.0.3: on an Android 17 x86_64 emulator, fresh install, Connect, info dialog, Continue, Android connection request, OK, `tun0` is up with foreground type `systemExempted` (0x400), DNS resolves, non-DNS TCP traffic bypasses the VPN, no crash.
- v1.0.4: same emulator smoke test passes (version 1.0.4, `tun0` up, Protected, DNS resolves, TCP bypass, no crash). Go fallback test passes. Not yet tested on a Samsung tablet with One UI 9 / Android 16.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback inside the tunnel is not included.
- Debug-signed APK. Not yet tested on a physical device.

## License

MIT
