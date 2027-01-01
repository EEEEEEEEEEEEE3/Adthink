# Adthink

Adthink is a new DNS VPN and ad blocker for Android. It has a new app, a new UI and a new engine. The engine uses AdGuard dnsproxy v0.87.1.

This repo was Rethink Boosted before. It is now the Adthink project.

Beta repo (experimental QoS, anti-censorship, storage and RAM work): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta

## Download

- APK v1.0.2: https://github.com/EEEEEEEEEEEEE3/Adthink/releases/download/v1.0.2/app-debug.apk (86,697,292 bytes)
- SHA-256: `36f08dd0ed6b24c99907c67d9567308b9936f34d7acdb9795fe577eb56405d67`
- Web page: https://eeeeeeeeeeeee3.github.io/Adthink/

### What changed in v1.0.2

The VPN service now matches Rethink DNS, which works on One UI 9 and Android 16:

- Service declaration: `exported=true`, foreground types `systemExempted|connectedDevice`, `stopWithTask=false`, always-on and lockdown meta-data.
- Start with `startForegroundService`; call `startForeground` at once with type `systemExempted` (fallback `connectedDevice`).
- Builder: `setConfigureIntent`, `allowFamily` for IPv4 and IPv6 in DNS-only mode, `establish()` on the main thread.
- First-time in-app info dialog before the Android VPN connection request.
- Clear error messages for lockdown mode, cancelled consent and start failures. Logcat tag `AdthinkVPN`.

### What changed in v1.0.1

- Fix: the VPN connection request now shows when you tap Connect. The app no longer asks for notification permission first.
- Full app and engine source is in this repo.

## Features

- Protocols: DoH (https://), DoH3 (h3://), DoQ (quic://), DoT (tls://), DNSCrypt (sdns://), plain DNS (udp:// / tcp://).
- Ports are optional. Adthink uses the default port for each protocol: 443, 853 or 53.
- DNS pools: two or more servers. Modes: Fastest answer or Failover in order.
- Default AdGuard DNS pools use DoQ + DoH3 + DoH, so DNS still works when a network blocks QUIC.
- Blocklists: import hosts files or domain lists (up to 10 MB each). Enable or delete them. Add an allowlist.
- Query log with blocked and allowed domains, latency and result.
- QoS profiles: Balanced, Gaming, Streaming, Battery saving.
- More QoS: query timeout, prefer IPv6, allow insecure TLS, DNS cache on/off, cache entries, minimum and maximum TTL, custom bootstrap DNS servers.
- Presets: AdGuard DNS, AdGuard Family, Cloudflare, Quad9, Google.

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

- Go engine unit tests pass (including cache, TTL clamp, QoS validation, loopback DoQ/DoH3).
- Tested on an Android 17 (API 37) x86_64 emulator: VPN connect/consent, allowed queries over DoH, blocked queries (0.0.0.0), allowlist override, blocklist import from Downloads, custom profile URL validation, QoS bootstrap error banner, disconnect/reconnect, logs.
- v1.0.2: on an Android 17 x86_64 emulator, fresh install, tap Connect, info dialog, Continue, Android connection request, OK, tunnel is up (tun0, foreground type systemExempted), DNS resolves, non-DNS TCP traffic bypasses the VPN. Not yet tested on a Samsung tablet with One UI 9 / Android 16.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback inside the tunnel is not included.
- Debug-signed APK. Not yet tested on a physical phone.

## License

MIT
