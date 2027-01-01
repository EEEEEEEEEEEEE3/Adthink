# Adthink

Adthink is a new DNS VPN and ad blocker for Android. It has a new app, a new UI and a new engine. The engine uses AdGuard dnsproxy v0.87.1.

This repo was Rethink Boosted before. It is now the Adthink project.

Beta repo (experimental QoS, storage and RAM work): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta

## Download

- APK v1.0.1: https://github.com/EEEEEEEEEEEEE3/Adthink/releases/download/v1.0.1/app-debug.apk (86,697,112 bytes)
- SHA-256: `e0c43267528825cf8fba01b9a05a224e2be9ad5c3b138b4780c99796dde160c2`
- Web page: https://eeeeeeeeeeeee3.github.io/Adthink/

### What changed in v1.0.1

- Fix: the VPN connection request now shows when you tap Connect. The app no longer asks for notification permission first. On some devices (for example Samsung Galaxy Tab A11+ 5G), chaining the two dialogs stopped the VPN request from showing.
- VPN start and permission errors now show in the app banner. Details are in logcat with tag `AdthinkVPN`.
- The full app and engine source is now in this repo.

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
- v1.0.1: on an Android 17 x86_64 emulator, fresh install, tap Connect, VPN connection request shows directly, tap OK, tunnel is up (tun0), DNS resolves. Not yet tested on a Samsung Galaxy Tab A11+ 5G.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback inside the tunnel is not included.
- Debug-signed APK. Not yet tested on a physical phone.

## License

MIT
