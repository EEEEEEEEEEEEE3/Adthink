# Adthink

Adthink is a new DNS VPN and ad blocker for Android. It has a new app, a new UI and a new engine. The engine is written in Rust (`adthink-engine`, built as `libadthink.so`).

This repo was Rethink Boosted before. It is now the Adthink project.

Beta repo (experimental QoS, anti-censorship, storage and RAM work): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta

## Download

- Stable APK v1.0.6: https://github.com/EEEEEEEEEEEEE3/Adthink/releases/download/v1.0.6/app-debug.apk (32,129,432 bytes)
- SHA-256: `827a973c431c48d1bd84d204d39670a7e9b43a2ee995a6f09d2309081748192c`
- Web page: https://eeeeeeeeeeeee3.github.io/Adthink/
- Beta APKs v1.1.0-beta3: https://github.com/EEEEEEEEEEEEE3/Adthink-Beta/releases

### What changed in v1.0.6

Error logs in Settings, so you can copy the device log and send it back.

- Settings -> Error logs is a new card. It shows a live preview of the log, with a Copy logs button, a Refresh button and a Clear button. Tap Copy logs and paste the text in the chat.
- The copied text has three parts: a device header (app version, phone or tablet model, Android version, CPU types), the app events (VPN service start and stop, establish result, lockdown mode changes, network changes with transport/validated/DNS details, engine errors) and the native engine log (session start and end, critical task failures, TUN read and write errors, TCP connect failures, connection and flow limits).
- The app events are saved in `adthink_events.log` in the app data folder (latest 400 lines), so events from before a crash or restart are still there. The native log keeps the latest 300 lines in memory. Both logs also go to logcat (`AdthinkDiag` and `AdthinkEngine`).
- No tunnel behavior was changed in this build. The new log shows the VPN network callback events, so the next report can show why lockdown plus Wi-Fi fails on the tablet.

### What changed in v1.0.5

Rust engine rewrite, Always-on VPN lockdown full tunnel, and all v1.0.4 fixes.

The native engine was fully rewritten in Rust. The Go engine, gomobile and the `adthink-engine.aar` library are gone. The app now loads `libadthink.so` through `com.adthink.engine.Engine` (JNI).

Rust engine (`adthink-engine/`):

- Same features as before: block and allow rules (hosts lines, plain domains, `*.` wildcards, allow wins), blocked answers (A -> `0.0.0.0`, AAAA -> `::`, other types -> NXDOMAIN), stats and query log, QoS (cache, TTL limits, stale-on-error), bootstrap DNS servers, and upstreams: plain UDP/TCP, DoT, DoH, DoQ, DoH3 and DNSCrypt (`sdns://`).
- All v1.0.4 fixes are included: last-resort plain-DNS fallback to the bootstrap servers when every upstream fails (query log detail `fallback <server>`), API 29 guards, stop/start race fix, START_NOT_STICKY, and `allowFamily` on Android 10+.
- Upstream host names are resolved with direct plain UDP DNS to the bootstrap servers, never with the system resolver.
- DNS-only mode answers DNS over IPv4/UDP from the TUN. Full tunnel mode uses `netstack-smoltcp` for IPv4/IPv6 TCP/UDP forwarding, answers DNS over UDP and TCP locally, forwards UDP flows with a NAT table, and answers ICMP echo requests. Limits: 512 TCP connections, 1024 UDP flows, 60 s UDP idle timeout.

Always-on VPN + "Block connections without VPN" (lockdown) fix:

- The old check `VpnService.isLockdownEnabled()` returns `false` until a VPN is already connected. So a new tunnel started at boot or from Always-on VPN was always DNS-only, and lockdown then blocked all non-DNS traffic. Android 12+ also blocks reading the hidden `always_on_vpn_app` setting from apps.
- The service now checks `isLockdownEnabled()` again right after `establish()`, sees that lockdown is active and immediately rebuilds the tunnel as a full tunnel.
- While connected, the service watches the setting and polls `isLockdownEnabled()` every 1.5 s. When "Block connections without VPN" is turned on or off while a tunnel is running, it re-establishes the tunnel with the right routes (full tunnel or DNS-only) and restarts the engine in the matching mode.
- Manifest: `SUPPORTS_LOCKDOWN` is `true`.

Tested on an Android 16 (API 36) x86_64 emulator (the Google emulator cannot run arm64 images on an x86_64 host, so the arm64-v8a build was compiled but not run):

- Always-on VPN with lockdown on from boot: service starts, rebuilds the full tunnel, `tun0` has default IPv4 and IPv6 routes. DNS, HTTPS and HTTP checks pass (`TEST_DONE pass=true`).
- Connected in DNS-only mode, then "Block connections without VPN" turned on in Settings: service detects the change, re-establishes the full tunnel, all web checks pass.
- Lockdown turned off again while connected: service returns to DNS-only, DNS still goes through the engine, other traffic bypasses the VPN, all web checks pass.
- Fresh connect while lockdown is on: full tunnel up, all web checks pass.
- Rust engine: 60 unit tests pass, including rules, cache, QoS, bootstrap, upstreams (UDP/TCP/failover/fastest/round-robin/TC retry), DNSCrypt, last-resort bootstrap fallback, and full-tunnel TCP/UDP/DNS/ICMP forwarding through a simulated TUN.

### What changed in v1.0.4

Bug fixes so the VPN and DNS work completely (included in v1.0.5):

- Guard `setMetered(false)` for Android 10+ (API 29). The app still supports Android 8 and 9 (minSdk 26), where the old call could crash on Connect.
- Fix a stop/start race: if you disconnect while the tunnel is starting, the engine now stops too and the service no longer marks itself active after stop.
- Last-resort DNS fallback: if every configured upstream fails (and the TCP fallback pass also fails), the engine tries the configured bootstrap DNS servers as plain DNS. The query log shows `fallback <server>`. If all fail, you still get one clear error and SERVFAIL.
- Start mode is now `START_NOT_STICKY`. A system restart with a null intent stops the service instead of opening a tunnel without your action. Always-on VPN still starts the service at boot.
- `allowFamily` for IPv4/IPv6 now also applies on Android 10-12 (guard lowered from API 33 to API 29).

### What changed in v1.0.3

Fixes for "VPN on blocks everything" and DoH3 errors on Samsung One UI 9 / Android 16:

- The VPN now excludes Adthink's own DNS engine (`addDisallowedApplication`). The engine's DoH/DoH3/DoQ sockets no longer go into the tunnel, so DNS keeps working.
- `allowBypass`, `setMetered(false)`, a default network callback with `setUnderlyingNetworks`, and `allowFamily` for IPv4 and IPv6 in DNS-only mode.
- Manifest: `SUPPORTS_LOCKDOWN` is now `false` in v1.0.3. A DNS-only VPN cannot carry other apps' traffic in lockdown. If lockdown is already on, the app shows a clear message and does not start a tunnel that blocks the device. (Changed to `true` in the Rust engine update above.)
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

- `adthink-engine/`: Rust engine crate (`Cargo.toml`, `src/`).
  - `src/lib.rs`: Tokio runtime and `process_query` pipeline (rules -> cache -> upstream -> log/stats).
  - `src/rules.rs`, `src/cache.rs`, `src/qos.rs`, `src/state.rs`: block/allow rules, DNS cache, QoS settings, stats and query log.
  - `src/dns.rs`, `src/bootstrap.rs`, `src/upstream.rs`, `src/dnscrypt.rs`: DNS wire helpers, bootstrap resolver, upstream protocols (UDP/TCP/DoT/DoH/DoQ/DoH3/DNSCrypt), DNS stamps.
  - `src/tunnel.rs`: TUN I/O, DNS-only loop, lockdown full-tunnel forwarder (netstack-smoltcp TCP/UDP, UDP NAT, local DNS, ICMP echo).
  - `src/jni.rs`: JNI exports for `com.adthink.engine.Engine`.
  - `build-android.sh`: builds `libadthink.so` for arm64-v8a and x86_64 and copies it into the app's `jniLibs`.
- `adthink-app/`: Android app (Kotlin, Compose). The VPN service is `adthink-app/app/src/main/java/com/adthink/vpn/AdthinkVpnService.kt`, declared in `adthink-app/app/src/main/AndroidManifest.xml`. In lockdown it establishes a full tunnel and calls `Engine.startFullTunnel`; otherwise it calls `Engine.start` (DNS-only). The JNI bridge class is `adthink-app/app/src/main/java/com/adthink/engine/Engine.java`.
- `docs/`: landing page.

## Build from source

1. Install Rust (with `rustup target add aarch64-linux-android x86_64-linux-android`), Android SDK (API 37), NDK (r26+) and JDK 17.
2. Build the engine and copy the libraries into the app:
   `cd adthink-engine && ./build-android.sh`
   Set `ANDROID_NDK_HOME` (or `ANDROID_HOME`) first. The script installs `libadthink.so` for arm64-v8a and x86_64 into `adthink-app/app/src/main/jniLibs/`.
3. Build the app: `cd adthink-app && ./gradlew assembleDebug`

Set `ANDROID_HOME` to your Android SDK first. The APK is in `adthink-app/app/build/outputs/apk/debug/`.

Engine unit tests: `cd adthink-engine && cargo test`.

## Tests

- Rust engine unit tests pass (60 tests: rules, cache, QoS, stats/log, DNS helpers, bootstrap resolver, upstreams, DNSCrypt, last-resort bootstrap fallback, TUN DNS-only and full-tunnel TCP/UDP/DNS/ICMP forwarding).
- Tested on an Android 16 (API 36) x86_64 emulator with the Rust engine:
  - Always-on VPN + lockdown from boot -> full tunnel, DNS + HTTPS + HTTP pass (re-checked with `START_NOT_STICKY`).
  - DNS-only connected -> lockdown turned on in Settings -> service re-establishes full tunnel -> all checks pass.
  - Lockdown turned off while connected -> DNS-only again -> all checks pass.
  - Fresh connect in lockdown -> full tunnel + all checks pass.
  - Engine stats and query log show up in the app UI.
- v1.0.3 / v1.0.4 (Go engine): tested on an Android 17 (API 37) x86_64 emulator (connect/consent, DoH queries, blocked queries, allowlist override, blocklist import, QoS bootstrap error banner, disconnect/reconnect, logs, Go fallback test).
- Not yet tested on a Samsung tablet with One UI 9 / Android 16, and the arm64-v8a library has not been run on a physical device (the emulator cannot run arm64 images on this x86_64 host).
## Known limits

- ODoH is not included yet.
- DNSCrypt (`sdns://` stamps) supports direct resolvers and XSalsa20-Poly1305 (ES version 1) certificates only; relays and XChaCha20 (ES version 2) certificates are not supported.
- `sdns://` stamps for DoH/DoT/DoQ use the host name and port, resolve through bootstrap DNS and verify with system root CAs; certificate hash pinning from the stamp is not applied.
- DNS-only mode handles IPv4 UDP DNS only. In lockdown full-tunnel mode the engine also answers DNS over TCP to the local DNS address and forwards IPv4/IPv6 TCP/UDP. IPv4 fragments and UDP replies above the MTU are dropped, ICMP error messages are not generated, and pings get a local echo reply.
- In lockdown, the service first establishes a DNS-only tunnel, then detects lockdown and rebuilds it as a full tunnel within a few hundred milliseconds. Apps have no usable network during that short window.
- Debug-signed APK. Not yet tested on a physical device.

## License

MIT
