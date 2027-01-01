# Adthink

Adthink is a new DNS VPN and ad blocker for Android. It has a new app, a new UI and a new engine. The engine uses AdGuard dnsproxy v0.87.1.

This repo was Rethink Boosted before. It is now the Adthink project.

## Download

- APK v1.0.0: https://github.com/EEEEEEEEEEEEE3/Adthink/releases/download/v1.0.0/app-debug.apk (121,108,182 bytes)
- SHA-256: `d571f282eff87a7da74abd630958d8ecf019e01bdcf6f33cee78702776213b04`
- Web page: https://eeeeeeeeeeeee3.github.io/Adthink/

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

## Parts used

- AdGuard dnsproxy v0.87.1 (Go), wrapped with gomobile.
- Android VpnService. DNS-only tunnel: only the local DNS address goes into the tunnel.
- Jetpack Compose and Material 3 for the UI.
- Package: com.adthink.vpn. App name: Adthink. minSdk 26, targetSdk 37.

## Source layout

- `adthink-engine/`: Go engine (TUN DNS loop, rules, pools, QoS, AdGuard dnsproxy).
- `adthink-app/`: Android app (Kotlin, Compose).
- `adthink-site/`: landing page.

## Tests

- Go engine unit tests pass (including cache, TTL clamp, QoS validation, loopback DoQ/DoH3).
- Tested on an Android 17 (API 37) x86_64 emulator: VPN connect/consent, allowed queries over DoH, blocked queries (0.0.0.0), allowlist override, blocklist import from Downloads, custom profile URL validation, QoS bootstrap error banner, disconnect/reconnect, logs.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback inside the tunnel is not included.
- Debug-signed APK. Not yet tested on a physical phone.

## License

MIT
