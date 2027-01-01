# Adthink

Adthink is a new DNS VPN and ad blocker for Android. It has a new app, a new UI and a new engine. The engine uses AdGuard dnsproxy v0.87.1.

This repo was Rethink Boosted before. It is now the Adthink project.

## Download

- APK v1.0.0: https://github.com/EEEEEEEEEEEEE3/Adthink/releases/download/v1.0.0/app-debug.apk (121,048,182 bytes)
- SHA-256: `211bbba98554167597a9e28a9ea0eddbaf9103403093cc523b5c24d84051545f`
- Web page: https://eeeeeeeeeeeee3.github.io/Adthink/

## Features

- Protocols: DoH (https://), DoH3 (h3://), DoQ (quic://), DoT (tls://), DNSCrypt (sdns://), plain DNS (udp:// / tcp://).
- Ports are optional. Adthink uses the default port for each protocol: 443, 853 or 53.
- DNS pools: two or more servers. Modes: Fastest answer or Failover in order.
- Blocklists: import hosts files or domain lists (up to 10 MB each). Enable or delete them. Add an allowlist.
- Query log with blocked and allowed domains.
- QoS profiles: Balanced, Gaming, Streaming, Battery saving. Timeout, prefer IPv6, allow insecure TLS.
- Presets: AdGuard DNS, AdGuard Family, Cloudflare, Quad9, Google.

## Parts used

- AdGuard dnsproxy v0.87.1 (Go), wrapped with gomobile.
- Android VpnService. DNS-only tunnel: only the local DNS address goes into the tunnel.
- Jetpack Compose and Material 3 for the UI.
- Package: com.adthink.vpn. App name: Adthink. minSdk 26, targetSdk 37.

## Source layout

- `adthink-engine/`: Go engine (TUN DNS loop, rules, pools, AdGuard dnsproxy).
- `adthink-app/`: Android app (Kotlin, Compose).
- `adthink-site/`: landing page.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback is not included.
- Debug-signed APK. It was built and unit tested, but not tested on a real device here.

## License

MIT
