# airplay-g3

Minimalist pure-C99 **AirPlay Screen Mirroring** receiver (video-only MVP) targeting rooted **DJI Goggles 3** (`e3t_zv902`, aarch64 Linux/Bionic, fw `01.00.1600`).

## Features
- Zero heavy frameworks (no OpenSSL, GStreamer, FFmpeg, Avahi, or libplist).
- **Crypto**: [Monocypher 4.0.2](https://github.com/LoupVaillant/Monocypher) (`X25519`, `Ed25519`, `SHA-512`) + pure C99 FIPS-197 `AES-128-CTR`.
- **FairPlay SAP v3**: vendored PlayFair (`third_party/playfair/`, GPL-3.0-compatible; see `third_party/playfair/ATTRIBUTION.md`).
- **mDNS/DNS-SD**: zero-dep UDP 5353 responder (`_airplay._tcp` + `_raop._tcp`, default name `DJI Goggles 3`).
- **Mirroring**: static 2 MiB + 512 B headroom frame buffer (zero per-frame `malloc`, zero eMMC writes), streaming AES-128-CTR decrypt, in-place AVCC → Annex-B conversion, automatic SPS/PPS prepend on IDR.
- **Abstract video sink** (`include/airplay_sink.h`): `on_video_config`, `on_h264_au(ctx, data, len, pts_us, is_idr)`, `on_session_end`.
- **Memory**: peak host RSS ~944 KiB on 640×360 test stream (~3.0–3.5 MiB expected peak at 1080p with full 2 MiB IDR buffer, well under 16 MiB limit).

## Build & Test
```sh
make test             # Host ASan + LSan + UBSan unit tests
make host-release     # Optimized stripped x86_64 binary (build/release/airplay-g3)
make aarch64-release  # Optimized stripped aarch64 glibc binary (build/aarch64/airplay-g3)
```

For DJI Goggles 3 (Android Bionic `/system/lib64/libc.so`), use the prebuilt fully static `aarch64` binary at `dist/airplay-g3-static` (795 KiB, SHA-256 in `dist/airplay-g3-static.sha256`: `1564dff1451530c533972f8033689fec1eb3ccce7e0cd96bc371cc87dc0dff65`).

## Limitations
- **Video-only MVP**: audio streams (`type: 96`) are drained to a UDP blackhole so Bluetooth headphones can stay paired to the iPhone.
- **DRM content** (Netflix, Disney+, Apple TV+, etc.): iOS sends a black screen due to FairPlay/HDCP.
- **Hardware sink (`sink_g3`)**: pending integration with Goggles 3 `vc_decoder` (`lib_vc_decoder.so` / `libOmxVC8000DCodec.so`) and `/dev/dji_display`.

## License
GNU General Public License v3.0 or later (`LICENSE`).
