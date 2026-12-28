# Bundled MCU2-Model-Manager assets

This directory contains the files bundled by the RootSSH apps for page ⑦:

- `MCU2-Model-Manager-0.2.0.tar.gz` — unmodified release asset from
  [DooperJ/MCU2-Model-Manager v0.2.0](https://github.com/DooperJ/MCU2-Model-Manager/releases/tag/v0.2.0),
  GPL-3.0. SHA-256:
  `f066b702d8d5874c4458eb096802361344b6ef42cfae7ac42537e3e788ed45df`.
- `mcu2ctl` — static x86-64 Linux helper built from `mcu2ctl-src/` in this
  repository. It is a Go port of the upstream runtime Fullscreen UI and
  factory-restore behavior (not a firmware-specific offset patch).
- `mcu2ctl-src/` — helper source and unit tests. `go test ./...` covers the
  same synthetic 2026.26 / 2025.45 library fixture as upstream.
- `LICENSE-MCU2-Model-Manager.txt` / `LICENSE-THIRD-PARTY/` — upstream
  notices retained for redistribution.

Rebuild the helper on a Docker host:

```sh
cd assets/mcu2
sh build-helper.sh
```

Then copy these three runtime files into `mac/mcu2/` and
`win/scripts/mcu2/`:

```text
MCU2-Model-Manager-0.2.0.tar.gz
mcu2ctl
LICENSE-MCU2-Model-Manager.txt
```

The helper must remain an x86-64 Linux ELF (the car is x86-64), even when
RootSSH itself is built on Apple Silicon macOS.
