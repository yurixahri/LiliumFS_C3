# LiliumFS (C3 Experimental Rewrite)

> **Experimental codebase** — a lightweight native [C3](https://c3-lang.org/) rewrite of **[LiliumFS](https://github.com/yurixahri/LiliumFS)** (originally built with Qt 6 / C++).

## Why C3?
- **Tiny single binary (~1 MB)** — replaces the Qt 6 runtime (`Qt6Core`, `Qt6Network`, `Qt6HttpServer`, `Qt6WebSockets`, ICU, OpenSSL) with a standalone native executable.
- **Minimal dependencies:**
  - **Linux:** links only against system `libc.so.6` and `libm.so.6`.
  - **Windows:** static CRT (`--wincrt=static`) with embedded app icon (`app.res`).
- **Drop-in compatible** with the original LiliumFS `client/` frontend and `config.json` (HTTP Range `206` streaming, WebSocket chunked uploads, bcrypt auth, tar archive streaming, CORS + Private Network Access, and raw `%23` / `#` URL handling).

## Prerequisites
- **C3 compiler (`c3c`)** v0.8.1+ on `PATH`
- **[`ext.c3l`](https://github.com/yurixahri/ext.c3l)** (patched fork with Windows, JSON, WebSocket session, and `mingw-x64` fixes):
  ```bash
  git clone https://github.com/yurixahri/ext.c3l.git <c3c_dir>/lib/ext.c3l
  ```
- **Windows only (optional, to rebuild `app.res` from `app.rc` / `icon.ico`):** `windres` or `rc.exe`

## Build

Make sure the `lib/` directory exists (or clone `ext.c3l` into `lib/ext.c3l`), then run:

### Windows
```powershell
c3c build win --libdir <c3c_dir>/lib -g0
```

### Linux
```bash
mkdir -p lib
c3c build linux --libdir <c3c_dir>/lib -g0
```

## Run
Place your LiliumFS `client/` build folder (and optional `config.json`) next to the compiled `LiliumFS` binary in `dist/`, then run:
```bash
./LiliumFS
```
*(All relative paths are resolved relative to the executable's directory.)*

## Original Project
For full feature documentation, frontend setup, and configuration details, see the main repository: https://github.com/yurixahri/LiliumFS
