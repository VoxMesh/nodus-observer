<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/observer-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/observer-light.svg">
  <img align="right" width="144" src="docs/observer-light.svg" alt="">
</picture>

# Nodus Observer

[Deutsch](README.de.md) · **English** · [Español](README.es.md) · [Français](README.fr.md) · [Русский](README.ru.md)

Nodus Observer monitors MeshCore traffic and publishes packet data over MQTT. You can configure the node in the built-in web interface.

**Source preview** · The build produces an ELF file for the Heltec WiFi LoRa 32 V4 with an OLED display and a GC1109 RF amplifier. No flashable image is included.

## Target

| Component | Configuration |
| --- | --- |
| Board | ESP32-S3, OLED display, GC1109 RF amplifier, 16 MiB flash, 2 MiB PSRAM |
| MeshCore | 1.19.0 |
| Build identifier | `0.1.0-alpha.10.pc.3+mc.1.19.0` |

The installer and update links in the Web UI point to services deployed separately.

## Source layout

- [MeshCore integration](firmware/alpha) includes the patches, access controls, display driver, HTTPS support and [partition table](firmware/alpha/partitions.csv).
- [Observer](firmware/observer), [network](firmware/network) and [storage](firmware/storage) handle packet monitoring, network services and persistent state.
- [Web UI](web/alpha) contains the page, styles and translations for five languages.
- [Build tools](tools) pin dependency versions and checksums. See [third-party notices](NOTICE.md) for attribution and licensing.

## Build environment

The reference build used Windows x64, PowerShell, Git for Windows 2.56, Python 3.11, Node.js 24.19.0 and npm 11.17.0. The optional access tests also use Clang from LLVM-MinGW 20260908 UCRT x86_64.

Start with a clean checkout and preserve line endings. Use short ASCII paths for the source directory and its sibling `deps` directory. The compiler repeats SDK paths on the command line. Long paths can trigger a Windows `CreateProcess: No such file or directory` error even when the file exists.

### Dependencies

1. Install these PlatformIO packages for Espressif 32 6.11.0 in `.platformio/packages` under your home directory. If you use another location, pass the same path to both scripts with `--packages`.

   | Package | Version |
   | --- | --- |
   | `framework-arduinoespressif32` | `3.20017.241212+sha.dcc1105b` (Arduino-ESP32 2.0.17) |
   | `toolchain-xtensa-esp32s3` | `8.4.0+2021r2-patch5` |
   | `tool-esptoolpy` | `1.40501.0` (version check only) |

2. Save the [MeshCore archive](https://codeload.github.com/meshcore-dev/MeshCore/zip/a2921870ce519bc05db29e1a8aa6d717ba19624c) as `../deps/meshcore-a292187.zip` and the [RadioLib archive](https://codeload.github.com/jgromes/RadioLib/zip/2325a38a89dd0f0e402c19f67fe910111da1e246) as `../deps/radiolib-2325a38.zip`. The preparation script verifies the archives against [upstream.json](firmware/alpha/upstream.json) before extraction.
3. Extract the PlatformIO libraries listed in [libraries.json](tools/libraries.json) into `../deps/lib/<name>`. Use the registry ID and version from each entry and omit the owner from the directory name. For example, the header for `rweather/Crypto` belongs at `../deps/lib/Crypto/utility/EndianUtil.h`. The script copies only listed files that match the expected hashes. MeshCore supplies AsyncElegantOTA.
4. The Web UI uses esbuild 0.25.12. The first run of `npm.cmd ci` requires access to the npm registry. Add `--offline` if the cache already contains all pinned packages.

## Build and test

Run the commands in order from the repository root in PowerShell. Set `$packages` to your actual package directory. Stop if a command fails.

```powershell
$packages = "C:\pio\packages"
npm.cmd ci --ignore-scripts --no-audit --no-fund
npm.cmd test
npm.cmd run build
python -B tools/prepare.py --deps ../deps --packages "$packages"
$previousEpoch = $env:SOURCE_DATE_EPOCH
try {
    $env:SOURCE_DATE_EPOCH = '1798306803'
    python -B tools/build.py --jobs 4 --packages "$packages"
} finally {
    $env:SOURCE_DATE_EPOCH = $previousEpoch
}
```

The tests cover settings persistence and response parsing. The build packs the Web UI, applies the patches under `out/src` and compiles 321 translation units. The linker uses 37 static libraries. The [build profile](tools/profile.json) defines the compiler options and link order. Two MQTT imports are renamed in a local copy of one SDK object file. The script restores the previous value of `SOURCE_DATE_EPOCH` after the build.

### Build outputs

The build produces `out/observer.elf` and `out/observer.map`. The script checks the link map for the expected MQTT object. It also checks that the loadable segments contain exactly one copy each of the source identifier and the packed Web UI. The identifier combines a digest of the input list under `firmware`, `web` and `tools` with the first 12 hexadecimal digits of the prepared source digest.

| Reference output on Windows x64 | SHA-256 |
| --- | --- |
| `out/packed/index.html.gz` (96,799 bytes) | `760c0adb65d6dcbe599b0d5219b21c9398447b4b59a8773b107d7ad7ef1b6ef7` |
| `out/observer.elf` | `cd9e125e2c2691c34341b429e9e0596ff462ed51cd201b5e54cffa9f2b6446d8` |

The fixed timestamp makes compilation dates reproducible. Build paths may affect ELF debug sections and the resulting hash.

### Access tests

After preparation, set `$cl` to the path to `clang++.exe` and run the host tests.

```powershell
python -B tests/alpha/first_access_host.py --source out/src --output out/host --compiler "$cl"
```

These tests simulate file system failures, check that a legacy network form preserves the node name across restarts, and verify Companion password changes, login from a new device and access for two administrators.

**Keep the reply to the administrator private.** MeshCore 1.19.0 includes the new password in that reply.

The node initially sends a local advertisement every two minutes. Changing the administrator password in Companion or running `set tx` in the terminal stops these advertisements. To keep them running, change the transmit power under **Radio** in the web interface and leave the interval unchanged.

Hardware startup, settings migration during installation and radio operation require separate tests.
