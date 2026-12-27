# Third-party notices

## Files in this tree

- The [firmware patches](firmware/alpha) contain context and changes to MeshCore 1.19.0 at `a2921870ce519bc05db29e1a8aa6d717ba19624c`. See the [MeshCore MIT license and copyright notice](licenses/MeshCore.txt). The upstream source is downloaded separately. [prepare.py](tools/prepare.py) defines the patch order.
- `esp_httpd_priv.h` and `osal.h` are unmodified headers from ESP-IDF 4.4.7. The [source paths and checksums](firmware/alpha/https-sdk/PROVENANCE.md) and [Apache License 2.0](firmware/alpha/https-sdk/LICENSE) are included. [thermal_probe.cpp](firmware/alpha/thermal_probe.cpp) identifies the temperature-reading code adapted from Espressif’s ESP32-S3 driver. HTTP requests and session shutdown use the SDK interfaces from this version.
- [broker_presets.cpp](firmware/network/broker_presets.cpp) embeds the public [GTS Root R4](https://pki.goog/repository/) and [ISRG Root X1](https://letsencrypt.org/certificates/) certificates. [Publisher metadata](firmware/alpha/publisher-root.json) contains public verification keys. The update working directory is excluded.

## External build inputs

- The build uses the MeshCore and RadioLib 7.8.1 (MIT) archives linked in the [build instructions](README.md). [libraries.json](tools/libraries.json) lists the Arduino libraries. This tree excludes these external packages and the compiler.
- The build targets [Arduino-ESP32 2.0.17](https://github.com/espressif/arduino-esp32/tree/dcc1105b0cf1322a437b354c336f2abf72b7e512) and its ESP32-S3 SDK. [build.py](tools/build.py) extracts `mqtt_client.c.obj` from `libmqtt.a` and redirects only the calls to `xTaskCreatePinnedToCore` and `vTaskDelete` to Observer handlers. The original SDK archive remains unchanged. The application version descriptor is prepared separately from `libapp_update.a`.
- The Web UI build uses esbuild 0.25.12 (MIT). [package-lock.json](package-lock.json) pins the package versions and integrity hashes.

Third-party materials remain subject to their own licenses. The original Nodus code is available under the [MIT license](LICENSE). The [artwork policy](BRANDING.md) applies to the Nodus logos, favicon and OLED boot image, including images embedded in source files. When distributing a compiled application, account for the libraries, SDK components and artwork in that build, including any required source and relinking materials.
