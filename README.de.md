<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/observer-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/observer-light.svg">
  <img align="right" width="144" src="docs/observer-light.svg" alt="">
</picture>

# Nodus Observer

**Deutsch** · [English](README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Русский](README.ru.md)

Nodus Observer erfasst den Funkverkehr im MeshCore-Netz und übermittelt Paketdaten per MQTT. Über die Weboberfläche lässt sich der Knoten konfigurieren.

**Quellcode-Vorschau** · Der Build erzeugt eine ELF-Datei für das Heltec WiFi LoRa 32 V4 mit OLED-Display und GC1109-HF-Verstärker. Ein fertiges Image zum Flashen ist in dieser Vorschau nicht enthalten.

## Zielplattform

| Komponente | Konfiguration |
| --- | --- |
| Board | ESP32-S3, OLED-Display, GC1109-HF-Verstärker, 16 MiB Flash, 2 MiB PSRAM |
| MeshCore | 1.19.0 |
| Build-Kennung | `0.1.0-alpha.10.pc.3+mc.1.19.0` |

Die Links zum Installer und zu Updates in der Weboberfläche verweisen auf separat bereitgestellte Dienste.

## Quellcode im Überblick

- Die [MeshCore-Integration](firmware/alpha) umfasst die Patches, die Zugriffssteuerung, den Displaytreiber, die HTTPS-Unterstützung und die [Partitionstabelle](firmware/alpha/partitions.csv).
- [Observer](firmware/observer) erfasst Funkpakete, [Network](firmware/network) stellt die Netzwerkdienste bereit und [Storage](firmware/storage) speichert den Zustand des Knotens dauerhaft.
- Die [Weboberfläche](web/alpha) umfasst die HTML-Seite, die Stylesheets und die Übersetzungen für fünf Sprachen.
- Die [Build-Werkzeuge](tools) legen Versionen und Prüfsummen der Abhängigkeiten fest. Angaben zu Urhebern und Lizenzen stehen in den [Hinweisen zu Drittkomponenten](NOTICE.md).

## Build-Umgebung

Für den Referenzbuild kamen Windows x64, PowerShell, Git for Windows 2.56, Python 3.11, Node.js 24.19.0 und npm 11.17.0 zum Einsatz. Die optionalen Zugriffstests benötigen zusätzlich Clang aus LLVM-MinGW 20260908 UCRT x86_64.

Verwende einen frischen Checkout mit unveränderten Zeilenenden. Lege das Quellverzeichnis und das Verzeichnis `deps` nebeneinander an. Wähle für beide kurze Pfade, die nur ASCII-Zeichen enthalten. Der SDK-Pfad kommt in der Befehlszeile des Compilers mehrfach vor. Wird die Befehlszeile zu lang, kann Windows den Fehler `CreateProcess: No such file or directory` melden, obwohl die Datei vorhanden ist.

### Abhängigkeiten

1. Installiere die folgenden PlatformIO-Pakete für Espressif 32 6.11.0 unter `.platformio/packages` in deinem Benutzerverzeichnis. Falls du ein anderes Verzeichnis verwendest, übergib beiden Skripten mit `--packages` denselben Pfad.

   | Paket | Version |
   | --- | --- |
   | `framework-arduinoespressif32` | `3.20017.241212+sha.dcc1105b` (Arduino-ESP32 2.0.17) |
   | `toolchain-xtensa-esp32s3` | `8.4.0+2021r2-patch5` |
   | `tool-esptoolpy` | `1.40501.0` (nur Versionsprüfung) |

2. Speichere das [MeshCore-Archiv](https://codeload.github.com/meshcore-dev/MeshCore/zip/a2921870ce519bc05db29e1a8aa6d717ba19624c) als `../deps/meshcore-a292187.zip` und das [RadioLib-Archiv](https://codeload.github.com/jgromes/RadioLib/zip/2325a38a89dd0f0e402c19f67fe910111da1e246) als `../deps/radiolib-2325a38.zip`. Vor dem Entpacken gleicht das Vorbereitungsskript beide Archive mit den Angaben in [upstream.json](firmware/alpha/upstream.json) ab.
3. Entpacke die in [libraries.json](tools/libraries.json) aufgeführten PlatformIO-Bibliotheken jeweils nach `../deps/lib/<name>`. Beachte die Registry-ID und die Version des jeweiligen Eintrags. Verwende als Verzeichnisnamen nur den Bibliotheksnamen ohne Anbieterpräfix. Bei `rweather/Crypto` muss die Headerdatei beispielsweise unter `../deps/lib/Crypto/utility/EndianUtil.h` liegen. Das Skript kopiert nur aufgeführte Dateien mit passender Prüfsumme. AsyncElegantOTA stammt aus dem MeshCore-Archiv.
4. Für die Weboberfläche kommt esbuild 0.25.12 zum Einsatz. Beim ersten Aufruf benötigt `npm.cmd ci` Zugriff auf die npm-Registry. Liegen bereits alle Pakete in den vorgegebenen Versionen im Cache, kannst du `--offline` ergänzen.

## Build und Tests

Führe die Befehle in PowerShell im Stammverzeichnis des Repositorys der Reihe nach aus. Passe `$packages` an dein Paketverzeichnis an. Brich beim ersten Fehler ab.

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

Die Tests prüfen das Speichern von Einstellungen und die Auswertung von Antworten. Der Build packt die Weboberfläche, wendet die Patches ausschließlich unter `out/src` an und kompiliert 321 Übersetzungseinheiten. Beim Linken kommen 37 Bibliotheksarchive zum Einsatz. Das [Build-Profil](tools/profile.json) legt die Compileroptionen und die Reihenfolge beim Linken fest. Für MQTT benennt das Skript zwei importierte Symbole um. Das betrifft nur die lokale Kopie einer einzelnen SDK-Objektdatei. Nach dem Build stellt der PowerShell-Block den ursprünglichen Wert von `SOURCE_DATE_EPOCH` wieder her.

### Build-Ergebnisse

Der Build erzeugt `out/observer.elf` und `out/observer.map`. Das Skript prüft anhand der Map-Datei, ob die richtige MQTT-Objektdatei eingebunden wurde. In den ladbaren Segmenten müssen die Quellcode-Kennung und die gepackte Weboberfläche jeweils genau einmal vorkommen. Den ersten Teil der Kennung bildet der SHA-256-Hash der Eingabeliste für `firmware`, `web` und `tools`. Darauf folgen die ersten 12 Stellen des SHA-256-Hashes der vorbereiteten Quellen.

| Referenzdatei unter Windows x64 | SHA-256 |
| --- | --- |
| `out/packed/index.html.gz` (96 799 Byte) | `760c0adb65d6dcbe599b0d5219b21c9398447b4b59a8773b107d7ad7ef1b6ef7` |
| `out/observer.elf` | `cd9e125e2c2691c34341b429e9e0596ff462ed51cd201b5e54cffa9f2b6446d8` |

Der feste Zeitstempel sorgt dafür, dass beim Kompilieren immer dasselbe Datum und dieselbe Uhrzeit eingebettet werden. Die Pfade der Build-Umgebung können die Debug-Abschnitte der ELF-Datei und damit deren Prüfsumme beeinflussen.

### Zugriffstests

Setze nach der Vorbereitung `$cl` auf den Pfad zu `clang++.exe` und starte die Tests auf dem Host.

```powershell
python -B tests/alpha/first_access_host.py --source out/src --output out/host --compiler "$cl"
```

Die Tests simulieren Dateisystemfehler und prüfen, ob der Knoten seinen Namen nach einem Neustart behält, wenn die Netzwerkeinstellungen über das alte Formular gespeichert wurden. Weitere Tests prüfen den Passwortwechsel über Companion, die Anmeldung von einem neuen Gerät aus und den Erhalt der Zugriffsrechte zweier Administratoren.

**Behandle die Antwort an den Administrator vertraulich.** MeshCore 1.19.0 gibt darin das neue Passwort zurück.

Anfangs sendet der Knoten alle zwei Minuten eine lokale Ankündigung. Wenn du das Administratorpasswort in Companion änderst oder im Terminal `set tx` ausführst, wird dieser Timer deaktiviert. Um das Intervall beizubehalten, ändere die Sendeleistung in der Weboberfläche unter **Funk** und lass das Intervall auf zwei Minuten stehen.

Der Start auf dem Board, die Übernahme der Einstellungen bei der Installation und der Funkbetrieb müssen separat getestet werden.
