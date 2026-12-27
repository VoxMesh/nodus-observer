<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/observer-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/observer-light.svg">
  <img align="right" width="144" src="docs/observer-light.svg" alt="">
</picture>

# Nodus Observer

[Deutsch](README.de.md) · [English](README.md) · **Español** · [Français](README.fr.md) · [Русский](README.ru.md)

Nodus Observer permite supervisar el tráfico de MeshCore, publicar datos de los paquetes mediante MQTT y configurar el nodo desde el navegador.

**Versión preliminar del código fuente** · La compilación genera un archivo ELF para la Heltec WiFi LoRa 32 V4 con pantalla OLED y amplificador de radiofrecuencia GC1109. El repositorio no incluye una imagen lista para grabar en la placa.

## Plataforma de destino

| Componente | Configuración |
| --- | --- |
| Placa | ESP32-S3, pantalla OLED, amplificador de radiofrecuencia GC1109, 16 MiB de memoria flash y 2 MiB de PSRAM |
| MeshCore | 1.19.0 |
| Identificador de compilación | `0.1.0-alpha.10.pc.3+mc.1.19.0` |

En la interfaz web, los enlaces al instalador y a las actualizaciones apuntan a servicios que se despliegan por separado.

## Estructura del repositorio

- La [integración con MeshCore](firmware/alpha) incluye los parches, el control de acceso, el controlador de la pantalla, la compatibilidad con HTTPS y la [tabla de particiones](firmware/alpha/partitions.csv).
- Los módulos [Observer](firmware/observer), [network](firmware/network) y [storage](firmware/storage) se encargan de supervisar los paquetes, gestionar los servicios de red y guardar el estado del nodo.
- La [interfaz web](web/alpha) incluye la página, las hojas de estilo y las traducciones a cinco idiomas.
- Las [herramientas de compilación](tools) fijan las versiones y las sumas de verificación de las dependencias. Consulta los [avisos de terceros](NOTICE.md) para conocer los créditos y las licencias.

## Entorno de compilación

Para la compilación de referencia se usaron Windows x64, PowerShell, Git for Windows 2.56, Python 3.11, Node.js 24.19.0 y npm 11.17.0. Las pruebas opcionales de acceso también requieren el compilador Clang de LLVM-MinGW 20260908 UCRT x86_64.

Usa una copia limpia del repositorio y conserva los finales de línea originales. El directorio del proyecto y `deps` deben compartir el mismo directorio padre. Elige rutas cortas que solo contengan caracteres ASCII. La línea de comandos del compilador repite las rutas del SDK en varios argumentos. Si resulta demasiado larga, Windows puede devolver el error `CreateProcess: No such file or directory` aunque el archivo exista.

### Dependencias

1. Instala los siguientes paquetes de PlatformIO para Espressif 32 6.11.0 en `.platformio/packages` dentro de tu directorio de usuario. Si eliges otra ubicación, pasa la misma ruta a ambos scripts con `--packages`.

   | Paquete | Versión |
   | --- | --- |
   | `framework-arduinoespressif32` | `3.20017.241212+sha.dcc1105b` (Arduino-ESP32 2.0.17) |
   | `toolchain-xtensa-esp32s3` | `8.4.0+2021r2-patch5` |
   | `tool-esptoolpy` | `1.40501.0` (solo se comprueba la versión) |

2. Guarda el [ZIP de MeshCore](https://codeload.github.com/meshcore-dev/MeshCore/zip/a2921870ce519bc05db29e1a8aa6d717ba19624c) como `../deps/meshcore-a292187.zip` y el [ZIP de RadioLib](https://codeload.github.com/jgromes/RadioLib/zip/2325a38a89dd0f0e402c19f67fe910111da1e246) como `../deps/radiolib-2325a38.zip`. Antes de descomprimirlos, el script de preparación comprueba ambos archivos con los datos de [upstream.json](firmware/alpha/upstream.json).
3. Descarga del registro de PlatformIO las bibliotecas de [libraries.json](tools/libraries.json) según el identificador y la versión de cada entrada. Extrae cada biblioteca en `../deps/lib/<name>`, sin incluir el nombre del propietario. Por ejemplo, el archivo de cabecera de `rweather/Crypto` debe quedar en `../deps/lib/Crypto/utility/EndianUtil.h`. El script solo copia los archivos de la lista cuyas sumas de verificación coinciden con los valores esperados. MeshCore ya incluye AsyncElegantOTA.
4. La interfaz web usa esbuild 0.25.12. La primera ejecución de `npm.cmd ci` requiere acceso al registro de npm. Si la caché ya contiene las versiones exactas de todos los paquetes, añade `--offline`.

## Compilación y pruebas

Abre PowerShell en la raíz del repositorio. Asigna a `$packages` la ruta del directorio de paquetes y ejecuta los comandos en orden. Si alguno falla, detente en ese paso.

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

Las pruebas verifican la persistencia de los ajustes y el análisis de las respuestas. El proceso de compilación empaqueta la interfaz web, aplica los parches en `out/src`, compila 321 unidades de traducción y enlaza 37 bibliotecas estáticas. El [perfil de compilación](tools/profile.json) define las opciones del compilador y el orden de enlace. El script cambia el nombre de dos símbolos importados de MQTT en una copia local de un único archivo objeto del SDK. Al terminar, el bloque `finally` restablece el valor anterior de `SOURCE_DATE_EPOCH`.

### Archivos generados

La compilación genera `out/observer.elf` y `out/observer.map`. El script comprueba en el mapa de enlace que se haya incluido el archivo objeto de MQTT correcto. Verifica también que el identificador del código fuente y la interfaz web comprimida aparezcan una sola vez en los segmentos cargables. El identificador combina el hash SHA-256 de la lista de entradas de `firmware`, `web` y `tools` con los primeros 12 caracteres del hash SHA-256 del código fuente preparado.

| Archivo de referencia en Windows x64 | SHA-256 |
| --- | --- |
| `out/packed/index.html.gz` (96 799 bytes) | `760c0adb65d6dcbe599b0d5219b21c9398447b4b59a8773b107d7ad7ef1b6ef7` |
| `out/observer.elf` | `cd9e125e2c2691c34341b429e9e0596ff462ed51cd201b5e54cffa9f2b6446d8` |

La marca de tiempo fija permite reproducir la fecha y la hora de compilación. Las rutas de compilación pueden afectar a las secciones de depuración del ELF y, por tanto, a su hash.

### Pruebas de acceso

Una vez preparado el código, asigna a `$cl` la ruta de `clang++.exe` y ejecuta las pruebas en el equipo de desarrollo.

```powershell
python -B tests/alpha/first_access_host.py --source out/src --output out/host --compiler "$cl"
```

Estas pruebas simulan fallos del sistema de archivos y comprueban que, al guardar los ajustes de red desde el formulario antiguo, el nodo conserve su nombre tras reiniciarse. También verifican el cambio de contraseña desde Companion, el inicio de sesión desde un dispositivo nuevo y la conservación de los permisos de dos administradores.

**No compartas la respuesta que recibe el administrador.** MeshCore 1.19.0 incluye en ella la nueva contraseña.

Al principio, el nodo envía un anuncio local cada dos minutos. Si cambias la contraseña de administrador en Companion o ejecutas `set tx` en la terminal, se desactiva ese temporizador. Para que el nodo siga enviando los anuncios, cambia la potencia de transmisión en la sección **Radio** de la interfaz web y deja el intervalo en dos minutos.

El arranque de la placa, la migración de los ajustes durante la instalación y el funcionamiento de la radio requieren pruebas por separado.
