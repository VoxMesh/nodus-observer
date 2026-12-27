<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/observer-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/observer-light.svg">
  <img align="right" width="144" src="docs/observer-light.svg" alt="">
</picture>

# Nodus Observer

[Deutsch](README.de.md) · [English](README.md) · [Español](README.es.md) · **Français** · [Русский](README.ru.md)

Nodus Observer surveille le trafic MeshCore, publie les données des paquets via MQTT et permet de configurer le nœud depuis un navigateur.

**Aperçu du code source** · La compilation produit un fichier ELF pour la carte Heltec WiFi LoRa 32 V4 équipée d’un écran OLED et d’un amplificateur RF GC1109. Le dépôt ne contient pas d’image prête à flasher.

## Plateforme cible

| Composant | Configuration |
| --- | --- |
| Carte | ESP32-S3, écran OLED, amplificateur RF GC1109, 16 Mio de mémoire flash, 2 Mio de PSRAM |
| MeshCore | 1.19.0 |
| Identifiant de compilation | `0.1.0-alpha.10.pc.3+mc.1.19.0` |

Dans l’interface web, les liens vers l’outil d’installation et les mises à jour pointent vers des services déployés séparément.

## Organisation du dépôt

- Le répertoire [firmware/alpha](firmware/alpha) regroupe les éléments d’intégration de MeshCore. Il contient les correctifs, le code de contrôle des accès, le pilote de l’écran, la prise en charge de HTTPS et la [table de partitions](firmware/alpha/partitions.csv).
- Les modules [Observer](firmware/observer), [réseau](firmware/network) et [stockage](firmware/storage) assurent respectivement la surveillance des paquets, les services réseau et la persistance des données.
- Le répertoire [web/alpha](web/alpha) regroupe la page de l’interface web, les feuilles de style et les traductions en cinq langues.
- Les [outils de compilation](tools) fixent les versions des dépendances et leurs sommes de contrôle. Les [mentions relatives aux composants tiers](NOTICE.md) indiquent les auteurs et les licences.

## Environnement de compilation

La compilation de référence a été réalisée sous Windows x64 avec PowerShell, Git for Windows 2.56, Python 3.11, Node.js 24.19.0 et npm 11.17.0. Les tests facultatifs de contrôle des accès utilisent également le compilateur Clang fourni avec LLVM-MinGW 20260908 UCRT x86_64.

Partez d’une copie propre du dépôt et conservez les fins de ligne d’origine. Placez le répertoire des sources et le répertoire `deps` côte à côte. Utilisez des chemins courts composés uniquement de caractères ASCII. Le chemin du SDK apparaît à plusieurs reprises sur la ligne de commande du compilateur. Si cette ligne est trop longue, Windows peut renvoyer l’erreur `CreateProcess: No such file or directory` même si le fichier existe.

### Dépendances

1. Installez les paquets PlatformIO suivants pour Espressif 32 6.11.0 dans le sous-répertoire `.platformio/packages` de votre dossier personnel. Si vous choisissez un autre emplacement, indiquez le même chemin aux deux scripts avec l’option `--packages`.

   | Paquet | Version |
   | --- | --- |
   | `framework-arduinoespressif32` | `3.20017.241212+sha.dcc1105b` (Arduino-ESP32 2.0.17) |
   | `toolchain-xtensa-esp32s3` | `8.4.0+2021r2-patch5` |
   | `tool-esptoolpy` | `1.40501.0` (seule la version est vérifiée) |

2. Enregistrez l’[archive de MeshCore](https://codeload.github.com/meshcore-dev/MeshCore/zip/a2921870ce519bc05db29e1a8aa6d717ba19624c) sous `../deps/meshcore-a292187.zip` et l’[archive de RadioLib](https://codeload.github.com/jgromes/RadioLib/zip/2325a38a89dd0f0e402c19f67fe910111da1e246) sous `../deps/radiolib-2325a38.zip`. Avant de les extraire, le script de préparation vérifie les deux archives à l’aide des valeurs consignées dans [upstream.json](firmware/alpha/upstream.json).
3. Pour chaque bibliothèque répertoriée dans [libraries.json](tools/libraries.json), utilisez l’identifiant et la version indiqués pour la télécharger depuis le registre PlatformIO. Extrayez-la dans `../deps/lib/<name>` en omettant le nom du propriétaire. Par exemple, pour `rweather/Crypto`, le fichier d’en-tête doit se trouver dans `../deps/lib/Crypto/utility/EndianUtil.h`. Le script copie uniquement les fichiers de la liste dont l’empreinte correspond à la valeur attendue. MeshCore fournit AsyncElegantOTA.
4. L’interface web utilise esbuild 0.25.12. La première exécution de `npm.cmd ci` nécessite un accès au registre npm. Si le cache contient déjà tous les paquets dans les versions requises, ajoutez `--offline`.

## Compilation et tests

Dans PowerShell, placez-vous à la racine du dépôt. Adaptez la valeur de `$packages` au chemin de votre répertoire de paquets. Exécutez les commandes dans l’ordre et arrêtez-vous à la première erreur.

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

Les tests vérifient la persistance des paramètres et l’analyse des réponses. Les scripts regroupent et compressent les fichiers de l’interface web, puis appliquent les correctifs dans `out/src`. La compilation porte sur 321 unités de traduction et l’édition des liens fait intervenir 37 bibliothèques statiques. Le [profil de compilation](tools/profile.json) définit les options du compilateur et l’ordre d’édition des liens. Pour renommer deux symboles MQTT importés, le script ne modifie qu’une copie locale d’un fichier objet du SDK. À la fin de la compilation, le bloc `finally` rétablit la valeur précédente de `SOURCE_DATE_EPOCH`.

### Fichiers générés

La compilation produit `out/observer.elf` et `out/observer.map`. Le script vérifie dans la carte d’édition des liens que le bon fichier objet MQTT a été inclus. L’identifiant des sources et l’interface web compressée doivent chacun apparaître une seule fois dans les segments chargeables. L’identifiant associe l’empreinte de la liste des fichiers d’entrée de `firmware`, `web` et `tools` aux 12 premiers caractères de l’empreinte des sources préparées.

| Fichier de référence sous Windows x64 | SHA-256 |
| --- | --- |
| `out/packed/index.html.gz` (96 799 octets) | `760c0adb65d6dcbe599b0d5219b21c9398447b4b59a8773b107d7ad7ef1b6ef7` |
| `out/observer.elf` | `cd9e125e2c2691c34341b429e9e0596ff462ed51cd201b5e54cffa9f2b6446d8` |

L’horodatage fixe garantit que les dates de compilation restent identiques d’une exécution à l’autre. Les chemins de compilation peuvent toutefois modifier les sections de débogage du fichier ELF et donc son empreinte.

### Tests de contrôle des accès

Après la préparation des sources, affectez à `$cl` le chemin de `clang++.exe` et lancez les tests sur la machine hôte.

```powershell
python -B tests/alpha/first_access_host.py --source out/src --output out/host --compiler "$cl"
```

Ces tests simulent des défaillances du système de fichiers. Ils vérifient aussi que le nœud conserve son nom au redémarrage lorsque les paramètres réseau ont été enregistrés avec l’ancien formulaire. Ils couvrent également le changement de mot de passe dans Companion, la connexion depuis un nouvel appareil et le maintien des droits de deux administrateurs.

**Ne publiez pas la réponse adressée à l’administrateur.** MeshCore 1.19.0 y inclut le nouveau mot de passe.

Au départ, le nœud envoie une annonce locale toutes les deux minutes. Si vous modifiez le mot de passe administrateur dans Companion ou exécutez `set tx` dans le terminal, ces envois s’arrêtent. Pour conserver ce rythme, réglez la puissance d’émission dans la rubrique **Radio** de l’interface web sans modifier l’intervalle.

Le démarrage sur la carte, la migration des paramètres lors de l’installation et le fonctionnement de la radio nécessitent des essais distincts sur le matériel.
