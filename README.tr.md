# PE Parser

[English](README.md) | **Türkçe**

![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**PE Parser**, Windows çalıştırılabilir dosyalarını (`.exe`, `.dll`, `.sys`)
**çalıştırmadan** inceleyen bir komut satırı aracıdır. Dosyanın iç yapısını
(header'lar, section'lar, import/export tabloları, resource'lar, dijital imza
bilgileri) okur, yapısal tutarsızlıkları ve dikkat çekici özellikleri
açıklamalarıyla birlikte raporlar.

Statik dosya analizi ve zararlı yazılım araştırmaları için tasarlanmıştır:

- 🔒 **Güvenli:** İncelenen dosya hiçbir zaman çalıştırılmaz, değiştirilmez ve hiçbir yere gönderilmez.
- 🧱 **Bozuk dosyalara dayanıklı:** Eksik, kesik veya kasıtlı olarak bozulmuş dosyalar aracı çökertmez.
- 💬 **Açıklanabilir:** Her bulgu neden önemli olduğunu ve hangi masum nedenlerle de görülebileceğini anlatır.
- 📦 **Bağımlılıksız:** Yalnızca C++20 standart kütüphanesi kullanılır.
- 🖥️ **x86 ve x64:** PE32 (32-bit) ve PE32+ (64-bit) dosyaların ikisi de desteklenir.

> ⚠️ PE Parser bir dosyanın zararlı olup olmadığına **karar vermez.** Raporladığı
> göstergeler, analistin daha yakından bakması gereken noktalardır.

---

## İçindekiler

1. [Kurulum](#1-kurulum)
2. [Hızlı başlangıç](#2-hızlı-başlangıç)
3. [Komut satırı seçenekleri](#3-komut-satırı-seçenekleri)
4. [Kullanım örnekleri](#4-kullanım-örnekleri)
5. [Raporu okumak](#5-raporu-okumak)
6. [Çıkış kodları](#6-çıkış-kodları)
7. [Örnek dosyalar ve raporlar](#7-örnek-dosyalar-ve-raporlar)
8. [Testleri çalıştırmak](#8-testleri-çalıştırmak)
9. [Sık sorulan sorular](#9-sık-sorulan-sorular)
10. [Sınırlamalar](#10-sınırlamalar)
11. [Proje yapısı ve dokümanlar](#11-proje-yapısı-ve-dokümanlar)

---

## 1. Kurulum

Gerekenler: **CMake 3.20+** ve **C++20 destekli bir derleyici**.

### macOS

```sh
xcode-select --install        # Apple Clang derleyicisi
brew install cmake            # Homebrew ile CMake
```

### Linux (Ubuntu / Debian)

```sh
sudo apt update
sudo apt install build-essential cmake
```

### Windows

1. [Visual Studio 2022](https://visualstudio.microsoft.com/) kurun ve
   **"Desktop development with C++"** iş yükünü seçin (CMake de bununla gelir).
2. Aşağıdaki komutları **"Developer PowerShell for VS 2022"** içinde çalıştırın.

### Derleme

Proje klasöründe:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

Derlenen program:

| Sistem | Konum |
| ------ | ----- |
| macOS / Linux | `build/peparser` |
| Windows | `build\Release\peparser.exe` |

İsteğe bağlı olarak sisteme kurmak için (macOS/Linux'ta `sudo` gerekebilir):

```sh
cmake --install build
```

Kurulduktan sonra `peparser` komutu her klasörden çalışır. Aşağıdaki
örneklerde program bu şekilde çağrılıyor; kurmadıysanız `peparser` yerine
`./build/peparser` yazın.

---

## 2. Hızlı başlangıç

```sh
peparser program.exe
```

Bu kadar. Rapor terminale yazdırılır. Bir raporun başı şuna benzer:

```
PE Parser 1.0.0 - static analysis report
========================================

FILE INFORMATION
================
  Name                        hello_pe64.exe
  Size                        3,584 bytes
  Type                        PE32+ executable (Windows Console), x86-64 (AMD64)
  Format                      PE32+
  Architecture                x86-64 (AMD64)
  MD5                         98b43a94a551e39f242e1e9c1d038079
  SHA-1                       9338dc0013461b84b22a10f050cf6b623e4285ee
  SHA-256                     8906e69165e36a9b7cc4f8e99279077ef57f55bb436843767f8b05502afb5f3a
```

---

## 3. Komut satırı seçenekleri

```
peparser [seçenekler] <dosya>
```

| Seçenek | Açıklama | Varsayılan |
| ------- | -------- | ---------- |
| `-f`, `--format <biçim>` | Rapor biçimi: `text`, `json` veya `markdown` (`md`) | `text` |
| `-o`, `--output <dosya>` | Raporu ekrana yazmak yerine dosyaya kaydeder | ekran |
| `-s`, `--strings` | Dosyadaki okunabilir metinleri (ASCII ve UTF-16) rapora ekler | kapalı |
| `--min-string-length <n>` | Rapora eklenecek metinlerin en kısa uzunluğu (2–256) | `5` |
| `--max-strings <n>` | Rapora eklenecek en fazla metin sayısı | `2000` |
| `--entropy-threshold <x>` | "Yüksek entropi" sayılacak eşik, bit/bayt (0–8) | `7.2` |
| `--max-file-size <MiB>` | Bundan büyük dosyaları reddeder (1–4096) | `512` |
| `-h`, `--help` | Yardımı gösterir | |
| `-V`, `--version` | Sürümü gösterir | |

Seçenekler iki şekilde yazılabilir: `--format json` veya `--format=json`.
Adı `-` ile başlayan bir dosya için `--` kullanın: `peparser -- -dosya.exe`.

---

## 4. Kullanım örnekleri

### Temel inceleme

```sh
peparser program.exe
```

### JSON raporu oluşturmak

Başka araçlarla işlemek veya arşivlemek için:

```sh
peparser -f json program.exe                     # ekrana
peparser -f json -o rapor.json program.exe       # dosyaya
```

### Markdown raporu oluşturmak

GitHub'da, wiki'de veya bir dokümanda paylaşmak için:

```sh
peparser -f markdown -o rapor.md kutuphane.dll
```

### Dosyadaki metinleri listelemek

URL'ler, dosya yolları, hata mesajları gibi ipuçlarını görmek için:

```sh
peparser --strings program.exe
peparser --strings --min-string-length 8 program.exe     # daha uzun metinler
```

### Entropi eşiğini değiştirmek

Daha hassas (daha çok uyarı) veya daha seçici (daha az uyarı) analiz için:

```sh
peparser --entropy-threshold 6.8 program.exe     # daha hassas
peparser --entropy-threshold 7.6 program.exe     # daha seçici
```

### Bir klasördeki tüm dosyaları incelemek

macOS / Linux:

```sh
mkdir -p raporlar
for f in ornekler/*; do
  peparser -f json -o "raporlar/$(basename "$f").json" "$f"
done
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force raporlar | Out-Null
Get-ChildItem ornekler | ForEach-Object {
  .\build\Release\peparser.exe -f json -o "raporlar\$($_.Name).json" $_.FullName
}
```

### JSON raporunu `jq` ile sorgulamak

```sh
# Tüm import edilen fonksiyonlar (DLL!Fonksiyon)
peparser -f json kutuphane.dll | jq -r '.pe.imports[] | .dll as $d | .functions[] | "\($d)!\(.name // "#\(.ordinal)")"'

# Yalnızca orta ve yüksek önemdeki bulgular
peparser -f json program.exe | jq '.findings[] | select(.severity == "medium" or .severity == "high")'

# Section adları ve entropileri
peparser -f json program.exe | jq -r '.pe.sections[] | "\(.name)\t\(.entropy)"'
```

JSON alanlarının tamamı [docs/report-format.md](docs/report-format.md) içinde anlatılıyor.

---

## 5. Raporu okumak

Metin raporu şu bölümlerden oluşur:

| Bölüm | İçerik |
| ----- | ------ |
| **FILE INFORMATION** | Dosya adı, boyut, türü, mimari (x86/x64), MD5 / SHA-1 / SHA-256 |
| **DOS / COFF / OPTIONAL HEADER** | PE başlık alanları ve anlamları (ör. `DLL`, `NX_COMPAT`) |
| **DATA DIRECTORIES** | Import, export, resource, debug gibi tabloların konumları |
| **SECTIONS** | Her section'ın adresi, boyutu, izinleri (`R`ead / `W`rite / e`X`ecute) ve entropisi |
| **IMPORTS** | Programın kullandığı DLL'ler ve fonksiyonlar |
| **EXPORTS** | DLL'in dışarıya sunduğu fonksiyonlar |
| **RESOURCES** | Gömülü kaynaklar (ikon, manifest, sürüm bilgisi...) |
| **DEBUG DIRECTORY** | Derleme sırasındaki PDB dosya yolu ve GUID |
| **DIGITAL SIGNATURE** | Dijital imza tablosu bilgileri (imza **doğrulanmaz**) |
| **OVERLAY** | Dosyanın sonuna eklenmiş, Windows'un yüklemediği veri |
| **FINDINGS** | Yapısal sorunlar ve göstergeler, en önemliden başlayarak |
| **STRINGS** | Yalnızca `--strings` ile: dosyadaki okunabilir metinler |

### Entropi nedir?

Entropi, verinin ne kadar "rastgele" göründüğünü 0 ile 8 arasında ölçer.

- **0–5:** Normal kod ve veri
- **5–7:** Sıkışık veri, normal olabilir
- **7.2 üzeri:** Sıkıştırılmış veya şifrelenmiş veri. Section tablosunda `!` ile işaretlenir.

Çalıştırılabilir bir section'da yüksek entropi, kodun paketlenmiş (packed)
olabileceğine işaret eder. Ama sıkıştırılmış resim ve ikonlarda da yüksek
entropi normaldir.

### Bulgular (FINDINGS)

Her bulgu şu biçimde gösterilir:

```
  [MEDIUM] SECTION_WX (indicator)
      Section "UPX0" is writable and executable
      Section "UPX0" has both MEM_WRITE and MEM_EXECUTE. Compilers keep code and writable data
      apart; W+X memory is typical of self-modifying code, unpacking stubs and some JIT or legacy
      toolchains.
```

| Önem | Anlamı |
| ---- | ------ |
| `HIGH` | Dosya ciddi şekilde bozuk; Windows büyük ihtimalle yüklemez |
| `MEDIUM` | Belirgin bir standart dışılık veya güçlü bir analiz ipucu |
| `LOW` | Küçük bir tutarsızlık veya zayıf bir ipucu |
| `INFO` | Bilgi amaçlı, genellikle zararsız |

| Kategori | Anlamı |
| -------- | ------ |
| `structure` | Dosya PE standardına uymuyor veya hasarlı |
| `indicator` | Analistin dikkat etmesi gereken bir özellik (ör. paketlenmiş kod belirtisi) |

Tüm bulguların listesi ve tetiklenme koşulları: [docs/findings.md](docs/findings.md).

---

## 6. Çıkış kodları

Betiklerde ve toplu taramalarda sonucu ayırt etmek için:

| Kod | Anlamı |
| --- | ------ |
| `0` | Dosya geçerli bir PE olarak analiz edildi |
| `1` | Hatalı komut satırı kullanımı |
| `2` | Dosya okunamadı veya rapor yazılamadı |
| `3` | Dosya geçerli/tam bir PE değil (rapor yine de hash'leri ve dosya türünü içerir) |

```sh
peparser -f json -o rapor.json dosya.bin
if [ $? -eq 3 ]; then echo "PE dosyası değil"; fi
```

---

## 7. Örnek dosyalar ve raporlar

Depoda hiçbir çalıştırılabilir dosya bulunmaz. Bunun yerine, denemek için
zararsız örnek PE dosyaları üreten bir araç vardır. Bu dosyaların "kodu"
birkaç yer tutucu komuttan ibarettir ve hiçbir işlev içermez.

```sh
./build/examples/generate_samples ornekler/
peparser ornekler/hello_pe64.exe
```

| Örnek | Açıklama | Hazır rapor |
| ----- | -------- | ----------- |
| `hello_pe32.exe` | Temiz bir 32-bit (x86) program | – |
| `hello_pe64.exe` | Temiz bir 64-bit (x64) program | [metin](examples/reports/hello_pe64.txt) |
| `sample_dll64.dll` | Export, resource, debug bilgisi ve örnek imza tablosu içeren 64-bit DLL | [Markdown](examples/reports/sample_dll64.md), [JSON](examples/reports/sample_dll64.json) |
| `indicators_demo.exe` | Göstergeleri bilerek tetikleyen yapı: paketleyici tarzı section'lar, yüksek entropi, overlay | [metin](examples/reports/indicators_demo.txt), [Markdown](examples/reports/indicators_demo.md) |

---

## 8. Testleri çalıştırmak

```sh
ctest --test-dir build --output-on-failure
```

Testler; hash doğruluğunu, PE ayrıştırmayı, bozuk ve kesik dosyaları,
rastgele bozulmuş binlerce dosyayı, rapor biçimlerini ve komut satırını
kapsar.

Bellek hatalarını yakalamak için AddressSanitizer ve UndefinedBehaviorSanitizer
ile test (macOS / Linux):

```sh
cmake --preset sanitize
cmake --build --preset sanitize
ctest --preset sanitize
```

---

## 9. Sık sorulan sorular

**Zararlı bir dosyayı incelemek güvenli mi?**
PE Parser dosyayı yalnızca okur; asla çalıştırmaz ve içindeki kodu
yorumlamaz. Yine de zararlı yazılım analizini ayrı bir analiz makinesinde
veya sanal makinede yapmak iyi bir alışkanlıktır.

**Dosyam internete gönderiliyor mu?**
Hayır. Araçta hiçbir ağ kodu yoktur; analiz tamamen bilgisayarınızda yapılır.

**Rapor "zararlı" veya "temiz" diyor mu?**
Hayır. Göstergeler yalnızca dikkat edilmesi gereken özellikleri gösterir.
Örneğin yasal kurulum programları ve korumalı ticari yazılımlar da yüksek
entropi veya paketleyici izleri taşıyabilir.

**Dijital imzanın geçerli olup olmadığını söylüyor mu?**
Hayır, yalnızca imza tablosunun varlığını ve bilgilerini gösterir.
Doğrulama için Windows'ta `signtool verify /pa dosya.exe`, diğer
sistemlerde `osslsigncode verify dosya.exe` kullanın.

**.exe dışındaki dosyaları da inceleyebilir mi?**
`.dll`, `.sys`, `.ocx`, `.scr`, `.efi` gibi tüm PE dosyalarını inceler. PE
olmayan bir dosya verirseniz türünü (ELF, Mach-O, PDF, ZIP...) ve hash'lerini
raporlar ve `3` çıkış koduyla biter.

**Çok büyük bir dosya "larger than the limit" hatası veriyor.**
Varsayılan sınır 512 MiB'dir; `--max-file-size 2048` gibi bir değerle
artırabilirsiniz.

**Terminalde garip karakterler veya `\x1b` gibi ifadeler görüyorum.**
Bu bilinçli bir güvenlik önlemidir. Dosyanın içindeki kontrol karakterleri
terminalinizi etkilemesin diye görünür biçimde (`\x1b`) yazdırılır.

---

## 10. Sınırlamalar

- Dijital imzalar **doğrulanmaz**, yalnızca bilgileri gösterilir.
- Kod disassemble edilmez ve çalıştırılmaz; analiz yalnızca dosya yapısına dayanır.
- Henüz ayrıştırılmayan yapılar: Rich header, delay-load import'lar, relocation'lar, load configuration (CFG), .NET metadata (yalnızca .NET olduğu tespit edilir), sürüm bilgisi kaynağının içeriği.
- Dosya analiz için belleğe yüklenir (varsayılan sınır 512 MiB).
- Kod taşınabilir C++20 olarak yazıldı ve platforma özel API kullanmaz, ancak şu ana kadar yalnızca macOS'ta derlenip test edildi. Linux ve Windows derlemeleri henüz doğrulanmadı.
- Windows'ta, etkin kod sayfasıyla ifade edilemeyen karakterler içeren dosya adları desteklenmez.
- Göstergeler sezgiseldir: hem yanlış alarm hem de gözden kaçırma olabilir.

---

## 11. Proje yapısı ve dokümanlar

```
include/peparser/   Kütüphane başlık dosyaları
src/                Kütüphane kaynak kodu
src/cli/            Komut satırı arayüzü
tests/              Birim, negatif ve uçtan uca testler
examples/           Örnek dosya üreticisi ve hazır raporlar
docs/               Teknik dokümanlar
```

| Doküman | İçerik |
| ------- | ------ |
| [docs/architecture.md](docs/architecture.md) | Mimari ve tasarım kararları |
| [docs/security.md](docs/security.md) | Güvenlik modeli ve alınan önlemler |
| [docs/findings.md](docs/findings.md) | Tüm bulguların listesi |
| [docs/report-format.md](docs/report-format.md) | JSON rapor formatı |

Teknik dokümanlar İngilizcedir.

## Lisans

[MIT](LICENSE)
