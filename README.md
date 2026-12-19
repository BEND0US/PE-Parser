# PE Parser

**English** | [Türkçe](README.tr.md)

![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**PE Parser** is a command-line tool that inspects Windows executable files
(`.exe`, `.dll`, `.sys`) **without running them**. It reads the internal
structure of a file (headers, sections, import/export tables, resources,
digital signature metadata) and reports structural inconsistencies and
noteworthy properties, each with an explanation.

It is designed for static file analysis and malware research:

- 🔒 **Safe:** The analysed file is never executed, modified or sent anywhere.
- 🧱 **Robust against broken files:** Truncated, corrupted or deliberately malformed files cannot crash the tool.
- 💬 **Explainable:** Every finding says why it matters and which benign causes can produce it.
- 📦 **No dependencies:** Only the C++20 standard library is used.
- 🖥️ **x86 and x64:** Both PE32 (32-bit) and PE32+ (64-bit) files are supported.

> ⚠️ PE Parser does **not** decide whether a file is malicious. The indicators
> it reports are points an analyst should look at more closely.

---

## Contents

1. [Installation](#1-installation)
2. [Quick start](#2-quick-start)
3. [Command-line options](#3-command-line-options)
4. [Usage examples](#4-usage-examples)
5. [Reading the report](#5-reading-the-report)
6. [Exit codes](#6-exit-codes)
7. [Sample files and reports](#7-sample-files-and-reports)
8. [Running the tests](#8-running-the-tests)
9. [FAQ](#9-faq)
10. [Limitations](#10-limitations)
11. [Project layout and documentation](#11-project-layout-and-documentation)

---

## 1. Installation

Requirements: **CMake 3.20+** and a **C++20 compiler**.

### macOS

```sh
xcode-select --install        # Apple Clang compiler
brew install cmake            # CMake via Homebrew
```

### Linux (Ubuntu / Debian)

```sh
sudo apt update
sudo apt install build-essential cmake
```

### Windows

1. Install [Visual Studio 2022](https://visualstudio.microsoft.com/) with the
   **"Desktop development with C++"** workload (CMake is included).
2. Run the commands below in **"Developer PowerShell for VS 2022"**.

### Building

In the project folder:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

The resulting program:

| System | Location |
| ------ | -------- |
| macOS / Linux | `build/peparser` |
| Windows | `build\Release\peparser.exe` |

Optionally install it system-wide (may require `sudo` on macOS/Linux):

```sh
cmake --install build
```

Once installed, the `peparser` command works from any folder. The examples
below call it that way; if you did not install it, use `./build/peparser`
instead.

---

## 2. Quick start

```sh
peparser program.exe
```

That's it. The report is printed to the terminal. It starts like this:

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

## 3. Command-line options

```
peparser [options] <file>
```

| Option | Description | Default |
| ------ | ----------- | ------- |
| `-f`, `--format <fmt>` | Report format: `text`, `json` or `markdown` (`md`) | `text` |
| `-o`, `--output <file>` | Save the report to a file instead of printing it | screen |
| `-s`, `--strings` | Add readable strings (ASCII and UTF-16) from the file to the report | off |
| `--min-string-length <n>` | Minimum length of reported strings (2–256) | `5` |
| `--max-strings <n>` | Maximum number of reported strings | `2000` |
| `--entropy-threshold <x>` | Threshold for "high entropy", in bits/byte (0–8) | `7.2` |
| `--max-file-size <MiB>` | Refuse files larger than this (1–4096) | `512` |
| `-h`, `--help` | Show help | |
| `-V`, `--version` | Show version | |

Options can be written either way: `--format json` or `--format=json`.
For a file whose name starts with `-`, use `--`: `peparser -- -file.exe`.

---

## 4. Usage examples

### Basic inspection

```sh
peparser program.exe
```

### Creating a JSON report

For processing with other tools or archiving:

```sh
peparser -f json program.exe                     # to the screen
peparser -f json -o report.json program.exe      # to a file
```

### Creating a Markdown report

For sharing on GitHub, in a wiki or in a document:

```sh
peparser -f markdown -o report.md library.dll
```

### Listing strings in the file

To spot clues such as URLs, file paths or error messages:

```sh
peparser --strings program.exe
peparser --strings --min-string-length 8 program.exe     # longer strings only
```

### Changing the entropy threshold

For more sensitive (more warnings) or more selective (fewer warnings) analysis:

```sh
peparser --entropy-threshold 6.8 program.exe     # more sensitive
peparser --entropy-threshold 7.6 program.exe     # more selective
```

### Analysing every file in a folder

macOS / Linux:

```sh
mkdir -p reports
for f in samples/*; do
  peparser -f json -o "reports/$(basename "$f").json" "$f"
done
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force reports | Out-Null
Get-ChildItem samples | ForEach-Object {
  .\build\Release\peparser.exe -f json -o "reports\$($_.Name).json" $_.FullName
}
```

### Querying the JSON report with `jq`

```sh
# All imported functions (DLL!Function)
peparser -f json library.dll | jq -r '.pe.imports[] | .dll as $d | .functions[] | "\($d)!\(.name // "#\(.ordinal)")"'

# Medium and high severity findings only
peparser -f json program.exe | jq '.findings[] | select(.severity == "medium" or .severity == "high")'

# Section names and entropy
peparser -f json program.exe | jq -r '.pe.sections[] | "\(.name)\t\(.entropy)"'
```

All JSON fields are described in [docs/report-format.md](docs/report-format.md).

---

## 5. Reading the report

The text report has these sections:

| Section | Contents |
| ------- | -------- |
| **FILE INFORMATION** | File name, size, type, architecture (x86/x64), MD5 / SHA-1 / SHA-256 |
| **DOS / COFF / OPTIONAL HEADER** | PE header fields and their meaning (e.g. `DLL`, `NX_COMPAT`) |
| **DATA DIRECTORIES** | Locations of the import, export, resource, debug and other tables |
| **SECTIONS** | Address, size, permissions (`R`ead / `W`rite / e`X`ecute) and entropy of each section |
| **IMPORTS** | DLLs and functions the program uses |
| **EXPORTS** | Functions a DLL offers to other programs |
| **RESOURCES** | Embedded resources (icons, manifest, version info...) |
| **DEBUG DIRECTORY** | PDB file path and GUID from the build |
| **DIGITAL SIGNATURE** | Certificate table metadata (the signature is **not** verified) |
| **OVERLAY** | Data appended to the end of the file that Windows does not load |
| **FINDINGS** | Structural problems and indicators, most severe first |
| **STRINGS** | Only with `--strings`: readable strings in the file |

### What is entropy?

Entropy measures how "random" data looks, on a scale from 0 to 8.

- **0–5:** Normal code and data
- **5–7:** Dense data, can be normal
- **Above 7.2:** Compressed or encrypted data. Marked with `!` in the section table.

High entropy in an executable section suggests the code may be packed. But
high entropy is also normal for compressed images and icons.

### Findings

Each finding is shown like this:

```
  [MEDIUM] SECTION_WX (indicator)
      Section "UPX0" is writable and executable
      Section "UPX0" has both MEM_WRITE and MEM_EXECUTE. Compilers keep code and writable data
      apart; W+X memory is typical of self-modifying code, unpacking stubs and some JIT or legacy
      toolchains.
```

| Severity | Meaning |
| -------- | ------- |
| `HIGH` | The file is seriously broken; Windows would most likely refuse to load it |
| `MEDIUM` | A clear deviation from the standard, or a strong analysis hint |
| `LOW` | A minor inconsistency or a weak hint |
| `INFO` | Informational, usually harmless |

| Category | Meaning |
| -------- | ------- |
| `structure` | The file does not follow the PE specification or is damaged |
| `indicator` | A property an analyst should pay attention to (e.g. signs of packed code) |

The full list of findings and their triggers: [docs/findings.md](docs/findings.md).

---

## 6. Exit codes

To tell results apart in scripts and batch scans:

| Code | Meaning |
| ---- | ------- |
| `0` | The file was analysed as a valid PE |
| `1` | Invalid command-line usage |
| `2` | The file could not be read, or the report could not be written |
| `3` | The file is not a valid/complete PE (the report still contains hashes and the file type) |

```sh
peparser -f json -o report.json file.bin
if [ $? -eq 3 ]; then echo "not a PE file"; fi
```

---

## 7. Sample files and reports

The repository contains no executable files. Instead, a tool generates
harmless sample PE files to try things out. Their "code" is just a few
placeholder instructions and has no functionality.

```sh
./build/examples/generate_samples samples/
peparser samples/hello_pe64.exe
```

| Sample | Description | Ready-made report |
| ------ | ----------- | ----------------- |
| `hello_pe32.exe` | Clean 32-bit (x86) program | – |
| `hello_pe64.exe` | Clean 64-bit (x64) program | [text](examples/reports/hello_pe64.txt) |
| `sample_dll64.dll` | 64-bit DLL with exports, resources, debug info and a sample certificate table | [Markdown](examples/reports/sample_dll64.md), [JSON](examples/reports/sample_dll64.json) |
| `indicators_demo.exe` | Layout that deliberately triggers indicators: packer-style sections, high entropy, overlay | [text](examples/reports/indicators_demo.txt), [Markdown](examples/reports/indicators_demo.md) |

---

## 8. Running the tests

```sh
ctest --test-dir build --output-on-failure
```

The tests cover hash correctness, PE parsing, broken and truncated files,
thousands of randomly corrupted files, the report formats and the command
line.

To catch memory errors, test with AddressSanitizer and
UndefinedBehaviorSanitizer (macOS / Linux):

```sh
cmake --preset sanitize
cmake --build --preset sanitize
ctest --preset sanitize
```

---

## 9. FAQ

**Is it safe to analyse a malicious file?**
PE Parser only reads the file; it never runs it or interprets its code.
Still, it is good practice to analyse malware on a dedicated analysis
machine or virtual machine.

**Is my file sent to the internet?**
No. The tool contains no network code; analysis happens entirely on your
computer.

**Does the report say "malicious" or "clean"?**
No. Indicators only point out properties worth attention. Legitimate
installers and protected commercial software, for example, can also show
high entropy or packer traces.

**Does it tell me whether the digital signature is valid?**
No, it only shows whether a certificate table exists and its metadata. To
verify, use `signtool verify /pa file.exe` on Windows or
`osslsigncode verify file.exe` on other systems.

**Can it analyse files other than .exe?**
It analyses all PE files, such as `.dll`, `.sys`, `.ocx`, `.scr` and `.efi`.
If you give it a non-PE file, it reports the file type (ELF, Mach-O, PDF,
ZIP...) and hashes and exits with code `3`.

**A very large file fails with "larger than the limit".**
The default limit is 512 MiB; raise it with a value like
`--max-file-size 2048`.

**I see odd sequences like `\x1b` in the terminal.**
This is a deliberate security measure. Control characters inside the file
are printed in visible form (`\x1b`) so they cannot affect your terminal.

---

## 10. Limitations

- Digital signatures are **not verified**; only their metadata is shown.
- Code is not disassembled or executed; analysis is based on file structure only.
- Not parsed yet: Rich header, delay-load imports, relocations, load configuration (CFG), .NET metadata (only detected), version-info resource contents.
- The file is loaded into memory for analysis (default limit 512 MiB).
- The code is portable C++20 and uses no platform-specific APIs, but so far it has only been built and tested on macOS. Linux and Windows builds have not been verified yet.
- On Windows, file names with characters that cannot be represented in the active code page are not supported.
- Indicators are heuristics: expect both false positives and false negatives.

---

## 11. Project layout and documentation

```
include/peparser/   Library headers
src/                Library source code
src/cli/            Command-line interface
tests/              Unit, negative and end-to-end tests
examples/           Sample file generator and ready-made reports
docs/               Technical documentation
```

| Document | Contents |
| -------- | -------- |
| [docs/architecture.md](docs/architecture.md) | Architecture and design decisions |
| [docs/security.md](docs/security.md) | Security model and safeguards |
| [docs/findings.md](docs/findings.md) | List of all findings |
| [docs/report-format.md](docs/report-format.md) | JSON report format |

## License

[MIT](LICENSE)
