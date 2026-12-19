# Security Model

PE Parser is meant to be run on untrusted and potentially malicious files.
This document describes the threats considered and how they are mitigated.

## Guarantees

| Requirement | How it is met |
| ----------- | ------------- |
| Files are never executed | The tool never calls `exec*`, `CreateProcess`, `LoadLibrary`, `dlopen` or similar APIs. Input is read into a plain byte buffer. |
| Read-only analysis | The input is opened with `std::ifstream` in binary read mode. `--output` refuses to write to a path equivalent to the input file. |
| No network access | The code base contains no networking code; nothing is uploaded or looked up online. |
| Bounded resource use | Input size limit (default 512 MiB, `--max-file-size`), plus `ParseLimits` caps on every table and on the number of findings. |

## Threats considered

### Memory-safety bugs in the parser

Malformed PE files are a classic way to attack analysis tools.

* All reads go through bounds-checked helpers (`read_le`, `FieldReader`,
  `subspan_checked`, `map_rva`). There is no pointer arithmetic on the input
  and no `reinterpret_cast` of input bytes to structures, so alignment and
  strict-aliasing problems cannot occur.
* File-controlled 32-bit values are combined in 64-bit arithmetic, where
  they cannot overflow; other cases use `checked_add` / `checked_mul`.
* Tests run under AddressSanitizer and UndefinedBehaviorSanitizer, including
  every truncation of a valid image and thousands of random mutations. An
  optional libFuzzer harness is provided for longer fuzzing campaigns.

### Denial of service

* Header counts are never trusted for allocation: table sizes are clamped to
  `ParseLimits` and to the number of bytes actually present.
* Resource directory loops are detected; depth is limited to three levels.
* Certificate entries with `dwLength < 8` stop the walk instead of looping.
* At most 500 structural findings are recorded.

### Output injection

Strings extracted from a file (section names, DLL and function names, PDB
paths, resource names, strings) are attacker controlled.

* **Terminal**: C0/C1 control characters and DEL are shown as `\xNN`, so
  ANSI escape sequences (clearing the screen, changing the window title,
  hyperlinks) cannot reach the terminal. Unicode bidirectional controls
  (U+202A–U+202E, U+2066–U+2069, U+200E/F) are shown as `\u{...}` to prevent
  "Trojan Source"-style visual spoofing.
* **JSON**: all strings are converted to valid UTF-8 (invalid bytes become
  U+FFFD) and escaped per RFC 8259, so the document always parses.
* **Markdown**: in addition to the terminal escaping, Markdown and HTML
  metacharacters (`|`, `` ` ``, `*`, `_`, `[`, `]`, `<`, `>`, …) are
  backslash-escaped so a file cannot inject links, HTML or break tables.

## Non-goals

* **Signature verification.** The certificate table is parsed for metadata
  only. Use `signtool verify` or `osslsigncode verify` to check signatures.
* **Malware classification.** Indicators describe structure; they do not
  decide whether a file is malicious.
* **Sandboxing.** The tool does not execute or emulate code, so there is
  nothing to sandbox. Analysing malware should still happen on a dedicated
  analysis machine as a matter of good practice.

## Reporting vulnerabilities

If you find an input that crashes the parser, makes it hang, or produces
invalid JSON, please open an issue with a minimal reproducer. Do not attach
live malware; a hex dump of the relevant header bytes, or a file produced by
mutating one of the synthetic samples, is preferred.
