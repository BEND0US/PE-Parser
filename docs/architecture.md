# Architecture

PE Parser is split into small layers with one-way dependencies. Each layer
can be tested on its own, and only the outermost layer touches the file
system or the terminal.

```
┌──────────────────────────────────────────────────────────────┐
│ CLI            src/cli/main.cpp, src/cli/cli.{hpp,cpp}       │  argument parsing, exit codes,
│                                                              │  file I/O, output destination
├──────────────────────────────────────────────────────────────┤
│ Reporting      report.hpp, json_writer.hpp                   │  text / JSON / Markdown,
│                src/report_{text,json,markdown,common}.cpp    │  output escaping
├──────────────────────────────────────────────────────────────┤
│ Analysis       analysis.hpp                                  │  file identification, hashes,
│                src/analysis.cpp                              │  heuristic indicators
├──────────────────────────────────────────────────────────────┤
│ Parsing        pe_parser.hpp, pe_types.hpp                   │  PE/COFF structures,
│                src/pe_parser.cpp, src/pe_types.cpp           │  structural findings
├──────────────────────────────────────────────────────────────┤
│ Primitives     binary.hpp, hash.hpp, entropy.hpp,            │  bounds-checked reads, MD5/SHA,
│                strings.hpp, text.hpp, file_io.hpp            │  entropy, strings, UTF-8 safety
└──────────────────────────────────────────────────────────────┘
```

## Data flow

1. `read_file()` loads the input into a `std::vector<std::uint8_t>` after
   checking that it is a regular file below the size limit. The file is only
   ever opened for reading.
2. `analyze()` hashes the buffer, calls `parse_pe()` and then
   `compute_indicators()`. Optionally it runs `extract_strings()`.
3. `parse_pe()` operates on a `std::span<const std::uint8_t>` (`Bytes`). It
   returns a `PeFile` value that owns all of its data, so nothing refers back
   into the input buffer once parsing is finished.
4. A renderer turns the `AnalysisReport` into a string; the CLI writes it to
   stdout or to the file given with `--output`.

## Parser design

* **No exceptions for malformed input.** The parser records problems as
  `Finding` objects (category `structure`) and continues with whatever is
  still trustworthy. Only `std::bad_alloc` can escape.
* **Every read is bounds-checked.** All access goes through `read_le<T>()`,
  `FieldReader`, `subspan_checked()` and `map_rva()`. Integer arithmetic on
  file-controlled values is done in 64 bits, where 32-bit inputs cannot
  overflow, or with `checked_add` / `checked_mul`.
* **RVA translation is explicit.** `map_rva()` returns both the file offset and
  how many contiguous bytes are available in the same region, so table
  parsers can size their loops from real data instead of header claims.
* **Every table is capped.** `ParseLimits` bounds sections, imports, exports,
  resources, debug entries, certificates, string lengths and findings, so
  crafted counts (e.g. `NumberOfFunctions = 0xFFFFFFFF`) cannot cause huge
  allocations or long loops.
* **Recursive structures are loop-safe.** The resource walker tracks visited
  directories and limits depth to the three levels Windows uses.

## Analysis design

Indicators are computed from the parsed model only. Each one:

* has a stable identifier (see [findings.md](findings.md));
* carries a severity that reflects context, e.g. high entropy in an
  executable section is `medium`, in compressed debug data `info`;
* explains in its description why it matters and what benign causes exist.

No score or verdict is computed on purpose.

## Testing

* `tests/support/pe_builder.*` generates complete, valid PE32 and PE32+
  images in memory, with imports, exports, resources, debug data,
  certificates and overlays. Tests start from such a known-good image and
  corrupt individual fields.
* `tests/test_malformed.cpp` contains targeted negative tests, a test that
  parses **every truncated prefix** of a feature-rich image, and a
  deterministic mutation fuzzer (3000 iterations).
* The suite passes under AddressSanitizer and UndefinedBehaviorSanitizer
  (`sanitize` preset). An optional libFuzzer harness (`tests/fuzz_parser.cpp`)
  is available for longer fuzzing runs.
* The test framework is a 100-line header (`tests/test_framework.hpp`) so the
  project has no third-party dependencies at all.

## Adding a new parsed structure

1. Add the model type to `pe_types.hpp`.
2. Parse it in `pe_parser.cpp` using `map_rva()` / `FieldReader`, with a limit
   in `ParseLimits` if it is a table.
3. Add positive tests (extend `PeBuilder` if needed) and negative tests in
   `test_malformed.cpp`.
4. Render it in all three report formats and document new finding IDs.
