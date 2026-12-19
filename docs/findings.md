# Findings Reference

Every observation PE Parser reports is a **finding** with a stable `id`, a
`severity`, a `category`, a short `title` and a `description` that explains
what was observed and why it may matter, including common benign causes.

> Findings are **not** a malware verdict. Legitimate software (packers,
> installers, DRM, obfuscated commercial code, unusual toolchains) can trigger
> them, and a malicious file can trigger none.

## Categories

| Category    | Meaning |
| ----------- | ------- |
| `structure` | The file deviates from the PE/COFF specification or is damaged. Emitted by the parser. |
| `indicator` | A heuristic worth a closer look during static analysis. Emitted by the analysis layer. |

## Severities

| Severity | Meaning |
| -------- | ------- |
| `high`   | The headers are broken badly enough that Windows would refuse to load the file, or analysis had to stop. |
| `medium` | A clear specification violation or a strong analysis hint (e.g. W+X sections, executable high-entropy data). |
| `low`    | A minor inconsistency or a weak hint. |
| `info`   | Context that helps an analyst; usually benign. |

## Structural findings

| ID | Severity | Trigger |
| -- | -------- | ------- |
| `DOS_HEADER_TRUNCATED` | high | File starts with `MZ` but is shorter than the 64-byte DOS header. |
| `E_LFANEW_OUT_OF_BOUNDS` | high | `e_lfanew` points past the end of the file. |
| `PE_SIGNATURE_MISSING` | info | MZ file without `PE\0\0` (16-bit DOS / NE / LE executable). |
| `E_LFANEW_OVERLAPS_DOS_HEADER` | medium | PE header starts inside the DOS header (hand-crafted / tiny PE). |
| `E_LFANEW_UNALIGNED` | low | PE header is not 4-byte aligned. |
| `COFF_HEADER_TRUNCATED` | high | File ends inside the COFF file header. |
| `UNKNOWN_MACHINE` | low | Machine field not defined by the specification. |
| `NOT_EXECUTABLE_IMAGE` | medium | `IMAGE_FILE_EXECUTABLE_IMAGE` flag missing. |
| `COFF_SYMBOL_TABLE_PRESENT` | info | Deprecated COFF symbol table referenced (common with MinGW/Go). |
| `OPTIONAL_HEADER_MISSING` | high | `SizeOfOptionalHeader` is zero. |
| `OPTIONAL_HEADER_TRUNCATED` | high | File ends inside the optional header. |
| `OPTIONAL_HEADER_BAD_MAGIC` | high | Magic is neither PE32 (`0x10B`) nor PE32+ (`0x20B`). |
| `OPTIONAL_HEADER_TOO_SMALL` | high | `SizeOfOptionalHeader` smaller than the fixed fields. |
| `OPTIONAL_HEADER_OVERSIZED` | info | Optional header larger than standard; extra bytes can hide data. |
| `TOO_MANY_DATA_DIRECTORIES` | low | `NumberOfRvaAndSizes` > 16 (clamped). |
| `DATA_DIRECTORIES_EXCEED_OPTIONAL_HEADER` | medium | Declared directories do not fit in the optional header. |
| `DATA_DIRECTORIES_TRUNCATED` | medium | File ends inside the data directory table. |
| `NO_SECTIONS` | medium | `NumberOfSections` is zero. |
| `MANY_SECTIONS` | low | More than 96 sections. |
| `SECTION_LIMIT_REACHED` | medium | More sections than `ParseLimits::max_sections`. |
| `SECTION_TABLE_TRUNCATED` | high | File ends inside the section table. |
| `FILE_ALIGNMENT_INVALID` | medium | `FileAlignment` not a power of two in [512, 64K]. |
| `SECTION_ALIGNMENT_INVALID` | medium | `SectionAlignment` not a power of two ≥ `FileAlignment`. |
| `SIZE_OF_IMAGE_UNALIGNED` | low | `SizeOfImage` not a multiple of `SectionAlignment`. |
| `SIZE_OF_HEADERS_UNALIGNED` | low | `SizeOfHeaders` not a multiple of `FileAlignment`. |
| `SIZE_OF_HEADERS_EXCEEDS_FILE` | medium | `SizeOfHeaders` larger than the file. |
| `SECTION_TABLE_OUTSIDE_HEADERS` | medium | Section table extends past `SizeOfHeaders`. |
| `IMAGE_BASE_UNALIGNED` | low | `ImageBase` not 64K-aligned. |
| `ENTRY_POINT_ZERO` | medium | Non-DLL image without entry point. |
| `ENTRY_POINT_OUTSIDE_IMAGE` | high | Entry point ≥ `SizeOfImage`. |
| `WIN32_VERSION_VALUE_NONZERO` | low | Reserved `Win32VersionValue` is set. |
| `LOADER_FLAGS_NONZERO` | info | Reserved `LoaderFlags` is set. |
| `RESERVED_DIRECTORY_USED` | low | Data directory 15 is not zero. |
| `DATA_DIRECTORY_OUT_OF_IMAGE` | medium | A data directory extends past `SizeOfImage`. |
| `SECTION_RAW_DATA_OUT_OF_FILE` | medium | Section raw data extends past the end of the file. |
| `SECTION_RAW_POINTER_UNALIGNED` | low | `PointerToRawData` not file-aligned. |
| `SECTION_VA_UNALIGNED` | medium | `VirtualAddress` not section-aligned. |
| `SECTION_EXCEEDS_SIZE_OF_IMAGE` | medium | Section extends past `SizeOfImage`. |
| `SECTION_EMPTY` | info | Section with neither virtual nor raw size. |
| `SECTION_VIRTUAL_OVERLAP` | medium | Sections overlap in memory or are out of order. |
| `SECTION_RAW_OVERLAP` | low | Two sections map the same file bytes. |
| `IMPORT_DIRECTORY_UNMAPPED` | medium | Import directory RVA not backed by file data. |
| `IMPORT_DESCRIPTORS_TRUNCATED` | medium | Descriptor table runs off its section without terminator. |
| `IMPORT_NAME_UNMAPPED` | low | DLL name RVA not readable. |
| `IMPORT_THUNKS_UNMAPPED` | medium | Import lookup table not readable. |
| `IMPORT_THUNKS_UNTERMINATED` | medium | Lookup table runs off its section without terminator. |
| `IMPORT_LIMIT_REACHED` | medium | Per-module or total import limit reached. |
| `IMPORT_MODULE_LIMIT_REACHED` | medium | Too many import descriptors. |
| `EXPORT_DIRECTORY_UNMAPPED` | medium | Export directory not backed by file data. |
| `EXPORT_TABLE_TRUNCATED` | medium | Export address/name/ordinal table larger than the file data. |
| `EXPORT_LIMIT_REACHED` | medium | More exports than `ParseLimits::max_exports`. |
| `EXPORT_NAME_ORDINAL_INVALID` | medium | Name-ordinal entry points past the address table. |
| `RESOURCE_DIRECTORY_UNMAPPED` | medium | Resource directory not backed by file data. |
| `RESOURCE_DIRECTORY_TRUNCATED` | medium | Resource directory or entries outside the resource section. |
| `RESOURCE_DATA_ENTRY_TRUNCATED` | medium | Resource data entry outside the resource section. |
| `RESOURCE_LOOP` | medium | A resource directory is referenced more than once (loop). |
| `RESOURCE_TREE_TOO_DEEP` | low | Resource tree deeper than type/name/language. |
| `RESOURCE_LIMIT_REACHED` | medium | More resources than `ParseLimits::max_resources`. |
| `DEBUG_DIRECTORY_SIZE_UNALIGNED` | low | Debug directory size not a multiple of 28. |
| `DEBUG_DIRECTORY_UNMAPPED` | low | Debug directory not backed by file data. |
| `DEBUG_LIMIT_REACHED` | low | More debug entries than `ParseLimits::max_debug_entries`. |
| `SECURITY_DIRECTORY_OUT_OF_FILE` | medium | Certificate table extends past the end of the file. |
| `CERTIFICATE_LENGTH_INVALID` | medium | `WIN_CERTIFICATE.dwLength` smaller than its header. |
| `FINDING_LIMIT_REACHED` | medium | More than 500 structural findings; the rest were suppressed. |

## Indicators

| ID | Severity | Trigger |
| -- | -------- | ------- |
| `SECTION_HIGH_ENTROPY` | medium / low / info | Section entropy ≥ threshold (default 7.2, ≥ 512 bytes). Medium for executable sections, info for debug/discardable data, low otherwise. |
| `SECTION_WX` | medium | Section is both writable and executable. |
| `SECTION_EXEC_NO_RAW_DATA` | medium | Executable section with virtual size but no file data (UPX-style layout). |
| `SECTION_VIRTUAL_MUCH_LARGER` | low | Executable/writable section grows > 8× in memory (> 64 KiB). |
| `SECTION_EXEC_WITHOUT_CODE_FLAG` | low | `MEM_EXECUTE` without `CNT_CODE`. |
| `SECTION_NAME_UNUSUAL` | low | Empty or non-printable section name. |
| `SECTION_NAME_PACKER` | info | Section name used by a known packer (UPX, ASPack, MPRESS, VMProtect, Themida, …). |
| `ENTRY_POINT_IN_HEADERS` | medium | Entry point inside the PE headers. |
| `ENTRY_POINT_OUTSIDE_SECTIONS` | medium | Entry point not inside any section. |
| `ENTRY_POINT_NOT_EXECUTABLE` | medium | Entry point in a non-executable section. |
| `ENTRY_POINT_IN_LAST_SECTION` | low | Entry point in the last section, which is not a code section. |
| `NO_IMPORTS` | low | Executable with an empty import table. |
| `MINIMAL_IMPORTS_DYNAMIC_RESOLUTION` | low | ≤ 10 imports including `LoadLibrary*` and `GetProcAddress`. |
| `TIMESTAMP_ZERO` | info | COFF timestamp is zero. |
| `TIMESTAMP_IN_FUTURE` | low | Timestamp more than one day in the future (or a reproducible-build hash). |
| `TIMESTAMP_BEFORE_PE_ERA` | low | Timestamp before 1993. |
| `CHECKSUM_MISMATCH` | info / low | Stored checksum ≠ computed checksum (low for native drivers). |
| `MITIGATIONS_DISABLED` | info | ASLR (`DYNAMIC_BASE`) and/or DEP (`NX_COMPAT`) not enabled. |
| `TLS_DIRECTORY_PRESENT` | info | TLS directory present; callbacks run before the entry point. |
| `OVERLAY_PRESENT` | info / low | Data after the last section (low when high-entropy). |
| `CERTIFICATE_TABLE_PRESENT` | info | Authenticode certificate table present (not verified). |
