# JSON Report Format

`peparser -f json <file>` produces one JSON object (schema version `1.0`).
All numbers are unsigned integers unless noted; addresses and offsets are
plain numbers (not hex strings). Strings are always valid UTF-8; bytes that
were not valid UTF-8 in the file are replaced with U+FFFD.

A complete example is in [`examples/reports/sample_dll64.json`](../examples/reports/sample_dll64.json).

## Top level

| Key | Type | Description |
| --- | ---- | ----------- |
| `schema_version` | string | `"1.0"`. Incremented on incompatible changes. |
| `tool` | object | `name`, `version`. |
| `file` | object | See below. |
| `pe` | object | Parsed structures. See below. |
| `summary` | object | Counts and the entropy threshold used. |
| `findings` | array | Structural findings followed by indicators. |
| `strings` | object | Present only with `--strings`. |
| `disclaimer` | string | Reminder that indicators are not a verdict. |

### `file`

`name` (file name without directory), `size`, `md5`, `sha1`, `sha256`,
`type` (human readable), `format` (`"PE32"`, `"PE32+"` or `""`),
`architecture` (machine name or `""`).

### `pe`

| Key | Type | Notes |
| --- | ---- | ----- |
| `is_pe` | bool | Headers complete enough for analysis. |
| `has_dos_header`, `has_pe_signature` | bool | |
| `dos_header` | object | All `IMAGE_DOS_HEADER` fields. Present if `has_dos_header`. |
| `coff_header` | object | Fields plus `machine_name`, `time_date_stamp_utc`, `characteristics_flags`. |
| `optional_header` | object / null | All fields; `base_of_data` is null for PE32+. Includes `data_directories` (`index`, `name`, `virtual_address`, `size`). For `Security` the address is a file offset. |
| `sections` | array | `name` (resolved long name), `raw_name`, addresses and sizes, `characteristics`, `characteristics_flags`, `permissions` (`"R-X"`), `entropy` (4 decimals), `entropy_sample_size`, `high_entropy`. |
| `imports` | array | `dll`, `functions[]` with `name` (null for ordinal imports), `ordinal` (null for named imports), `hint`. |
| `exports` | object / null | `dll_name`, `time_date_stamp`, `ordinal_base`, counts, `functions[]` (`ordinal`, `rva`, `name` or null, `forwarder` or null). |
| `resources` | array | One entry per leaf: `type`, `name`, `language`, `data_rva`, `size`, `codepage`. |
| `debug` | array | `type`, `type_name`, `time_date_stamp`, sizes and pointers, `codeview` (`signature`, `guid`, `age`, `pdb_path`) or null. |
| `signature` | object / null | `file_offset`, `size`, `verified` (always `false`), `certificates[]` (`file_offset`, `length`, `revision`, `type`, `type_name`). |
| `overlay` | object / null | `offset`, `size`, `entropy`. The certificate table is not counted as overlay. |
| `checksum` | object | `stored`, `computed` (null if not computable). |

The keys after `has_pe_signature` are present only when a PE signature was found.

### `summary`

`high_entropy_threshold` (number), `sections`, `imported_modules`,
`imported_functions`, `exported_functions`, `resources`, `findings_total`,
`findings_by_severity` (`info`, `low`, `medium`, `high`).

### `findings[]`

`id`, `severity` (`info` | `low` | `medium` | `high`), `category`
(`structure` | `indicator`), `title`, `description`. IDs are listed in
[findings.md](findings.md).

### `strings`

`limit_reached` (bool) and `items[]` with `offset`, `encoding`
(`ascii` | `utf-16le`), `text`, `truncated`.

## Example: processing with `jq`

```sh
# All imported function names
peparser -f json sample.exe | jq -r '.pe.imports[] | .dll as $d | .functions[] | "\($d)!\(.name // "#\(.ordinal)")"'

# Medium or high findings only
peparser -f json sample.exe | jq '.findings[] | select(.severity == "medium" or .severity == "high")'
```
