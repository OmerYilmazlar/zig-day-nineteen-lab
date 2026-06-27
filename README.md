# Day Nineteen: API Capability Classifier

A Zig-based PE import analyzer that maps API names to behavior capabilities and produces a simple risk score.

## Features

- Parses PE32 and PE32+ import tables
- Classifies imported APIs into behavior buckets:
  - Injection
  - Network
  - Crypto
  - Persistence
  - AntiDebug
  - Recon
- Computes weighted risk score and verdict

## Build

```bash
# Standard build
zig build-exe apiclass.zig -O ReleaseSmall

# Optimized Windows build
zig build-exe apiclass.zig -target x86_64-windows-gnu -O ReleaseSmall -fstrip -femit-bin="apiclass.exe"
```

## Usage

```bash
apiclass suspicious.exe
apiclass C:\Windows\System32\notepad.exe
```

## Example Output

```text
=== API Capability Classifier ===
File:      suspicious.exe
Type:      PE32+ (x64)
Sections:  6

Imports:   8 DLL(s), 132 API(s)

Capability      Hits  Weight  Triggered
--------------  ----  ------  ---------
Injection         4      30  yes
Network           6      20  yes
Crypto            2      15  yes
Persistence       3      20  yes
AntiDebug         1      20  yes
Recon             4      10  yes

Risk Score: 100/100
Verdict:    HIGH
```

## Why It Matters

Imported APIs are a fast behavior proxy before dynamic execution. This helps prioritize samples for deeper analysis.

## Related Tools

- Day Eight: Imports Lister (`implist`)
- Day Twelve: Rule Engine (`zruler`)
- Day Seventeen: Sandbox Logger (`sandspy`)

## License

MIT License - See LICENSE file
