# Object key grammar (portable, security boundary)

The intended object-key grammar is deliberately small and ASCII-only so that
the same key maps to one safe relative path on Linux, macOS and Windows.

A key is valid iff **all** of the following hold:

1. Its length is 1..256 bytes.
2. It is a sequence of segments separated by `/` (U+002F). There is no empty
   segment: no leading `/`, no trailing `/`, no `//`.
3. Each segment is 1..64 bytes, starts with an ASCII letter or digit
   (`A-Z a-z 0-9`), and every remaining byte is an ASCII letter, digit,
   `.` (U+002E), `_` (U+005F) or `-` (U+002D).
4. A segment must not end with `.`.
5. No segment is a Windows reserved device name, matched case-insensitively:
   `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`.

Examples of **valid** keys:

- `a`
- `tenant_1/a-b_c.d`
- `tenant-a/builds/42/release.v1.bin`
- `TENANT_01/7-notes/2026.12.27`

Examples of **invalid** keys:

- `""`, `/abs/path`, `tenant//x`, `tenant/x/`
- `.`, `..`, `tenant/./x`, `tenant/../x`, `../x`, `tenant/../../x`
- `tenant\\x`, `C:/x`, `tenant/x:stream`, `tenant/x\x00y`, `tenant /x`
- `tenant/x.`, `tenant/CON`, `tenant/com1`
- any non-ASCII or whitespace/control byte

The grammar is a security boundary at **both** the gateway and each replica:
a valid Ed25519 signature is not a reason to trust a malformed key. The
gateway may reject invalid keys before signing; the replica must also reject
them on its own, both for writes and deletes, before touching the WAL or
filesystem. Valid nested keys must continue to work.
