# Audit log format

This page is for anyone writing a program that reads or verifies Gravenward audit logs. It describes how each line is
written and how its hash is computed, and gives test vectors to check an implementation against. The requirements are
in [requirements.md](requirements.md): section 7 (fields and hashing), AUD-2, AUD-3, AUD-5 and VER-2. The rules on
this page are those of [section 7.3](requirements.md#73-how-the-hash-is-computed), in more detail; where the two
differ, section 7.3 wins.

## Lines

An audit file is JSON Lines in UTF-8 (AUD-2): one entry per line, encoded as UTF-8 without a byte order mark, and each
line ended by a single LF (0x0A), with no CR.

Each line is exactly the canonical JSON (below) of the whole entry, including its `hash` member, which sits in its
sorted place among the other members like any other member. A field with no value is left out, never written as
`null`; for example, an entry for a caller with no subject (T08) has no `sub` member.

## Hash chain

Each entry has `prev_hash`, the `hash` of the entry before it, and its own `hash` (AUD-3). The first entry an instance
ever writes is `chain_start` at `seq` 0, with a `prev_hash` of 64 zeros (AUD-5).

`hash` is computed as in requirements section 7.3:

1. Take the entry as a JSON object without its `hash` member. `prev_hash` stays in.
2. Write that object as canonical JSON.
3. `hash` is the SHA-256 of those UTF-8 bytes, written as 64 lowercase hex digits.

## Checking a line

Split the file on LF and check each line, without its LF, in this order. A whole file ends with LF, so the text after
the last LF is empty; anything else there is a partly written line (AUD-12). The first check that fails gives the result.
The names are those the C# line check reports; the last column is the VER-2 problem type.

| Check | Result if it fails | VER-2 type |
|---|---|---|
| The line is allowed input (next sections) | `BadJson`, with the reason the input was refused | bad JSON |
| The value is a JSON object | `BadJson`, reason `NotAnObject` | bad JSON |
| The line is byte for byte the canonical JSON of that object | `NotCanonical` | changed entry |
| The object has a `hash` member | `MissingHash` | changed entry |
| `hash` is a string equal to the hash computed from the rest of the entry | `HashMismatch` | changed entry |

So a line that was only re-spaced or had its members re-ordered is reported as a changed entry, even though its values
and its `hash` are unchanged. Two cases at the edges of a line:

- A byte order mark at the start of a line is not allowed input, so the line is `BadJson` with reason
  `ByteOrderMark`.
- A CR before the LF, as when a file is written with CRLF, is JSON whitespace, so the line parses but is
  `NotCanonical`.

Checking the chain across lines (`prev_hash`, `seq`, missing or reordered entries, breaks between files) is not
part of this check; VER-2 covers those too.

## Canonical JSON

Canonical JSON follows RFC 8785 (JSON Canonicalization Scheme), with the input limited as described in the next
section. Because there are no floating-point numbers, nothing beyond the rules here is needed.

- No whitespace between tokens.
- Object members are sorted by their names, compared as sequences of UTF-16 code units (an ordinal comparison, after
  unescaping). This is not always code point order, which is also UTF-8 byte order: a character above U+FFFF is two
  code units starting with 0xD800 to 0xDBFF, so it sorts before a character from U+E000 to U+FFFF. A name that is the
  start of another name sorts first. The `key_ordering_utf16` vector shows both orders.
- Arrays keep their order.
- `true` and `false` are written as such. `null` is never written.
- Integers are written in plain decimal, with a leading `-` for negative values and no leading zeros.
- Strings are written in double quotes. Only `"`, `\` and the control characters below U+0020 are escaped, as in the
  table below. Every other character, including `/`, U+007F, U+2028, U+2029, U+FEFF and all other non-ASCII
  characters, is written as its raw UTF-8 bytes. An escape in the input that canonical form does not use is written as
  the raw character: `\/` as `/`, `\u0041` as `A`, and an escaped surrogate pair such as `\ud83d\ude00` as the one
  character it stands for.

| Character | Written as |
|---|---|
| U+0022 `"` | `\"` |
| U+005C `\` | `\\` |
| U+0008 | `\b` |
| U+0009 | `\t` |
| U+000A | `\n` |
| U+000C | `\f` |
| U+000D | `\r` |
| Any other U+0000 to U+001F | `\u00` and two lowercase hex digits, such as `\u001f` |

## Allowed input

An input that breaks any of these rules has no canonical form and is refused. The writer never produces such input,
and the verify tool reports a line that holds it as bad JSON (VER-2).

- It is a single JSON value in UTF-8, with no byte order mark, no comments, no trailing commas and nothing after the
  value but whitespace.
- The UTF-8 is valid: no stray or truncated bytes, no overlong forms, no encoded surrogates.
- Strings and member names hold no unpaired surrogates, written raw or escaped (such as `"\ud800"`).
- Unicode noncharacters, such as U+FFFE, U+FFFF, U+FDD0 to U+FDEF and U+1FFFE, are allowed in strings and member
  names, raw or escaped, and are written raw like any other non-ASCII character. This is a deliberate departure from
  strict I-JSON (RFC 7493), which forbids them, so that text a caller supplies can always be logged and can never make
  the writer fail (AUD-9). The `noncharacters` vector shows them.
- No object has two members with the same name, compared after unescaping (`"a"` and `"\u0061"` are the same).
- There is no `null`, at the top, as a member value or as an array item.
- Numbers are integers from -(2^53 - 1) to 2^53 - 1, that is -9007199254740991 to 9007199254740991, because RFC 8785
  treats numbers as doubles and larger values cannot round-trip. A number with a fraction (`1.5`, `1.0`) or an
  exponent (`1e3`, `1E3`, `1e-3`) is refused even when its value is a whole number, and so is `-0`. `-0.0` is
  reported as a fraction. `01` and `+1` are not JSON numbers at all.
- Arrays and objects are nested at most 64 deep.

Audit entries only hold strings, integers, booleans, arrays and objects (section 7.3), so a verifier never meets a
floating-point number or `null` in a valid log.

## Test vectors

<!-- vectors:start (generated by scripts/audit-vectors.py; do not edit by hand) -->

Generated by `scripts/audit-vectors.py` from its own reference implementation. The same vectors are in `tests/unit/Gravenward.Audit.Tests/TestData/vectors.json`, which the unit tests read. In the blocks below, a character that would not show is written as ⟨U+XXXX⟩; where that happens, the exact UTF-8 bytes follow in hex, except under Lines, where the text says which bytes were added. Each SHA-256 is of the canonical bytes.

### Accepted inputs

#### `non_ascii`

Non-ASCII characters, written escaped and raw, come out as raw UTF-8.

Input:

```json
{"name":"J\u00fcrgen","price":"\u20ac5","emoji":"\ud83d\ude00","raw":"ü€😀"}
```

Canonical:

```json
{"emoji":"😀","name":"Jürgen","price":"€5","raw":"ü€😀"}
```

SHA-256 of the canonical bytes: `f45e1bf878d45bac038b86d24bb7d8b42dd705eb8ca40cad483e0ef2e5f87f10`

#### `every_escape`

One string with every code point from U+0000 to U+001F, written as `\u` escapes with uppercase hex, then a quote and a backslash, then characters that are never escaped, written raw: `/`, U+007F, U+0080, U+2028, U+2029, U+FEFF, é, € and U+1F600. The control characters come out as `\b`, `\t`, `\n`, `\f` and `\r` where JSON has a short form and as `\u00` with lowercase hex otherwise; the quote and the backslash as `\"` and `\\`; the rest raw.

Input:

```json
"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u0008\u0009\u000A\u000B\u000C\u000D\u000E\u000F\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001A\u001B\u001C\u001D\u001E\u001F\"\\/⟨U+007F⟩⟨U+0080⟩⟨U+2028⟩⟨U+2029⟩⟨U+FEFF⟩é€😀"
```

Input, UTF-8 bytes in hex:

```
22 5c 75 30 30 30 30 5c 75 30 30 30 31 5c 75 30 30 30 32 5c 75 30 30 30 33 5c 75 30 30 30 34 5c 75 30 30 30 35 5c 75 30 30 30 36 5c 75 30 30 30 37 5c 75 30 30 30 38 5c 75 30 30 30 39 5c 75 30 30 30 41 5c 75 30 30 30 42 5c 75 30 30 30 43 5c 75 30 30 30 44 5c 75 30 30 30 45 5c 75 30 30 30 46 5c 75 30 30 31 30 5c 75 30 30 31 31 5c 75 30 30 31 32 5c 75 30 30 31 33 5c 75 30 30 31 34 5c 75 30 30 31 35 5c 75 30 30 31 36 5c 75 30 30 31 37 5c 75 30 30 31 38 5c 75 30 30 31 39 5c 75 30 30 31 41 5c 75 30 30 31 42 5c 75 30 30 31 43 5c 75 30 30 31 44 5c 75 30 30 31 45 5c 75 30 30 31 46 5c 22 5c 5c 2f 7f c2 80 e2 80 a8 e2 80 a9 ef bb bf c3 a9 e2 82 ac f0 9f 98 80 22
```

Canonical:

```json
"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f\"\\/⟨U+007F⟩⟨U+0080⟩⟨U+2028⟩⟨U+2029⟩⟨U+FEFF⟩é€😀"
```

Canonical, UTF-8 bytes in hex:

```
22 5c 75 30 30 30 30 5c 75 30 30 30 31 5c 75 30 30 30 32 5c 75 30 30 30 33 5c 75 30 30 30 34 5c 75 30 30 30 35 5c 75 30 30 30 36 5c 75 30 30 30 37 5c 62 5c 74 5c 6e 5c 75 30 30 30 62 5c 66 5c 72 5c 75 30 30 30 65 5c 75 30 30 30 66 5c 75 30 30 31 30 5c 75 30 30 31 31 5c 75 30 30 31 32 5c 75 30 30 31 33 5c 75 30 30 31 34 5c 75 30 30 31 35 5c 75 30 30 31 36 5c 75 30 30 31 37 5c 75 30 30 31 38 5c 75 30 30 31 39 5c 75 30 30 31 61 5c 75 30 30 31 62 5c 75 30 30 31 63 5c 75 30 30 31 64 5c 75 30 30 31 65 5c 75 30 30 31 66 5c 22 5c 5c 2f 7f c2 80 e2 80 a8 e2 80 a9 ef bb bf c3 a9 e2 82 ac f0 9f 98 80 22
```

SHA-256 of the canonical bytes: `8e4f71d67522a6af265da3b21607efd8a89d04f8537e9fed28866b0ab5be2d6f`

#### `escaped_input_written_raw`

Escapes in the input that canonical form does not use come out as the raw character: `\/`, ASCII, Latin-1 in lowercase and uppercase hex, a surrogate pair in both cases, and U+007F, U+2028 and U+FEFF.

Input:

```json
["\/","\u0041","\u00e9","\u00E9","\ud83d\ude00","\uD83D\uDE00","\u007f","\u2028","\ufeff"]
```

Canonical:

```json
["/","A","é","é","😀","😀","⟨U+007F⟩","⟨U+2028⟩","⟨U+FEFF⟩"]
```

Canonical, UTF-8 bytes in hex:

```
5b 22 2f 22 2c 22 41 22 2c 22 c3 a9 22 2c 22 c3 a9 22 2c 22 f0 9f 98 80 22 2c 22 f0 9f 98 80 22 2c 22 7f 22 2c 22 e2 80 a8 22 2c 22 ef bb bf 22 5d
```

SHA-256 of the canonical bytes: `3939efec9da374e464bf21e916fb79740c8bb669d43464f0f0ba635f9f5689b0`

#### `noncharacters`

Unicode noncharacters are accepted, a deliberate departure from strict I-JSON (section 7.3, AUD-9): U+FFFE, U+FFFF, U+FDD0, U+FDEF and U+1FFFE, written escaped (U+1FFFE as the surrogate pair D83F DFFE) and raw, in values and in member names. They come out as raw UTF-8.

Input:

```json
{"escaped":"\ufffe\uFFFF\ufdd0\uFDEF\uD83F\uDFFE","raw":"⟨U+FFFE⟩⟨U+FFFF⟩⟨U+FDD0⟩⟨U+FDEF⟩⟨U+1FFFE⟩","\ufffe":"escaped name","⟨U+FDD0⟩":"raw name","⟨U+1FFFE⟩":"astral name"}
```

Input, UTF-8 bytes in hex:

```
7b 22 65 73 63 61 70 65 64 22 3a 22 5c 75 66 66 66 65 5c 75 46 46 46 46 5c 75 66 64 64 30 5c 75 46 44 45 46 5c 75 44 38 33 46 5c 75 44 46 46 45 22 2c 22 72 61 77 22 3a 22 ef bf be ef bf bf ef b7 90 ef b7 af f0 9f bf be 22 2c 22 5c 75 66 66 66 65 22 3a 22 65 73 63 61 70 65 64 20 6e 61 6d 65 22 2c 22 ef b7 90 22 3a 22 72 61 77 20 6e 61 6d 65 22 2c 22 f0 9f bf be 22 3a 22 61 73 74 72 61 6c 20 6e 61 6d 65 22 7d
```

Canonical:

```json
{"escaped":"⟨U+FFFE⟩⟨U+FFFF⟩⟨U+FDD0⟩⟨U+FDEF⟩⟨U+1FFFE⟩","raw":"⟨U+FFFE⟩⟨U+FFFF⟩⟨U+FDD0⟩⟨U+FDEF⟩⟨U+1FFFE⟩","⟨U+1FFFE⟩":"astral name","⟨U+FDD0⟩":"raw name","⟨U+FFFE⟩":"escaped name"}
```

Canonical, UTF-8 bytes in hex:

```
7b 22 65 73 63 61 70 65 64 22 3a 22 ef bf be ef bf bf ef b7 90 ef b7 af f0 9f bf be 22 2c 22 72 61 77 22 3a 22 ef bf be ef bf bf ef b7 90 ef b7 af f0 9f bf be 22 2c 22 f0 9f bf be 22 3a 22 61 73 74 72 61 6c 20 6e 61 6d 65 22 2c 22 ef b7 90 22 3a 22 72 61 77 20 6e 61 6d 65 22 2c 22 ef bf be 22 3a 22 65 73 63 61 70 65 64 20 6e 61 6d 65 22 7d
```

SHA-256 of the canonical bytes: `2e8f96c2a41d496c2e3f6c34f77ca27b9d239a31c0329eba9099ca9c5b44595c`

#### `quotes_and_backslash`

Quotes and backslashes are escaped; an escaped solidus comes out as a plain `/`.

Input:

```json
{"q":"say \"hi\"","b":"C:\\path\\file","s":"a\/b","mix":"\\\""}
```

Canonical:

```json
{"b":"C:\\path\\file","mix":"\\\"","q":"say \"hi\"","s":"a/b"}
```

SHA-256 of the canonical bytes: `44d54a69faf205bbc2792ff16b1e6f634212edccb805e61f0a716c6059dfe591`

#### `nested_objects`

Members are sorted at every level.

Input:

```json
{"outer":{"inner":{"deep":{"z":1,"y":2}},"b":2,"a":1},"a":{"c":{},"b":{"x":[]}}}
```

Canonical:

```json
{"a":{"b":{"x":[]},"c":{}},"outer":{"a":1,"b":2,"inner":{"deep":{"y":2,"z":1}}}}
```

SHA-256 of the canonical bytes: `02755c57476a3a5d298f91c80dabac1e8372a8f1c57e011279e0f0c1a08262bc`

#### `arrays`

Arrays keep their order; empty and nested arrays and objects.

Input:

```json
{"empty_array":[],"empty_object":{},"nested":[[1,[2,[3]]],[],[[]]],"mixed":[1,"two",true,false,{"k":"v"}]}
```

Canonical:

```json
{"empty_array":[],"empty_object":{},"mixed":[1,"two",true,false,{"k":"v"}],"nested":[[1,[2,[3]]],[],[[]]]}
```

SHA-256 of the canonical bytes: `dff945e15e92fa5c9d3a49cdeb9b13aa6f80a0483e10891f355724f4b881b6b4`

#### `booleans`

`true` and `false`. `null` is refused: see the `null_` refusals.

Input:

```json
{"t":true,"f":false,"list":[true,false]}
```

Canonical:

```json
{"f":false,"list":[true,false],"t":true}
```

SHA-256 of the canonical bytes: `a454ca4f3922892cb885954faa2fd77f010cc15644c5b0cec528557dd1c7c90a`

#### `key_ordering_utf16`

Member names are sorted by UTF-16 code units: U+1F600 (D83D DE00) sorts before U+E000, unlike code point order; a shorter name sorts before a longer one that starts with it.

Input:

```json
{"\ue000":1,"\ud83d\ude00":2,"b":3,"a":4,"B":5,"aa":6,"":7,"\u00e9":8,"a\u0000":9}
```

Canonical:

```json
{"":7,"B":5,"a":4,"a\u0000":9,"aa":6,"b":3,"é":8,"😀":2,"⟨U+E000⟩":1}
```

Canonical, UTF-8 bytes in hex:

```
7b 22 22 3a 37 2c 22 42 22 3a 35 2c 22 61 22 3a 34 2c 22 61 5c 75 30 30 30 30 22 3a 39 2c 22 61 61 22 3a 36 2c 22 62 22 3a 33 2c 22 c3 a9 22 3a 38 2c 22 f0 9f 98 80 22 3a 32 2c 22 ee 80 80 22 3a 31 7d
```

SHA-256 of the canonical bytes: `a2f6a8ea8cfbbebacbe5e5e96ff969995eca181d05bd5184108a8bfc81c2e186`

Sorting by code point, which is also UTF-8 byte order, would instead give this, which is not canonical:

Code point order:

```json
{"":7,"B":5,"a":4,"a\u0000":9,"aa":6,"b":3,"é":8,"⟨U+E000⟩":1,"😀":2}
```

Code point order, UTF-8 bytes in hex:

```
7b 22 22 3a 37 2c 22 42 22 3a 35 2c 22 61 22 3a 34 2c 22 61 5c 75 30 30 30 30 22 3a 39 2c 22 61 61 22 3a 36 2c 22 62 22 3a 33 2c 22 c3 a9 22 3a 38 2c 22 ee 80 80 22 3a 31 2c 22 f0 9f 98 80 22 3a 32 7d
```

#### `key_ordering_rfc8785`

The sorting example from RFC 8785 section 3.2.3.

Input:

```json
{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}
```

Canonical:

```json
{"\r":"Carriage Return","1":"One","⟨U+0080⟩":"Control","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}
```

Canonical, UTF-8 bytes in hex:

```
7b 22 5c 72 22 3a 22 43 61 72 72 69 61 67 65 20 52 65 74 75 72 6e 22 2c 22 31 22 3a 22 4f 6e 65 22 2c 22 c2 80 22 3a 22 43 6f 6e 74 72 6f 6c 22 2c 22 c3 b6 22 3a 22 4c 61 74 69 6e 20 53 6d 61 6c 6c 20 4c 65 74 74 65 72 20 4f 20 57 69 74 68 20 44 69 61 65 72 65 73 69 73 22 2c 22 e2 82 ac 22 3a 22 45 75 72 6f 20 53 69 67 6e 22 2c 22 f0 9f 98 80 22 3a 22 45 6d 6f 6a 69 3a 20 47 72 69 6e 6e 69 6e 67 20 46 61 63 65 22 2c 22 ef ac b3 22 3a 22 48 65 62 72 65 77 20 4c 65 74 74 65 72 20 44 61 6c 65 74 20 57 69 74 68 20 44 61 67 65 73 68 22 7d
```

SHA-256 of the canonical bytes: `5e321556d22018a9656991a9e94f77ec175fa193e52a2429d312f8419ec8b08c`

Sorting by code point, which is also UTF-8 byte order, would instead give this, which is not canonical:

Code point order:

```json
{"\r":"Carriage Return","1":"One","⟨U+0080⟩":"Control","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","דּ":"Hebrew Letter Dalet With Dagesh","😀":"Emoji: Grinning Face"}
```

Code point order, UTF-8 bytes in hex:

```
7b 22 5c 72 22 3a 22 43 61 72 72 69 61 67 65 20 52 65 74 75 72 6e 22 2c 22 31 22 3a 22 4f 6e 65 22 2c 22 c2 80 22 3a 22 43 6f 6e 74 72 6f 6c 22 2c 22 c3 b6 22 3a 22 4c 61 74 69 6e 20 53 6d 61 6c 6c 20 4c 65 74 74 65 72 20 4f 20 57 69 74 68 20 44 69 61 65 72 65 73 69 73 22 2c 22 e2 82 ac 22 3a 22 45 75 72 6f 20 53 69 67 6e 22 2c 22 ef ac b3 22 3a 22 48 65 62 72 65 77 20 4c 65 74 74 65 72 20 44 61 6c 65 74 20 57 69 74 68 20 44 61 67 65 73 68 22 2c 22 f0 9f 98 80 22 3a 22 45 6d 6f 6a 69 3a 20 47 72 69 6e 6e 69 6e 67 20 46 61 63 65 22 7d
```

#### `key_ordering_escaped_names`

Names are compared after unescaping: U+000A sorts before the quote, which sorts before the backslash.

Input:

```json
{"a\\b":1,"a\"b":2,"a\nb":3}
```

Canonical:

```json
{"a\nb":3,"a\"b":2,"a\\b":1}
```

SHA-256 of the canonical bytes: `fe72f35de989765551dcdad4c14a6f7b3b807209e8e86375141f2ccf17d8aa86`

#### `integers`

Integers from -(2^53 - 1) to 2^53 - 1 as plain decimal digits.

Input:

```json
{"zero":0,"minus_one":-1,"max":9007199254740991,"min":-9007199254740991,"list":[1,-42,1000000]}
```

Canonical:

```json
{"list":[1,-42,1000000],"max":9007199254740991,"min":-9007199254740991,"minus_one":-1,"zero":0}
```

SHA-256 of the canonical bytes: `7e832c112d377b9f9067a6c5e2c0279768b9d00b581e8ab73431a259559319e3`

#### `whitespace`

Whitespace between tokens is removed.

Input:

```json
{⟨U+000A⟩  "b" : [ 1 , 2 ] ,⟨U+000D⟩⟨U+000A⟩⟨U+0009⟩"a" : "x y"⟨U+000A⟩}⟨U+000A⟩
```

Input, UTF-8 bytes in hex:

```
7b 0a 20 20 22 62 22 20 3a 20 5b 20 31 20 2c 20 32 20 5d 20 2c 0d 0a 09 22 61 22 20 3a 20 22 78 20 79 22 0a 7d 0a
```

Canonical:

```json
{"a":"x y","b":[1,2]}
```

SHA-256 of the canonical bytes: `3645f1556f06ff05be17f5c75a973ad2272eec11d7f51b3c61c9bce89f8d42d8`

#### `top_level_integer`

Any JSON value can be canonicalized, not only an object.

Input:

```json
 -42 
```

Canonical:

```json
-42
```

SHA-256 of the canonical bytes: `fec80006df0542549b4cbaafb8987eee00bb49bca396eefe9ac8be5b5928e8f6`

#### `max_depth`

64 nested arrays, the deepest nesting accepted.

Input:

```json
[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]
```

Canonical:

```json
[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]
```

SHA-256 of the canonical bytes: `36127fd491fb6253bca865d070b1c735abaf9d9b4d8a225ea3392e9c36ad193a`

#### `decision_entry`

A decision entry modeled on the section 7.1 example, with made-up values. The input has the members in the order of the example; the line has them sorted, with hash in its sorted place.

Input:

```json
{"v":1,"seq":1042,"ts":"2026-12-20T18:04:11.512Z","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","type":"decision","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","trace_id":"0af7651916cd43dd8448eb211c80319c","route_id":"permits-soap","method":"POST","path":"/PermitService.asmx","operation":"DeletePermit","caller":{"issuer":"entra","sub":"test-subject-0001","client":"test-client-0002","roles":["VendorSupport"]},"source_ip":"192.0.2.17","decision":"deny","reason":"explicit_deny","rule_id":"no-delete-for-apps","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70"}
```

Canonical:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

SHA-256 of the canonical bytes: `725d8cfb0995c724297d287b3d712c6dbfbd682376580efdd88c67c2c793f825`

Entry `hash` (SHA-256 of the canonical entry without `hash`): `e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70`

### Refused inputs

Each input is refused; no canonical form or hash exists. The reason is the name the C# code reports. Each input has exactly one fault; for input with more than one, only the refusal is defined, not which reason.

| Name | Input | Reason |
|---|---|---|
| `duplicate_member` | `{"a":1,"a":2}` | `DuplicateMemberName` |
| `duplicate_member_escaped` | `{"a":1,"\u0061":2}` | `DuplicateMemberName` |
| `duplicate_member_nested` | `{"x":[{"k":true,"k":false}]}` | `DuplicateMemberName` |
| `lone_high_surrogate` | `"\ud800"` | `LoneSurrogate` |
| `lone_low_surrogate` | `["\udc00"]` | `LoneSurrogate` |
| `lone_surrogate_in_name` | `{"\ud83d":1}` | `LoneSurrogate` |
| `surrogates_reversed` | `"\ude00\ud83d"` | `LoneSurrogate` |
| `high_surrogate_then_text` | `"\ud83dx"` | `LoneSurrogate` |
| `invalid_utf8_byte` | bytes `22` `ff` `22` | `InvalidUtf8` |
| `invalid_utf8_truncated` | bytes `22` `e2` `82` `22` | `InvalidUtf8` |
| `invalid_utf8_overlong` | bytes `22` `c0` `af` `22` | `InvalidUtf8` |
| `invalid_utf8_encoded_surrogate` | bytes `22` `ed` `a0` `80` `22` | `InvalidUtf8` |
| `invalid_utf8_outside_string` | bytes `5b` `31` `2c` `ff` `5d` | `InvalidUtf8` |
| `above_max` | `9007199254740992` | `IntegerOutOfRange` |
| `below_min` | `-9007199254740992` | `IntegerOutOfRange` |
| `above_max_in_object` | `{"seq":9007199254740992}` | `IntegerOutOfRange` |
| `above_int64` | `18446744073709551616` | `IntegerOutOfRange` |
| `fraction_zero` | `1.0` | `Fraction` |
| `fraction` | `1.5` | `Fraction` |
| `fraction_in_object` | `{"a":1.0}` | `Fraction` |
| `exponent` | `1e3` | `Exponent` |
| `exponent_upper` | `1E3` | `Exponent` |
| `exponent_negative` | `1e-3` | `Exponent` |
| `exponent_in_array` | `[1E3]` | `Exponent` |
| `negative_zero` | `-0` | `NegativeZero` |
| `negative_zero_in_array` | `[0,-0]` | `NegativeZero` |
| `negative_zero_fraction` | `-0.0` | `Fraction` |
| `leading_zero` | `01` | `InvalidJson` |
| `leading_zero_in_array` | `[01]` | `InvalidJson` |
| `plus_sign` | `+1` | `InvalidJson` |
| `null_top_level` | `null` | `NullValue` |
| `null_member` | `{"a":null}` | `NullValue` |
| `null_in_array` | `[1,null]` | `NullValue` |
| `null_subject` | `{"caller":{"issuer":"entra","sub":null}}` | `NullValue` |
| `byte_order_mark` | bytes `ef` `bb` `bf` `7b` `7d` | `ByteOrderMark` |
| `trailing_comma_array` | `[1,]` | `InvalidJson` |
| `trailing_comma_object` | `{"a":1,}` | `InvalidJson` |
| `comment` | `[1]/*c*/` | `InvalidJson` |
| `nan` | `NaN` | `InvalidJson` |
| `single_quotes` | `{'a':1}` | `InvalidJson` |
| `trailing_content` | `{}{}` | `InvalidJson` |
| `empty` | (empty) | `InvalidJson` |
| `whitespace_only` | bytes `20` `20` | `InvalidJson` |
| `raw_control_character` | bytes `22` `61` `01` `62` `22` | `InvalidJson` |
| `too_deep` | 65 nested arrays: `[` 65 times, then `]` 65 times | `TooDeep` |

### Lines

Each line is given without its LF, as the bytes a line check receives. The status and reason are the names the C# line check reports; the reason is `None` unless the status is `BadJson`. The lines are variations on the `decision_entry` line.

#### `line_ok`

The `decision_entry` line as written.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

Status: `Ok`

#### `line_respaced`

The same entry with a space after each comma and colon.

Line:

```json
{"caller": {"client": "test-client-0002", "issuer": "entra", "roles": ["VendorSupport"], "sub": "test-subject-0001"}, "decision": "deny", "hash": "e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70", "instance_id": "3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d", "method": "POST", "operation": "DeletePermit", "path": "/PermitService.asmx", "policy_hash": "a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00", "prev_hash": "5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", "reason": "explicit_deny", "request_id": "01JFZ8Q3V7K2M4N6P8R0S2T4V6", "route_id": "permits-soap", "rule_id": "no-delete-for-apps", "seq": 1042, "source_ip": "192.0.2.17", "trace_id": "0af7651916cd43dd8448eb211c80319c", "ts": "2026-12-20T18:04:11.512Z", "type": "decision", "v": 1}
```

Status: `NotCanonical`

#### `line_reordered`

The same entry with its members in the order of the section 7.1 example, as in the `decision_entry` input.

Line:

```json
{"v":1,"seq":1042,"ts":"2026-12-20T18:04:11.512Z","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","type":"decision","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","trace_id":"0af7651916cd43dd8448eb211c80319c","route_id":"permits-soap","method":"POST","path":"/PermitService.asmx","operation":"DeletePermit","caller":{"issuer":"entra","sub":"test-subject-0001","client":"test-client-0002","roles":["VendorSupport"]},"source_ip":"192.0.2.17","decision":"deny","reason":"explicit_deny","rule_id":"no-delete-for-apps","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70"}
```

Status: `NotCanonical`

#### `line_trailing_cr`

The line followed by CR, as when written with CRLF. CR is JSON whitespace, so the line parses but is not canonical.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}⟨U+000D⟩
```

The bytes are those of `line_ok` followed by `0d`.

Status: `NotCanonical`

#### `line_byte_order_mark`

The line after a UTF-8 byte order mark, which is not allowed input.

Line:

```json
⟨U+FEFF⟩{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

The bytes are `ef` `bb` `bf` followed by those of `line_ok`.

Status: `BadJson`, reason `ByteOrderMark`

#### `line_value_changed`

`decision` changed to `allow`, with the `hash` of the original entry. Still canonical.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"allow","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

Status: `HashMismatch`

#### `line_hash_uppercase`

The `hash` written in uppercase hex. Still canonical.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","hash":"E96C082F8C5A0263477D80199C014BC837C11FAD49A6643CDA7CF9626D479D70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

Status: `HashMismatch`

#### `line_hash_removed`

The `hash` member removed. Still canonical.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

Status: `MissingHash`

#### `line_null_subject`

`sub` written as `null` instead of being left out.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":null},"decision":"deny","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff00112233445566778899aabbccddeeff00","prev_hash":"5f0c3d2e1b4a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","reason":"explicit_deny","request_id":"01JFZ8Q3V7K2M4N6P8R0S2T4V6","route_id":"permits-soap","rule_id":"no-delete-for-apps","seq":1042,"source_ip":"192.0.2.17","trace_id":"0af7651916cd43dd8448eb211c80319c","ts":"2026-12-20T18:04:11.512Z","type":"decision","v":1}
```

Status: `BadJson`, reason `NullValue`

#### `line_cut_off`

Only the first half of the line, as after a crash during a write.

Line:

```json
{"caller":{"client":"test-client-0002","issuer":"entra","roles":["VendorSupport"],"sub":"test-subject-0001"},"decision":"deny","hash":"e96c082f8c5a0263477d80199c014bc837c11fad49a6643cda7cf9626d479d70","instance_id":"3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d","method":"POST","operation":"DeletePermit","path":"/PermitService.asmx","policy_hash":"a3f1c2d4e5b6978899aabbccddeeff001
```

Status: `BadJson`, reason `InvalidJson`

#### `line_not_an_object`

A canonical JSON value that is not an object.

Line:

```json
[1]
```

Status: `BadJson`, reason `NotAnObject`

<!-- vectors:end -->
