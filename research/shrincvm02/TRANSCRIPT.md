# SHRINCVM-02 transcript contract

Status: frozen codec and unsigned public fixtures, prepared before connecting the
reference signature adapter. The codec defines the statement approved by a
signer and the context used by the bounded execution dispute. Bitcoin enforcement
remains a later curriculum gate.

## Encoding

The wire representation is ASCII JSON with keys in lexicographic order,
`separators=(",", ":")`, `ensure_ascii=True` and the exact field set below.
Lengths are measured in encoded bytes, with a maximum of 16,384 bytes. Every
number has integer type; booleans and floating-point JSON numbers reject.

Decoding rejects duplicate object keys and malformed input. The decoder validates
the complete field set and then compares the input bytes with a fresh canonical
encoding. This rejects whitespace variations, alternate key order, escape-based
spellings and negative zero. Lists with a specified canonical order must already
use that order. Parsing preserves every accepted integer exactly.

The in-memory `Transcript` is a frozen dataclass. Its challenger and instruction
sequences use tuples. `from_dict` copies the mutable input containers, while
`to_dict` returns fresh containers suitable for JSON. Changes to either container
leave the frozen statement unchanged.

## Fields

| Field | Type and range | Meaning |
|---|---|---|
| `protocol` | Exact string `SHRINCVM` | Application domain |
| `version` | Integer `1` | Codec version |
| `profile` | Exact string `shrincs-v0.2.0-9a04e765-balanced2` | Pinned upstream relation and balanced depth-two fixture |
| `component_policy` | `stateful_only` or `stateful_or_stateless` | Permitted signing components |
| `network` | `regtest`, `signet`, `testnet` or `mainnet` | Named network context |
| `funding_txid` | 64 lowercase hexadecimal characters | Opaque display-order transaction identifier |
| `funding_vout` | Integer from 0 through `2^32-1` | Funding output index |
| `destination_script` | Lowercase hexadecimal, 1 through 256 decoded bytes | Proposed destination script bytes |
| `amount_sat` | Integer from 0 through 2,100,000,000,000,000 | Amount assigned to this proposed destination |
| `sequence` | Integer from 0 through `2^32-1` | Named transaction sequence value |
| `contract_id` | Identifier tag | Contract identity |
| `session_id` | Identifier tag | Session identity |
| `claimant` | Identifier tag | Actor publishing the execution claim |
| `challengers` | JSON list of 1 through 16 identifier tags | Eligible watchers, unique and sorted lexicographically |
| `input_value` | Signed 64-bit integer | Input to the bounded arithmetic program |
| `program` | JSON list of 1 through 16 instructions | Each instruction is `['ADD', int64]` or `['MUL', int64]` |
| `claimed_output` | Signed 64-bit integer | Claimant's execution result |
| `trace_root` | 64 lowercase hexadecimal characters | Commitment to the execution trace |
| `deadline` | Integer from 1 through `2^63-1` | Exclusive challenge deadline in model ticks |
| `signing_key` | 96 lowercase hexadecimal characters | Full 48-byte SHRINCS public key |

An identifier tag has 1 through 64 ASCII characters from the set
`A-Z a-z 0-9 . _ : / -`, with the spaces in this displayed set serving only as
separators. The claimant must be absent from the challenger list. Lowercase hex
uses pairs of characters for complete bytes.

`funding_txid` is signed exactly as displayed in the transcript. Conversion to
Bitcoin wire byte order belongs to a future transaction adapter. Model ticks can
be assigned a block-height meaning by a later protocol; this campaign makes no
claim about CSV or CLTV interpretation. `amount_sat` is one claimed output value.
The codec establishes neither the funding value nor the fee paid by a transaction.

## Trace context and complete signature message

The signature adapter receives the complete canonical transcript as its message,
including `trace_root` and `claimed_output`. It must apply its separately fixed
SHRINCS context bytes and match the stated public key to independently provisioned
authority. A public key supplied inside an untrusted statement alone establishes
no ownership policy.

For the trace model, derive the game identifier as follows:

```text
context_fields = all transcript fields except trace_root and claimed_output
game_id = SHA256(
    ASCII("SHRINCVM/transcript/context/v1") || 0x00
    || canonical_json(context_fields)
).hex()
```

The existing `dispute.Context` receives this game identifier and the transcript's
claimant, challengers, input, program and deadline. Its own digest retains the
existing campaign-01 domain and encoding. Hashing the economic context into the
game identifier binds trace openings to the same requested spend context.

The root and claimed output are left out of the game identifier so that the
trace commitment can be computed without a circular dependency. They remain in
the complete signed message. An honest and a faulty claim may therefore share a
game context while carrying distinct signed statements.

## Frozen unsigned vectors

The [fixture file](fixtures/transcript_vectors.json) records the decoded fields,
encoded bytes and hashes for both vectors. Each encoded transcript is 768 bytes.
They use the public key already published in campaign 01 and the fixed session
`svm02-session-01`.

| Vector | Transcript SHA-256 |
|---|---|
| Honest execution, output 45 | `a1e75bae176c19ecfa53b4c3c779b8777dc2b6e09802c6f9bf5ba59c59c23cd6` |
| False transition, output 50 | `7703424b2dfc32be98218c280fd042dbd76f3d5c076656766837aef7bd531b44` |

Shared game identifier:
`b6ba7107549c8e00c3384d4ca1621fc32aec9966145de0130251490eddbfff79`.

Shared dispute context digest:
`421ac05b585ab1876be358e8586365f18ba53278ce49165370415edc804ce884`.

The honest trace is `(2, 5, 10, 9, 45)`. Its faulty counterpart is
`(2, 5, 11, 10, 50)`. The codec accepts both as well-formed statements. The
execution relation determines whether the claim can withstand a challenge.

## API and checks

```python
transcript = Transcript.from_dict(public_fields)
encoded = transcript.encode()
recovered = Transcript.decode(encoded)
context = recovered.context()
digest = recovered.digest
```

`fixture_transcript(faulty=False, session_id="svm02-session-01")` constructs the
public teaching fixture. `fixture_vectors()` reproduces the committed unsigned
vector file. It performs no signing.

The codec suite covers field mutations, bounds, duplicate keys, alternate JSON
representations, input container mutation and trace-context binding. Run it with:

```sh
python3 -B -m unittest discover -s tests -p test_transcript.py -v
```

## Omitted transaction semantics

The statement covers one funding outpoint and one proposed destination. Additional
inputs, multiple output allocation, fee replacement, transaction locktime and
recovery branches require another version or an explicit enclosing policy.
Chain membership and the current spendability of the named outpoint need an
external source. Signer identity tags carry no independent cryptographic mapping;
the admission policy supplies that relationship.

The four-leaf profile and bounded arithmetic program define this campaign's
fixture domain. Source pins and the required integration outcomes remain in the
campaign work order. Every extension needs its own canonical fields and rejection
cases before signing begins.
