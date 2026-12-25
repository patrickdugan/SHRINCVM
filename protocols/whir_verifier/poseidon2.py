"""Canonical Plonky3 KoalaBear Poseidon2 (widths 16/24) and DuplexChallenger.

Bit-for-bit faithful port of:
- `Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0`
- `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3`
- `whir-bitvm` (`src/constants.rs`, `src/poseidon.rs`, `src/query_sampler.rs`)

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from .field import KOALABEAR_P, Quintic

# Canonical round constants & internal diagonals extracted from Plonky3 @ 458ef546
RC_16_EXTERNAL_INITIAL: tuple[int, ...] = (
    0x7EE56A48, 0x11367045, 0x12E41941, 0x7EBBC12B, 0x1970B7D5, 0x662B60E8, 0x3E4990C6, 0x679F91F5,
    0x350813BB, 0x00874AD4, 0x28A0081A, 0x18FA5872, 0x5F25B071, 0x5E5D5998, 0x5E6FD3E7, 0x5B2E2660,
    0x6F1837BF, 0x3FE6182B, 0x1EDD7AC5, 0x57470D00, 0x43D486D5, 0x1982C70F, 0x0EA53AF9, 0x61D6165B,
    0x51639C00, 0x2DEC352C, 0x2950E531, 0x2D2CB947, 0x08256CEF, 0x1A0109F6, 0x1F51FAF3, 0x5CEF1C62,
    0x3D65E50E, 0x33D91626, 0x133D5A1E, 0x0FF49B0D, 0x38900CD1, 0x2C22CC3F, 0x28852BB2, 0x06C65A02,
    0x7B2CF7BC, 0x68016E1A, 0x15E16BC0, 0x5248149A, 0x6DD212A0, 0x18D6830A, 0x5001BE82, 0x64DAC34E,
    0x5902B287, 0x426583A0, 0x0C921632, 0x3FE028A5, 0x245F8E49, 0x43BB297E, 0x7873DBD9, 0x3CC987DF,
    0x286BB4CE, 0x640A8DCD, 0x512A8E36, 0x03A4CF55, 0x481837A2, 0x03D6DA84, 0x73726AC7, 0x760E7FDF,
)

RC_16_EXTERNAL_FINAL: tuple[int, ...] = (
    0x43E7DC24, 0x259A5D61, 0x27E85A3B, 0x1B9133FA, 0x343E5628, 0x485CD4C2, 0x16E269F5, 0x165B60C6,
    0x25F683D9, 0x124F81F9, 0x174331F9, 0x77344DC5, 0x5A821DBA, 0x5FC4177F, 0x54153BF5, 0x5E3F1194,
    0x3BDBF191, 0x088C84A3, 0x68256C9B, 0x3C90BBC6, 0x6846166A, 0x03F4238D, 0x463335FB, 0x5E3D3551,
    0x6E59AE6F, 0x32D06CC0, 0x596293F3, 0x6C87EDB2, 0x08FC60B5, 0x34BCCA80, 0x24F007F3, 0x62731C6F,
    0x1E1DB6C6, 0x0CA409BB, 0x585C1E78, 0x56E94EDC, 0x16D22734, 0x18E11467, 0x7B2C3730, 0x770075E4,
    0x35D1B18C, 0x22BE3DB5, 0x4FB1FBB7, 0x477CB3ED, 0x7D5311C6, 0x5B62AE7D, 0x559C5FA8, 0x77F15048,
    0x3211570B, 0x490FEF6A, 0x77EC311F, 0x2247171B, 0x4E0AC711, 0x2EDF69C9, 0x3B5A8850, 0x65809421,
    0x5619B4AA, 0x362019A7, 0x6BF9D4ED, 0x5B413DFF, 0x617E181E, 0x5E7AB57B, 0x33AD7833, 0x3466C7CA,
)

RC_16_INTERNAL: tuple[int, ...] = (
    0x54DFEB5D, 0x7D40AFD6, 0x722CB316, 0x106A4573, 0x45A7CCDB,
    0x44061375, 0x154077A5, 0x45744FAA, 0x4EB5E5EE, 0x3794E83F,
    0x47C7093C, 0x5694903C, 0x69CB6299, 0x373DF84C, 0x46A0DF58,
    0x46B8758A, 0x3241EBCB, 0x0B09D233, 0x1AF42357, 0x1E66CEC2,
)

RC_24_EXTERNAL_INITIAL: tuple[int, ...] = (
    0x1D0939DC, 0x6D050F8D, 0x628058AD, 0x2681385D, 0x3E3C62BE, 0x032CFAD8, 0x5A91BA3C, 0x015A56E6,
    0x696B889C, 0x0DBCD780, 0x5881B5C9, 0x2A076F2E, 0x55393055, 0x6513A085, 0x547AC78F, 0x4281C5B8,
    0x3E7A3F6C, 0x34562C19, 0x2C04E679, 0x0ED78234, 0x5F7A1AA9, 0x0177640E, 0x0EA4F8D1, 0x15BE7692,
    0x6EAFDD62, 0x71A572C6, 0x72416F0A, 0x31CE1AD3, 0x2136A0CF, 0x1507C0EB, 0x1EB6E07A, 0x3A0CCF7B,
    0x38E4BF31, 0x44128286, 0x6B05E976, 0x244A9B92, 0x6E4B32A8, 0x78EE2496, 0x4761115B, 0x3D3A7077,
    0x75D3C670, 0x396A2475, 0x26DD00B4, 0x7DF50F59, 0x0CB922DF, 0x0568B190, 0x5BD3FCD6, 0x1351F58E,
    0x52191B5F, 0x119171B8, 0x1E8BB727, 0x27D21F26, 0x36146613, 0x1EE817A2, 0x71ABE84E, 0x44B88070,
    0x5DC04410, 0x2AEAA2F6, 0x2B7BB311, 0x6906884D, 0x0522E053, 0x0C45A214, 0x1B016998, 0x479B1052,
    0x3ACC89BE, 0x0776021A, 0x7A34A1F5, 0x70F87911, 0x2CAF9D9E, 0x026AFF1B, 0x2C42468E, 0x67726B45,
    0x09B6F53C, 0x73D76589, 0x5793EEB0, 0x29E720F3, 0x75FC8BDF, 0x4C2FAE0E, 0x20B41DB3, 0x7E491510,
    0x2CADEF18, 0x57FC24D6, 0x4D1ADE4A, 0x36BF8E3C, 0x3511B63C, 0x64D8476F, 0x732BA706, 0x46634978,
    0x0521C17C, 0x5EE69212, 0x3559CBA9, 0x2B33DF89, 0x653538D6, 0x5FDE8344, 0x4091605D, 0x2933BDDE,
)

RC_24_EXTERNAL_FINAL: tuple[int, ...] = (
    0x7D232359, 0x389D82F9, 0x259B2E6C, 0x45A94DEF, 0x0D497380, 0x5B049135, 0x3C268399, 0x78FEB2F9,
    0x300A3EEC, 0x505165BB, 0x20300973, 0x2327C081, 0x1A45A2F4, 0x5B32EA2E, 0x2D5D1A70, 0x053E613E,
    0x5433E39F, 0x495529F0, 0x1EAA1AA9, 0x578F572A, 0x698EDE71, 0x5A0F9DBA, 0x398A2E96, 0x0C7B2925,
    0x2E6B9564, 0x026B00DE, 0x7644C1E9, 0x5C23D0BD, 0x3470B5EF, 0x6013CF3A, 0x48747288, 0x13B7A543,
    0x3EAEBD44, 0x0004E60C, 0x1E8363A2, 0x2343259A, 0x69DA0C2A, 0x06E3E4C4, 0x1095018E, 0x0DEEA348,
    0x1F4C5513, 0x4F9A3A98, 0x3179112B, 0x524ABB1F, 0x21615BA2, 0x23AB4065, 0x1202A1D1, 0x21D25B83,
    0x6ED17C2F, 0x391E6B09, 0x5E4ED894, 0x6A2F58F2, 0x5D980D70, 0x3FA48C5E, 0x1F6366F7, 0x63540F5F,
    0x6A8235ED, 0x14C12A78, 0x6EDDE1C9, 0x58CE1C22, 0x718588BB, 0x334313AD, 0x7478DBC7, 0x647AD52F,
    0x39E82049, 0x6FEE146A, 0x082C2F24, 0x1F093015, 0x30173C18, 0x53F70C0D, 0x6028AB0C, 0x2F47A1EE,
    0x26A6780E, 0x3540BC83, 0x1812B49F, 0x5149C827, 0x631DD925, 0x001F2DEA, 0x7DC05194, 0x3789672E,
    0x7CABF72E, 0x242DBE2F, 0x0B07A51D, 0x38653650, 0x50785C4E, 0x60E8A7E0, 0x07464338, 0x3482D6E1,
    0x08A69F1E, 0x3F2AFF24, 0x5814C30D, 0x13FECAB2, 0x61CB291A, 0x68C8226F, 0x5C757EEA, 0x289B4E1E,
)

RC_24_INTERNAL: tuple[int, ...] = (
    0x1395D4CA, 0x5DBAC049, 0x51FC2727, 0x13407399, 0x39AC6953, 0x45E8726C, 0x75A7311C, 0x599F82C9,
    0x702CF13B, 0x026B8955, 0x44E09BBC, 0x2211207F, 0x5128B4E3, 0x591C41AF, 0x674F5C68, 0x3981D0D3,
    0x2D82F898, 0x707CD267, 0x3B4CCA45, 0x2AD0DC3C, 0x0CB79B37, 0x23F2F4E8, 0x3DE4E739,
)

DIAG_16: tuple[int, ...] = (
    2130706431, 1, 2, 1065353217, 3, 4, 1065353216, 2130706430,
    2130706429, 2122383361, 1864368129, 2130706306, 8323072, 266338304, 133169152, 127,
)

DIAG_24: tuple[int, ...] = (
    2130706431, 1, 2, 1065353217, 3, 4, 1065353216, 2130706430,
    2130706429, 2122383361, 1598029825, 1864368129, 1997537281, 2064121857, 2097414145, 2130706306,
    8323072, 266338304, 133169152, 66584576, 33292288, 16646144, 4161536, 127,
)

MAX_SINGLE_SAMPLE_BITS: int = 24
Digest8 = tuple[int, int, int, int, int, int, int, int]
ZERO_DIGEST: Digest8 = (0, 0, 0, 0, 0, 0, 0, 0)


def sampling_bits_threshold(bits: int) -> int:
    """Exact KoalaBear `SAMPLING_BITS_M[bits] = P & ~((1 << bits) - 1)`."""
    if bits == 0:
        return KOALABEAR_P
    return KOALABEAR_P & ~((1 << bits) - 1)


def _external_linear(s: list[int]) -> None:
    """In-place Plonky3 Poseidon2 external linear layer (mat4 blocks + cross-block col sums)."""
    p = KOALABEAR_P
    w = len(s)
    # 4x4 circulant-like matrix [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    for off in range(0, w, 4):
        x0, x1, x2, x3 = s[off], s[off + 1], s[off + 2], s[off + 3]
        t01 = x0 + x1
        t23 = x2 + x3
        t0123 = t01 + t23
        t01123 = t0123 + x1
        t01233 = t0123 + x3
        s[off] = (t01123 + t01) % p
        s[off + 1] = (t01123 + (x2 << 1)) % p
        s[off + 2] = (t01233 + t23) % p
        s[off + 3] = (t01233 + (x0 << 1)) % p
    c0 = c1 = c2 = c3 = 0
    for off in range(0, w, 4):
        c0 += s[off]
        c1 += s[off + 1]
        c2 += s[off + 2]
        c3 += s[off + 3]
    c0 %= p
    c1 %= p
    c2 %= p
    c3 %= p
    for off in range(0, w, 4):
        s[off] = (s[off] + c0) % p
        s[off + 1] = (s[off + 1] + c1) % p
        s[off + 2] = (s[off + 2] + c2) % p
        s[off + 3] = (s[off + 3] + c3) % p


def poseidon2_permute(state: list[int]) -> list[int]:
    """Canonical KoalaBear Poseidon2 permutation (width 16 or 24, S-box x^3)."""
    p = KOALABEAR_P
    w = len(state)
    if w == 16:
        rc_init, rc_int, rc_final, diag = RC_16_EXTERNAL_INITIAL, RC_16_INTERNAL, RC_16_EXTERNAL_FINAL, DIAG_16
    elif w == 24:
        rc_init, rc_int, rc_final, diag = RC_24_EXTERNAL_INITIAL, RC_24_INTERNAL, RC_24_EXTERNAL_FINAL, DIAG_24
    else:
        raise ValueError(f"unsupported Poseidon2 width {w}")

    s = [x % p for x in state]
    _external_linear(s)

    # 4 initial external rounds
    for r in range(4):
        base = r * w
        for i in range(w):
            a = (s[i] + rc_init[base + i]) % p
            s[i] = (a * a % p) * a % p
        _external_linear(s)

    # Internal rounds (20 for w=16, 23 for w=24)
    for rc in rc_int:
        a = (s[0] + rc) % p
        s[0] = (a * a % p) * a % p
        total = sum(s) % p
        for i in range(w):
            s[i] = (total + s[i] * diag[i]) % p

    # 4 final external rounds
    for r in range(4):
        base = r * w
        for i in range(w):
            a = (s[i] + rc_final[base + i]) % p
            s[i] = (a * a % p) * a % p
        _external_linear(s)

    return s


def poseidon2_leaf_hash(values: Sequence[int]) -> Digest8:
    """Plonky3 `PaddingFreeSponge<Poseidon24, 24, 16, 8>` leaf hasher."""
    s = [0] * 24
    for off in range(0, len(values), 16):
        chunk = values[off : off + 16]
        for i, v in enumerate(chunk):
            s[i] = v % KOALABEAR_P
        s = poseidon2_permute(s)
    return tuple(s[:8])  # type: ignore[return-value]


def poseidon2_compress(left: Digest8, right: Digest8) -> Digest8:
    """Plonky3 `TruncatedPermutation<Poseidon16, 2, 8, 16>` 2-to-1 Merkle compression."""
    s = poseidon2_permute(list(left) + list(right))
    return tuple(s[:8])  # type: ignore[return-value]


@dataclass
class DuplexChallenger:
    """Canonical Plonky3 KoalaBear `DuplexChallenger<F, Poseidon16, 16, 8>` with optional trace."""

    state: list[int] = field(default_factory=lambda: [0] * 16)
    input_buf: list[int] = field(default_factory=list)
    output_buf: list[int] = field(default_factory=list)
    record_trace: bool = False
    trace: list[dict[str, Any]] = field(default_factory=list)

    def clone(self) -> DuplexChallenger:
        return DuplexChallenger(
            state=list(self.state),
            input_buf=list(self.input_buf),
            output_buf=list(self.output_buf),
            record_trace=False,
        )

    def duplexing(self) -> None:
        n = len(self.input_buf)
        assert n <= 8
        if n != 0:
            for i in range(n):
                self.state[i] = self.input_buf[i]
            for i in range(n, 8):
                self.state[i] = 0
            self.state[8] = (self.state[8] + n) % KOALABEAR_P
        self.input_buf.clear()
        self.state = poseidon2_permute(self.state)
        self.output_buf = list(self.state[:8])

    def _observe_raw(self, x: int) -> None:
        self.output_buf.clear()
        self.input_buf.append(x % KOALABEAR_P)
        if len(self.input_buf) == 8:
            self.duplexing()

    def observe(self, x: int) -> None:
        v = x % KOALABEAR_P
        if self.record_trace:
            self.trace.append({"operation": "observe", "values": [v]})
        self._observe_raw(v)

    def observe_slice(self, xs: Sequence[int], *, trace_op: str = "observe", trace_roots: int | None = None) -> None:
        vals = [x % KOALABEAR_P for x in xs]
        if self.record_trace:
            ev: dict[str, Any] = {"operation": trace_op, "values": vals}
            if trace_roots is not None:
                ev["roots"] = trace_roots
            self.trace.append(ev)
        for v in vals:
            self._observe_raw(v)

    def observe_ext(self, x: Quintic) -> None:
        vals = list(x.c)
        if self.record_trace:
            self.trace.append({"operation": "observe", "values": vals})
        for v in vals:
            self._observe_raw(v)

    def _sample_raw(self) -> int:
        if self.input_buf or not self.output_buf:
            self.duplexing()
        return self.output_buf.pop()

    def sample(self) -> int:
        v = self._sample_raw()
        if self.record_trace:
            self.trace.append({"operation": "sample", "values": [v]})
        return v

    def sample_ext(self) -> Quintic:
        return Quintic((
            self.sample(),
            self.sample(),
            self.sample(),
            self.sample(),
            self.sample(),
        ))

    def check_witness(self, pow_bits: int, witness: int) -> bool:
        """Exact Plonky3 `GrindingChallenger::check_witness(bits, witness)`."""
        if not (0 <= pow_bits <= 30):
            raise ValueError(f"invalid pow_bits: {pow_bits}")
        if pow_bits == 0:
            return True
        self.observe(witness)
        s = self.sample()
        mask = (1 << pow_bits) - 1
        return (s & mask) == 0

    def grind_witness(self, pow_bits: int, max_attempts: int = 1 << 24) -> int:
        """Deterministic prover-side PoW grinding finding smallest witness passing `check_witness`."""
        if pow_bits == 0:
            return 0
        mask = (1 << pow_bits) - 1
        for candidate in range(max_attempts):
            probe = self.clone()
            probe._observe_raw(candidate)
            if (probe._sample_raw() & mask) == 0:
                ok = self.check_witness(pow_bits, candidate)
                assert ok
                return candidate
        raise RuntimeError(f"PoW grinding exhausted after {max_attempts} attempts for {pow_bits} bits")

    def sample_uniform_bits(self, bits: int) -> int:
        """Exact Plonky3 KoalaBear `sample_uniform_bits::<true>(bits)` with rejection resampling."""
        if bits == 0:
            return 0
        if bits <= MAX_SINGLE_SAMPLE_BITS:
            thresh = sampling_bits_threshold(bits)
            mask = (1 << bits) - 1
            while True:
                r = self._sample_raw()
                if r < thresh:
                    val = r & mask
                    if self.record_trace:
                        self.trace.append({
                            "operation": "sample_uniform_bits",
                            "bits": bits,
                            "resample": True,
                            "value": val,
                        })
                    return val
        h1 = bits // 2
        h2 = bits - h1
        lo = self.sample_uniform_bits(h1)
        hi = self.sample_uniform_bits(h2)
        return lo | (hi << h1)

    def sample_stir_queries(
        self,
        domain_size: int,
        folding_factor: int,
        num_queries: int,
    ) -> list[int]:
        """Sample sorted distinct STIR query indices in `[0, domain_size >> folding_factor)`."""
        folded = domain_size >> folding_factor
        assert folded > 0 and (folded & (folded - 1)) == 0
        k = folded.bit_length() - 1
        target = min(num_queries, folded)
        if k == 0:
            return [0]
        seen: set[int] = set()
        while len(seen) < target:
            seen.add(self.sample_uniform_bits(k))
        return sorted(seen)

    def finalize(self) -> Digest8:
        """Finalize sponge to an 8-element KoalaBear digest (matches `control_statement_digest`)."""
        self.duplexing()
        return tuple(self.state[:8])  # type: ignore[return-value]


STATEMENT_DIGEST_DOMAIN: bytes = b"leanvm-spartan-whir-statement-v1"


def compute_statement_digest(public_inputs: Sequence[int]) -> Digest8:
    """Exact `control_statement_digest(public_inputs)` from `spartan-whir@14d6da42`."""
    tr = DuplexChallenger()
    tr.observe(len(STATEMENT_DIGEST_DOMAIN))
    for b in STATEMENT_DIGEST_DOMAIN:
        tr.observe(b)
    tr.observe(len(public_inputs))
    tr.observe_slice(public_inputs)
    return tr.finalize()
