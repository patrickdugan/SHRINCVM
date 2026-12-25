"""Exact SatsHedgeZero inverse BTC/USD hedge payoff, CET compression, and margin engine.

Faithful Python stdlib recreation of SatsHedgeZero's `crates/shz-margin` (`lib.rs`,
`payoff.rs`, `liquidation_auction.rs`), preserving bit-for-bit integer rounding
(`round_half_even`), zero-fee invariants, covered 1x synthetic-USD short non-liquidation,
adaptive dyadic binary-prefix CET compression, dust/fee-reserve L1 clamping, exact
rational breakpoint max-loss margin, and partial-liquidation Dutch auction tranches.

Zero external dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Sequence

SATS_PER_BTC = 100_000_000
BPS_DENOMINATOR = 10_000
DEFAULT_CPFP_ANCHOR_SATS = 330
DEFAULT_DUST_LIMIT_SATS = 546
MAX_MONEY_SATS = 21_000_000 * SATS_PER_BTC
MAX_PRICE_USD = 1 << 40
MAX_QTY_USD = 1 << 40
MAX_SATS_BOUND = 1 << 53
LINEAR_TO_MICRO_USD = 100


class MarginError(ValueError):
    """Raised when contract parameters, zero-fee rules, or collateral invariants fail."""


def div_ceil(num: int, den: int) -> int:
    if den <= 0:
        raise MarginError("division by non-positive denominator")
    return (num + den - 1) // den


def round_div_nearest_even(num: int, den: int) -> int:
    """Exact unsigned round-half-to-even matching `shz_margin::round_div_nearest_u128`."""
    if num < 0 or den <= 0:
        raise MarginError("round_div_nearest_even requires num >= 0 and den > 0")
    q, r = divmod(num, den)
    twice_r = r * 2
    if twice_r > den or (twice_r == den and (q & 1) == 1):
        return q + 1
    return q


@dataclass(frozen=True)
class CollateralAsset:
    """Collateral asset backing the LN-DLC funding UTXO (`VanillaBtc` active in v0)."""

    kind: str = "vanilla_btc"  # "vanilla_btc", "taproot_asset", "rgb"
    asset_id: bytes | None = None
    group_key: bytes | None = None
    script_version: int = 0

    @classmethod
    def vanilla_btc(cls) -> "CollateralAsset":
        return cls(kind="vanilla_btc")

    @classmethod
    def taproot_asset(
        cls,
        asset_id: bytes,
        group_key: bytes | None = None,
        script_version: int = 0,
    ) -> "CollateralAsset":
        if len(asset_id) != 32:
            raise MarginError("asset_id must be 32 bytes")
        if group_key is not None and len(group_key) != 32:
            raise MarginError("group_key must be 32 bytes")
        return cls(
            kind="taproot_asset",
            asset_id=asset_id,
            group_key=group_key,
            script_version=script_version,
        )

    @classmethod
    def rgb(cls, contract_id: bytes) -> "CollateralAsset":
        if len(contract_id) != 32:
            raise MarginError("contract_id must be 32 bytes")
        return cls(kind="rgb", asset_id=contract_id)

    def is_v0_supported(self) -> bool:
        return self.kind == "vanilla_btc"

    def validate_v0_funding(self) -> None:
        if self.kind == "vanilla_btc":
            return
        if self.kind == "taproot_asset":
            raise MarginError("TAP_ASSET_DISABLED_IN_V0")
        if self.kind == "rgb":
            raise MarginError("RGB_ASSET_DISABLED_IN_V0")
        raise MarginError(f"UNKNOWN_COLLATERAL_KIND:{self.kind}")

    def tap_commitment_leaf_hash(self, amount_units: int) -> bytes | None:
        """Domain-separated Taproot Asset commitment leaf hash (`None` for VanillaBtc / RGB)."""
        if self.kind != "taproot_asset":
            return None
        assert self.asset_id is not None
        h = hashlib.sha256()
        h.update(b"SatsHedgeZero/TapAssetCommitment/v0")
        h.update(bytes([self.script_version & 0xFF]))
        h.update(self.asset_id)
        if self.group_key is not None:
            h.update(b"\x01")
            h.update(self.group_key)
        else:
            h.update(b"\x00")
        h.update(struct.pack("<Q", amount_units))
        return h.digest()


@dataclass(frozen=True)
class ZeroFeePolicy:
    """Strict 0-fee protocol policy matching `shz_margin::ZeroFeePolicy`."""

    maker_fee_bps: int = 0
    taker_fee_bps: int = 0
    settlement_fee_bps: int = 0

    def validate(self) -> None:
        if self.maker_fee_bps != 0 or self.taker_fee_bps != 0 or self.settlement_fee_bps != 0:
            raise MarginError(
                f"NON_ZERO_FEE_FORBIDDEN:maker={self.maker_fee_bps},"
                f"taker={self.taker_fee_bps},settlement={self.settlement_fee_bps}"
            )


ZERO_FEE_POLICY = ZeroFeePolicy(0, 0, 0)


@dataclass(frozen=True)
class PayoutSplit:
    """Exact satoshi conservation split at a given settlement price."""

    long_sats: int
    short_sats: int
    protocol_fee_sats: int = 0

    @property
    def total_sats(self) -> int:
        return self.long_sats + self.short_sats + self.protocol_fee_sats

    def to_dict(self) -> dict[str, int]:
        return {
            "long_sats": self.long_sats,
            "short_sats": self.short_sats,
            "protocol_fee_sats": self.protocol_fee_sats,
            "total_sats": self.total_sats,
        }


@dataclass(frozen=True)
class OnChainPayoutOutputs:
    """On-chain CET/close outputs after L1 miner fee reserve and dust clamping."""

    long_output_sats: int
    short_output_sats: int
    miner_fee_sats: int
    dust_absorbed_sats: int
    long_clamped_to_zero: bool
    short_clamped_to_zero: bool

    @property
    def total_input_sats(self) -> int:
        return self.long_output_sats + self.short_output_sats + self.miner_fee_sats

    def to_dict(self) -> dict[str, Any]:
        return {
            "long_output_sats": self.long_output_sats,
            "short_output_sats": self.short_output_sats,
            "miner_fee_sats": self.miner_fee_sats,
            "dust_absorbed_sats": self.dust_absorbed_sats,
            "long_clamped_to_zero": self.long_clamped_to_zero,
            "short_clamped_to_zero": self.short_clamped_to_zero,
            "total_input_sats": self.total_input_sats,
        }


@dataclass(frozen=True)
class InverseContractSpec:
    """Inverse-quoted BTC/USD contract specification (SatsHedgeZero synthetic-USD / perp).

    Notional is denominated in integer USD ($1 per contract); margin, PnL, and payouts
    settle strictly in satoshis (`VanillaBtc` in v0) with zero protocol fee.
    """

    usd_notional: int
    entry_price_usd: int
    long_margin_sats: int
    short_margin_sats: int
    collateral: CollateralAsset = CollateralAsset.vanilla_btc()
    fee_policy: ZeroFeePolicy = ZERO_FEE_POLICY

    @staticmethod
    def margin_for_leverage_bps(
        usd_notional: int,
        entry_price_usd: int,
        leverage_bps: int,
    ) -> int:
        if usd_notional <= 0:
            raise MarginError("usd_notional must be > 0")
        if entry_price_usd <= 0:
            raise MarginError("entry_price_usd must be > 0")
        if leverage_bps <= 0:
            raise MarginError("leverage_bps must be > 0")
        num = usd_notional * SATS_PER_BTC * BPS_DENOMINATOR
        den = entry_price_usd * leverage_bps
        return div_ceil(num, den)

    @classmethod
    def from_leverages_v0(
        cls,
        usd_notional: int,
        entry_price_usd: int,
        long_leverage_bps: int,
        short_leverage_bps: int,
    ) -> "InverseContractSpec":
        long_margin_sats = cls.margin_for_leverage_bps(usd_notional, entry_price_usd, long_leverage_bps)
        short_margin_sats = cls.margin_for_leverage_bps(usd_notional, entry_price_usd, short_leverage_bps)
        spec = cls(
            usd_notional=usd_notional,
            entry_price_usd=entry_price_usd,
            long_margin_sats=long_margin_sats,
            short_margin_sats=short_margin_sats,
            collateral=CollateralAsset.vanilla_btc(),
            fee_policy=ZERO_FEE_POLICY,
        )
        spec.validate_v0()
        return spec

    def validate_v0(self) -> None:
        self.fee_policy.validate()
        self.collateral.validate_v0_funding()
        if self.usd_notional <= 0:
            raise MarginError("usd_notional must be > 0")
        if self.entry_price_usd <= 0:
            raise MarginError("entry_price_usd must be > 0")
        if self.long_margin_sats <= 0 or self.short_margin_sats <= 0:
            raise MarginError("long_margin_sats and short_margin_sats must be > 0")
        if self.total_collateral_sats > MAX_MONEY_SATS:
            raise MarginError("total collateral exceeds MAX_MONEY_SATS")

    @property
    def total_collateral_sats(self) -> int:
        return self.long_margin_sats + self.short_margin_sats

    def is_covered_synthetic_usd_short(self) -> bool:
        """True iff Short posted >= 1.0x BTC notional (synthetic-USD SatsHedge, zero upside liq)."""
        return self.short_margin_sats * self.entry_price_usd >= self.usd_notional * SATS_PER_BTC

    def unclamped_long_pnl_sats(self, settlement_price_usd: int) -> int:
        """Exact `round_half_even(Q_usd * 1e8 * (P_T - P_0) / (P_0 * P_T))` matching `shz-margin`."""
        if settlement_price_usd <= 0:
            return -self.total_collateral_sats
        q_sats = self.usd_notional * SATS_PER_BTC
        p0 = self.entry_price_usd
        pt = settlement_price_usd
        den = p0 * pt
        if pt >= p0:
            return round_div_nearest_even(q_sats * (pt - p0), den)
        return -round_div_nearest_even(q_sats * (p0 - pt), den)

    def payout_at_price(self, settlement_price_usd: int) -> PayoutSplit:
        """Exact clamped inverse DLC payout preserving `long_sats + short_sats == total_collateral_sats`."""
        total = self.total_collateral_sats
        if settlement_price_usd <= 0:
            return PayoutSplit(long_sats=0, short_sats=total, protocol_fee_sats=0)
        raw_long = self.long_margin_sats + self.unclamped_long_pnl_sats(settlement_price_usd)
        long_sats = max(0, min(total, raw_long))
        short_sats = total - long_sats
        return PayoutSplit(long_sats=long_sats, short_sats=short_sats, protocol_fee_sats=0)

    def long_liquidation_price_usd(self) -> int:
        """Highest integer USD price where Long margin reaches 0: `floor(P0*Q*1e8 / (Q*1e8 + M_long*P0))`."""
        q_sats = self.usd_notional * SATS_PER_BTC
        p0 = self.entry_price_usd
        return (p0 * q_sats) // (q_sats + self.long_margin_sats * p0)

    def short_liquidation_price_usd(self) -> int | None:
        """Lowest integer USD price where Short margin reaches 0 (`None` for 1x covered synthetic-USD)."""
        if self.is_covered_synthetic_usd_short():
            return None
        q_sats = self.usd_notional * SATS_PER_BTC
        p0 = self.entry_price_usd
        return div_ceil(p0 * q_sats, q_sats - self.short_margin_sats * p0)

    def short_usd_value_at_price(self, settlement_price_usd: int) -> float:
        """Realized USD value of the Short synthetic-dollar hedge at `settlement_price_usd`."""
        split = self.payout_at_price(settlement_price_usd)
        return (split.short_sats * settlement_price_usd) / SATS_PER_BTC

    def to_dict(self) -> dict[str, Any]:
        return {
            "usd_notional": self.usd_notional,
            "entry_price_usd": self.entry_price_usd,
            "long_margin_sats": self.long_margin_sats,
            "short_margin_sats": self.short_margin_sats,
            "total_collateral_sats": self.total_collateral_sats,
            "is_covered_synthetic_usd_short": self.is_covered_synthetic_usd_short(),
            "long_liquidation_price_usd": self.long_liquidation_price_usd(),
            "short_liquidation_price_usd": self.short_liquidation_price_usd(),
            "collateral": self.collateral.kind,
            "protocol_fee_bps": 0,
        }


def apply_dust_and_fee_reserve(
    payout: PayoutSplit,
    *,
    fee_reserve_sats: int,
    dust_limit_sats: int = DEFAULT_DUST_LIMIT_SATS,
    reserve_funded_separately: bool = True,
) -> OnChainPayoutOutputs:
    """Convert an exact `PayoutSplit` into Bitcoin L1 outputs with fee reserve & dust clamping.

    When `reserve_funded_separately=True` (matching `shz-hdc` `funding_value = total + miner_fee_sats`),
    `fee_reserve_sats` is funded on top of collateral so neither party loses collateral on honest payouts.
    Any individual output strictly below `dust_limit_sats` is clamped to `0` (omitted from tx vout)
    and absorbed into the miner fee so Bitcoin Core standardness rejects zero dust outputs while
    preserving exact input == outputs + fee conservation.
    """
    if fee_reserve_sats < 0 or dust_limit_sats < 0:
        raise MarginError("fee_reserve_sats and dust_limit_sats must be >= 0")

    if reserve_funded_separately:
        long_out = payout.long_sats
        short_out = payout.short_sats
        miner_fee = fee_reserve_sats
    else:
        if fee_reserve_sats >= payout.total_sats:
            raise MarginError("fee_reserve_sats exceeds total collateral")
        half = fee_reserve_sats // 2
        other = fee_reserve_sats - half
        long_cut = min(payout.long_sats, half)
        short_cut = min(payout.short_sats, other)
        rem = fee_reserve_sats - long_cut - short_cut
        if rem > 0:
            extra_l = min(payout.long_sats - long_cut, rem)
            long_cut += extra_l
            rem -= extra_l
        if rem > 0:
            extra_s = min(payout.short_sats - short_cut, rem)
            short_cut += extra_s
            rem -= extra_s
        long_out = payout.long_sats - long_cut
        short_out = payout.short_sats - short_cut
        miner_fee = fee_reserve_sats

    dust_absorbed = 0
    long_clamped = False
    short_clamped = False
    if 0 < long_out < dust_limit_sats:
        dust_absorbed += long_out
        miner_fee += long_out
        long_out = 0
        long_clamped = True
    if 0 < short_out < dust_limit_sats:
        dust_absorbed += short_out
        miner_fee += short_out
        short_out = 0
        short_clamped = True

    if long_out == 0 and short_out == 0:
        raise MarginError("ALL_OUTPUTS_CLAMPED_TO_DUST")

    return OnChainPayoutOutputs(
        long_output_sats=long_out,
        short_output_sats=short_out,
        miner_fee_sats=miner_fee,
        dust_absorbed_sats=dust_absorbed,
        long_clamped_to_zero=long_clamped,
        short_clamped_to_zero=short_clamped,
    )


@dataclass(frozen=True)
class CompressedCetRange:
    """Single compressed CET interval identified by an MSB-first binary prefix of oracle price digits."""

    prefix_bits: tuple[int, ...]
    min_price_usd: int
    max_price_usd: int
    payout: PayoutSplit

    def matches_price(self, price_usd: int, num_bits: int) -> bool:
        clamped = min(price_usd, (1 << num_bits) - 1)
        return self.min_price_usd <= clamped <= self.max_price_usd

    @property
    def midpoint_price_usd(self) -> int:
        return (self.min_price_usd + self.max_price_usd) // 2

    def to_dict(self) -> dict[str, Any]:
        return {
            "prefix_bits": "".join(str(b) for b in self.prefix_bits),
            "prefix_len": len(self.prefix_bits),
            "min_price_usd": self.min_price_usd,
            "max_price_usd": self.max_price_usd,
            "payout": self.payout.to_dict(),
        }


def compress_cet_ranges(
    spec: InverseContractSpec,
    num_bits: int,
    max_payout_error_sats: int,
    *,
    max_cets: int | None = None,
) -> list[CompressedCetRange]:
    """Compress `[0, 2^num_bits - 1]` into an exact, disjoint, complete dyadic prefix CET schedule.

    Matches `shz_margin::compress_cet_ranges` identically (including root split and
    `ceil(spread / 2) <= max_payout_error_sats` midpoint stopping criterion).
    """
    if not (4 <= num_bits <= 30):
        raise MarginError(f"INVALID_BIT_WIDTH:{num_bits}")
    if max_payout_error_sats < 0:
        raise MarginError("max_payout_error_sats must be >= 0")

    out: list[CompressedCetRange] = []
    prefix: list[int] = []
    max_domain_price = (1 << num_bits) - 1
    total = spec.total_collateral_sats

    def _visit(lo: int, hi: int) -> None:
        low_split = spec.payout_at_price(lo)
        high_split = spec.payout_at_price(hi)
        spread = max(0, high_split.long_sats - low_split.long_sats)
        if prefix and (lo == hi or len(prefix) == num_bits or div_ceil(spread, 2) <= max_payout_error_sats):
            if max_cets is not None and len(out) >= max_cets:
                raise MarginError(f"CET_SCHEDULE_EXCEEDS_MAX:{max_cets}")
            rep_long = (low_split.long_sats + high_split.long_sats) // 2
            out.append(
                CompressedCetRange(
                    prefix_bits=tuple(prefix),
                    min_price_usd=lo,
                    max_price_usd=hi,
                    payout=PayoutSplit(
                        long_sats=rep_long,
                        short_sats=total - rep_long,
                        protocol_fee_sats=0,
                    ),
                )
            )
            return
        mid = lo + ((hi - lo) >> 1)
        prefix.append(0)
        _visit(lo, mid)
        prefix.pop()
        prefix.append(1)
        _visit(mid + 1, hi)
        prefix.pop()

    _visit(0, max_domain_price)
    return out


def decompose_price_bits(price_usd: int, num_bits: int) -> tuple[int, ...]:
    """Decompose `price_usd` (clamped to `2^num_bits - 1`) into `num_bits` MSB-first binary digits."""
    if not (1 <= num_bits <= 40):
        raise MarginError(f"INVALID_BIT_WIDTH:{num_bits}")
    clamped = max(0, min(price_usd, (1 << num_bits) - 1))
    return tuple((clamped >> shift) & 1 for shift in range(num_bits - 1, -1, -1))


def lookup_cet_for_price(
    cets: Sequence[CompressedCetRange],
    price_usd: int,
    num_bits: int,
) -> tuple[int, CompressedCetRange]:
    """Binary-search the unique compressed CET index & range matching `price_usd`."""
    clamped = max(0, min(price_usd, (1 << num_bits) - 1))
    lo, hi = 0, len(cets) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        cet = cets[mid]
        if clamped < cet.min_price_usd:
            hi = mid - 1
        elif clamped > cet.max_price_usd:
            lo = mid + 1
        else:
            return mid, cet
    raise MarginError(f"CET_NOT_FOUND_FOR_PRICE:{price_usd}")


# ---------------------------------------------------------------------------
# Exact Breakpoint Max-Loss Portfolio Engine (`shz-margin/src/payoff.rs`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PerpLot:
    side: str  # "long" or "short"
    qty_usd: int
    entry_usd: int
    margin_sats: int
    opp_margin_sats: int


def exact_portfolio_btc_pnl_sats(lots: Sequence[PerpLot], price_usd: int) -> int:
    """Exact floored rational BTC PnL (sats) across a portfolio of inverse perp lots."""
    if price_usd < 1:
        raise MarginError("price_usd must be >= 1")
    total = Fraction(0, 1)
    for lot in lots:
        if lot.side not in ("long", "short"):
            raise MarginError(f"BAD_SIDE:{lot.side}")
        sign = 1 if lot.side == "long" else -1
        unclamped = Fraction(sign * lot.qty_usd * SATS_PER_BTC * (price_usd - lot.entry_usd), lot.entry_usd * price_usd)
        if unclamped <= -lot.margin_sats:
            total -= lot.margin_sats
        elif unclamped >= lot.opp_margin_sats:
            total += lot.opp_margin_sats
        else:
            total += unclamped
    return total.numerator // total.denominator  # Python floor division matches exact floor!


def portfolio_max_loss_sats(lots: Sequence[PerpLot], p_min: int, p_max: int) -> tuple[int, int]:
    """Exact worst-case BTC loss (and lowest price achieving it) via exact breakpoints."""
    if not (1 <= p_min <= p_max < MAX_PRICE_USD):
        raise MarginError("invalid price domain")
    raw = [p_min, p_max]
    for lot in lots:
        if lot.qty_usd <= 0:
            continue
        raw.append(lot.entry_usd)
        m_long, m_short = (
            (lot.margin_sats, lot.opp_margin_sats)
            if lot.side == "long"
            else (lot.opp_margin_sats, lot.margin_sats)
        )
        spec = InverseContractSpec(lot.qty_usd, lot.entry_usd, max(1, m_long), max(1, m_short))
        raw.append(spec.long_liquidation_price_usd())
        s_liq = spec.short_liquidation_price_usd()
        if s_liq is not None:
            raw.append(s_liq)

    pts = sorted(
        {
            p
            for c in raw
            for p in (max(0, c - 1), c, c + 1, c + 2)
            if p_min <= p <= p_max
        }
    )
    worst = 0
    at = p_min
    for p in pts:
        v = exact_portfolio_btc_pnl_sats(lots, p)
        if v < worst:
            worst = v
            at = p
    return abs(worst), at


# ---------------------------------------------------------------------------
# Partial-Liquidation Dutch Auction (`shz-margin/src/liquidation_auction.rs`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PartialLiquidationPlan:
    healthy: bool
    current_margin_bps: int
    maintenance_margin_bps: int
    target_restore_margin_bps: int
    total_notional_usd: int
    tranche_notional_usd: int
    remaining_notional_usd: int
    auction_discount_bps: int
    auction_fill_price_usd: int
    auction_penalty_sats: int
    post_tranche_equity_sats: int
    post_tranche_margin_bps: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "current_margin_bps": self.current_margin_bps,
            "maintenance_margin_bps": self.maintenance_margin_bps,
            "target_restore_margin_bps": self.target_restore_margin_bps,
            "total_notional_usd": self.total_notional_usd,
            "tranche_notional_usd": self.tranche_notional_usd,
            "remaining_notional_usd": self.remaining_notional_usd,
            "auction_discount_bps": self.auction_discount_bps,
            "auction_fill_price_usd": self.auction_fill_price_usd,
            "auction_penalty_sats": self.auction_penalty_sats,
            "post_tranche_equity_sats": self.post_tranche_equity_sats,
            "post_tranche_margin_bps": self.post_tranche_margin_bps,
        }


def compute_partial_liquidation_tranche(
    *,
    is_long: bool,
    total_notional_usd: int,
    equity_sats: int,
    mark_price_usd: int,
    maintenance_margin_bps: int,
    target_restore_margin_bps: int,
    auction_elapsed_ms: int,
    auction_duration_ms: int,
    max_discount_bps: int,
) -> PartialLiquidationPlan:
    """Faithful port of `shz_margin::liquidation_auction::compute_partial_liquidation_tranche`."""
    if total_notional_usd <= 0 or mark_price_usd <= 0:
        raise MarginError("notional and mark_price must be > 0")
    if maintenance_margin_bps <= 0 or target_restore_margin_bps <= maintenance_margin_bps:
        raise MarginError("require 0 < maintenance_margin_bps < target_restore_margin_bps")
    if max_discount_bps >= maintenance_margin_bps:
        raise MarginError("max_discount_bps must be < maintenance_margin_bps")

    pos_value_sats = div_ceil(total_notional_usd * SATS_PER_BTC, mark_price_usd)
    current_margin_bps = (equity_sats * BPS_DENOMINATOR) // max(1, pos_value_sats)
    if current_margin_bps >= maintenance_margin_bps:
        return PartialLiquidationPlan(
            healthy=True,
            current_margin_bps=current_margin_bps,
            maintenance_margin_bps=maintenance_margin_bps,
            target_restore_margin_bps=target_restore_margin_bps,
            total_notional_usd=total_notional_usd,
            tranche_notional_usd=0,
            remaining_notional_usd=total_notional_usd,
            auction_discount_bps=0,
            auction_fill_price_usd=mark_price_usd,
            auction_penalty_sats=0,
            post_tranche_equity_sats=equity_sats,
            post_tranche_margin_bps=current_margin_bps,
        )

    dur = max(1, auction_duration_ms)
    clamped_ms = min(max(0, auction_elapsed_ms), dur)
    discount_bps = (max_discount_bps * clamped_ms) // dur

    if is_long:
        fill_price_usd = max(1, (mark_price_usd * (BPS_DENOMINATOR - discount_bps)) // BPS_DENOMINATOR)
    else:
        fill_price_usd = div_ceil(mark_price_usd * (BPS_DENOMINATOR + discount_bps), BPS_DENOMINATOR)

    denom_bps = max(1, target_restore_margin_bps - discount_bps)
    required_sats_at_full = div_ceil(pos_value_sats * target_restore_margin_bps, BPS_DENOMINATOR)
    deficit_sats = max(0, required_sats_at_full - equity_sats)
    tranche_sats = div_ceil(deficit_sats * BPS_DENOMINATOR, denom_bps)
    tranche_usd = max(1, min(total_notional_usd, div_ceil(tranche_sats * mark_price_usd, SATS_PER_BTC)))

    remaining_usd = total_notional_usd - tranche_usd
    closed_sats = div_ceil(tranche_usd * SATS_PER_BTC, mark_price_usd)
    penalty_sats = div_ceil(closed_sats * discount_bps, BPS_DENOMINATOR)
    post_equity = max(0, equity_sats - penalty_sats)

    if remaining_usd == 0:
        post_margin_bps = BPS_DENOMINATOR
    else:
        rem_sats = div_ceil(remaining_usd * SATS_PER_BTC, mark_price_usd)
        post_margin_bps = (post_equity * BPS_DENOMINATOR) // max(1, rem_sats)

    return PartialLiquidationPlan(
        healthy=False,
        current_margin_bps=current_margin_bps,
        maintenance_margin_bps=maintenance_margin_bps,
        target_restore_margin_bps=target_restore_margin_bps,
        total_notional_usd=total_notional_usd,
        tranche_notional_usd=tranche_usd,
        remaining_notional_usd=remaining_usd,
        auction_discount_bps=discount_bps,
        auction_fill_price_usd=fill_price_usd,
        auction_penalty_sats=penalty_sats,
        post_tranche_equity_sats=post_equity,
        post_tranche_margin_bps=post_margin_bps,
    )
