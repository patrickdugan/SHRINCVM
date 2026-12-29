"""Durable Store-then-Sign WAL, per-UTXO/contract scoping, and authenticated n-site redundancy.

Implements:
- `ContractScope`: binds every stateful FXMSS subtree to `(network, funding_txid, funding_vout, contract_id)`
  preventing cross-contract / cross-UTXO leaf reuse (SHRINCVM-06 Work Order #1).
- `DurableStateWAL`: real filesystem `fsync`'d Write-Ahead Log + exclusive `O_CREAT|O_EXCL` lockfile
  enforcing strict non-concurrent Store-then-Sign ordering (`SHRINCS.md`), hash-chained monotonic
  checkpoints, crash-stranded leaf isolation with automatic escalation to asymmetric crash-reserve
  leaves (avoiding 5,777 B stateless fallback on single-leaf crashes), and exact-message idempotent
  release caching.
- `AuthenticatedReplicaSite` & `RedundantStateQuorum`: implements `SHRINCS/docs/state.md`
  authenticated `n`-site redundancy with HMAC-SHA256 envelopes so up to `n - 1` compromised or
  rolled-back remote/local media cannot induce reuse or unauthorized counter inflation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .merkle_offload import COUNTER_EXHAUSTED
from .profiles import FxmssProfile


class StorageError(ValueError):
    """Raised when durable state invariants, locks, scopes, or quorum checks fail."""


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256_domain(domain: str, obj: Any) -> str:
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _canonical_json(obj)).hexdigest()


@dataclass(frozen=True)
class ContractScope:
    """Explicit UTXO / BitVM contract binding preventing cross-contract leaf reuse."""

    network: str
    funding_txid: str
    funding_vout: int
    contract_id: str
    component_policy: str = "stateful_only"  # "stateful_only" on hot BitVM paths, or "stateful_or_stateless"

    def __post_init__(self) -> None:
        if self.network not in ("mainnet", "testnet", "signet", "regtest"):
            raise StorageError(f"BAD_NETWORK:{self.network}")
        if len(self.funding_txid) != 64 or any(c not in "0123456789abcdef" for c in self.funding_txid):
            raise StorageError("BAD_FUNDING_TXID")
        if type(self.funding_vout) is not int or not (0 <= self.funding_vout < (1 << 32)):
            raise StorageError("BAD_FUNDING_VOUT")
        if not self.contract_id or len(self.contract_id) > 128:
            raise StorageError("BAD_CONTRACT_ID")
        if self.component_policy not in ("stateful_only", "stateful_or_stateless"):
            raise StorageError("BAD_COMPONENT_POLICY")

    @property
    def scope_digest(self) -> str:
        return _sha256_domain(
            "SHRINCS/SCOPE/v1",
            {
                "network": self.network,
                "funding_txid": self.funding_txid,
                "funding_vout": self.funding_vout,
                "contract_id": self.contract_id,
                "component_policy": self.component_policy,
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "network": self.network,
            "funding_txid": self.funding_txid,
            "funding_vout": self.funding_vout,
            "contract_id": self.contract_id,
            "component_policy": self.component_policy,
        }


@dataclass(frozen=True)
class WalCheckpoint:
    """Monotonic hash-chained checkpoint held by an external anchor (TPM / secure element / HSM)."""

    sequence: int
    digest: str
    highest_reserved_slot: int  # -1 if none reserved yet
    exhausted: bool


@dataclass(frozen=True)
class SigningLease:
    """Single-use permission token emitted ONLY AFTER durable Store-then-Sign persistence."""

    key_id: str
    scope_digest: str
    slot: int  # >= 0 for stateful FXMSS slot, -1 for stateless fallback
    tier: str  # "primary", "reserve", or "stateless"
    binding_digest: str
    checkpoint: WalCheckpoint
    reused_cached_signature: bytes | None = None


class ExclusiveFileLock:
    """Cross-platform (Windows + POSIX) atomic lockfile preventing concurrent signing."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fd: int | None = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(self._fd, f"pid={os.getpid()}\n".encode("ascii"))
            os.fsync(self._fd)
        except FileExistsError as exc:
            raise StorageError("CONCURRENT_SIGNER_LOCK_HELD") from exc

    def release(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None
            try:
                self.lock_path.unlink()
            except FileNotFoundError:
                pass

    def __enter__(self) -> "ExclusiveFileLock":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


class DurableStateWAL:
    """Fsync-backed Write-Ahead Log enforcing Store-then-Sign & asymmetric reserve escalation.

    NOTE ON TRUST BOUNDARY (per `SHRINCS/docs/state.md` & `SECURITY_ASSUMPTIONS.md`):
    A local filesystem WAL protects against process crashes, power loss during write,
    concurrent signer races, and accidental reuse within one host, but CANNOT alone detect
    whole-disk VM/snapshot rollback without an external monotonic `WalCheckpoint` anchor
    (e.g., TPM NV counter, secure element, or `RedundantStateQuorum`).
    """

    def __init__(
        self,
        wal_dir: Path,
        key_id: str,
        profile: FxmssProfile,
        scope: ContractScope,
        *,
        trusted_checkpoint: WalCheckpoint | None = None,
    ) -> None:
        if (
            type(key_id) is not str
            or not key_id
            or len(key_id) > 128
            or "/" in key_id
            or "\\" in key_id
            or ".." in key_id
            or ":" in key_id
            or "\x00" in key_id
            or not all(c.isalnum() or c in "._-" for c in key_id)
            or key_id.startswith(".")
        ):
            raise StorageError(f"UNSAFE_WAL_KEY_ID:{key_id!r}")
        self.wal_dir = Path(wal_dir)
        self.wal_dir.mkdir(parents=True, exist_ok=True)
        resolved_dir = self.wal_dir.resolve()
        self.wal_path = self.wal_dir / f"{key_id[:24]}.wal.jsonl"
        self.lock_path = self.wal_dir / f"{key_id[:24]}.lock"
        if self.wal_path.resolve().parent != resolved_dir or self.lock_path.resolve().parent != resolved_dir:
            raise StorageError(f"WAL_PATH_ESCAPE:{key_id!r}")
        self.key_id = key_id
        self.profile = profile
        self.scope = scope
        self._genesis = _sha256_domain(
            "SHRINCS/WAL-GENESIS/v1",
            {
                "key_id": key_id,
                "profile": profile.name,
                "total_leaves": profile.total_leaves,
                "scope_digest": scope.scope_digest,
            },
        )
        self.records: list[dict[str, Any]] = []
        self._slots: dict[int, dict[str, Any]] = {}  # slot -> {binding, status, tier, sig_hex, sig_sha256}
        self._by_binding: dict[str, int] = {}         # binding -> slot (for idempotent retry!)
        self._exhausted: bool = False
        self._stateless_calls: int = 0
        self._load_and_verify(trusted_checkpoint)

    @property
    def checkpoint(self) -> WalCheckpoint:
        highest = max(self._slots.keys()) if self._slots else -1
        dig = self.records[-1]["digest"] if self.records else self._genesis
        return WalCheckpoint(
            sequence=len(self.records),
            digest=dig,
            highest_reserved_slot=highest,
            exhausted=self._exhausted,
        )

    @property
    def next_free_slot(self) -> int | None:
        if self._exhausted:
            return None
        for slot in range(self.profile.total_leaves):
            if slot not in self._slots:
                return slot
        return None

    @property
    def stranded_slots(self) -> list[int]:
        """Slots reserved (burned) whose signing attempt crashed before releasing a signature."""
        return sorted(s for s, st in self._slots.items() if st["status"] == "reserved")

    @property
    def released_slots(self) -> list[int]:
        return sorted(s for s, st in self._slots.items() if st["status"] == "released")

    def _binding(self, message: bytes, ctx: bytes, scope: ContractScope) -> str:
        if scope.scope_digest != self.scope.scope_digest:
            raise StorageError("CROSS_CONTRACT_SCOPE_VIOLATION")
        return _sha256_domain(
            "SHRINCS/WAL-BINDING/v1",
            {
                "key_id": self.key_id,
                "scope_digest": scope.scope_digest,
                "ctx_hex": ctx.hex(),
                "message_sha256": hashlib.sha256(message).hexdigest(),
            },
        )

    def _load_and_verify(self, trusted_checkpoint: WalCheckpoint | None) -> None:
        prev = self._genesis
        checkpoint_seen = (
            trusted_checkpoint is None
            or (trusted_checkpoint.sequence == 0 and trusted_checkpoint.digest == self._genesis)
        )
        if self.wal_path.exists():
            raw_lines = self.wal_path.read_text(encoding="ascii").splitlines()
            for idx, line in enumerate(raw_lines):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise StorageError(f"WAL_CORRUPT_JSON_LINE:{idx + 1}") from exc
                seq = rec.get("sequence")
                if seq != len(self.records) + 1:
                    raise StorageError("WAL_SEQUENCE_GAP")
                body = {k: v for k, v in rec.items() if k != "digest"}
                expected_dig = _sha256_domain("SHRINCS/WAL-EVENT/v1", {"previous": prev, "body": body})
                if rec.get("digest") != expected_dig:
                    raise StorageError("WAL_HASH_CHAIN_BROKEN")
                self._apply_verified_record(rec)
                prev = expected_dig
                if trusted_checkpoint is not None and seq == trusted_checkpoint.sequence:
                    checkpoint_seen = (
                        rec["digest"] == trusted_checkpoint.digest
                        and self.checkpoint.highest_reserved_slot == trusted_checkpoint.highest_reserved_slot
                        and self._exhausted == trusted_checkpoint.exhausted
                    )

        if trusted_checkpoint is not None:
            if len(self.records) < trusted_checkpoint.sequence:
                raise StorageError("ROLLBACK_BEHIND_TRUSTED_CHECKPOINT")
            if not checkpoint_seen:
                raise StorageError("CHECKPOINT_FORK_DETECTED")

    def _apply_verified_record(self, rec: dict[str, Any]) -> None:
        action = rec["action"]
        slot = rec["slot"]
        binding = rec["binding"]
        if action == "reserve":
            if slot in self._slots or not (0 <= slot < self.profile.total_leaves):
                raise StorageError("WAL_DUPLICATE_OR_BAD_SLOT_RESERVE")
            self._slots[slot] = {
                "binding": binding,
                "status": "reserved",
                "tier": rec["tier"],
                "sig_hex": "",
                "sig_sha256": "",
            }
            if binding not in self._by_binding:
                self._by_binding[binding] = slot
            if len(self._slots) >= self.profile.total_leaves or slot == self.profile.total_leaves - 1:
                if len(self._slots) >= self.profile.total_leaves:
                    self._exhausted = True
        elif action == "release":
            st = self._slots.get(slot)
            if st is None or st["status"] != "reserved" or st["binding"] != binding:
                raise StorageError("WAL_INVALID_RELEASE")
            st["status"] = "released"
            st["sig_hex"] = rec["sig_hex"]
            st["sig_sha256"] = rec["sig_sha256"]
            # Always point binding cache at the released slot so subsequent retries after a
            # crash-stranded slot hit the idempotent cache instead of burning a fresh leaf.
            self._by_binding[binding] = slot
        elif action == "exhaust":
            self._exhausted = True
        elif action == "stateless_reserve":
            self._exhausted = True
            self._stateless_calls += 1
        else:
            raise StorageError(f"WAL_UNKNOWN_ACTION:{action}")
        self.records.append(rec)

    def _append_durable(self, body: dict[str, Any]) -> dict[str, Any]:
        prev = self.records[-1]["digest"] if self.records else self._genesis
        full_body = {"sequence": len(self.records) + 1, **body}
        dig = _sha256_domain("SHRINCS/WAL-EVENT/v1", {"previous": prev, "body": full_body})
        rec = {**full_body, "digest": dig}
        line = _canonical_json(rec) + b"\n"
        fd = os.open(str(self.wal_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._apply_verified_record(rec)
        return rec

    def mark_exhausted_durable(self, reason: str = "manual_or_restore") -> WalCheckpoint:
        """Permanently disable stateful signing for this keypair (e.g., on uncertainty or restore)."""
        with ExclusiveFileLock(self.lock_path):
            if not self._exhausted:
                self._append_durable(
                    {
                        "action": "exhaust",
                        "slot": -1,
                        "tier": "stateless",
                        "binding": _sha256_domain("SHRINCS/EXHAUST/v1", {"reason": reason}),
                        "sig_hex": "",
                        "sig_sha256": "",
                    }
                )
            return self.checkpoint

    def reserve_for_sign(
        self,
        message: bytes,
        ctx: bytes,
        scope: ContractScope,
        *,
        allow_stateless_fallback: bool = False,
        prefer_reserve_tier: bool = False,
    ) -> SigningLease:
        """Store-then-Sign step 1: durably burn a fresh leaf BEFORE secret signing runs.

        - If `(message, ctx, scope)` already has a `released` signature, returns it idempotently
          with ZERO new leaf consumption.
        - If a previous attempt crashed after `reserve` on this exact message, that leaf remains
          permanently STRANDED (never reused!) and a fresh leaf (escalating into the asymmetric
          `reserve` subtree once `primary` leaves are consumed) is burned instead!
        - If all stateful leaves are exhausted: refuses when `scope.component_policy == "stateful_only"`
          or `allow_stateless_fallback=False`, otherwise durably logs a stateless fallback reservation.
        """
        binding = self._binding(message, ctx, scope)
        with ExclusiveFileLock(self.lock_path):
            # 1. Idempotent exact-message retry check ONLY if previously RELEASED!
            prev_slot = self._by_binding.get(binding)
            if prev_slot is not None:
                st = self._slots[prev_slot]
                if st["status"] == "released" and st["binding"] == binding:
                    return SigningLease(
                        key_id=self.key_id,
                        scope_digest=scope.scope_digest,
                        slot=prev_slot,
                        tier=st["tier"],
                        binding_digest=binding,
                        checkpoint=self.checkpoint,
                        reused_cached_signature=bytes.fromhex(st["sig_hex"]),
                    )
                # Otherwise prev_slot is STRANDED (crashed after burn): NEVER reuse prev_slot!

            # 2. Allocate next unused stateful leaf (primary first unless reserve requested)
            chosen_slot: int | None = None
            if not self._exhausted:
                candidates = list(range(self.profile.total_leaves))
                if prefer_reserve_tier:
                    candidates = [
                        lf.slot for lf in self.profile.leaves if lf.tier == "reserve"
                    ] + [lf.slot for lf in self.profile.leaves if lf.tier == "primary"]
                for s in candidates:
                    if s not in self._slots:
                        chosen_slot = s
                        break

            if chosen_slot is not None:
                leaf = self.profile.leaves[chosen_slot]
                self._append_durable(
                    {
                        "action": "reserve",
                        "slot": chosen_slot,
                        "tier": leaf.tier,
                        "binding": binding,
                        "sig_hex": "",
                        "sig_sha256": "",
                    }
                )
                return SigningLease(
                    key_id=self.key_id,
                    scope_digest=scope.scope_digest,
                    slot=chosen_slot,
                    tier=leaf.tier,
                    binding_digest=binding,
                    checkpoint=self.checkpoint,
                )

            # 3. All stateful leaves exhausted -> enforce component_policy!
            if scope.component_policy == "stateful_only" or not allow_stateless_fallback:
                raise StorageError("STATEFUL_LEAVES_EXHAUSTED_AND_STATELESS_FORBIDDEN")

            self._append_durable(
                {
                    "action": "stateless_reserve",
                    "slot": -1,
                    "tier": "stateless",
                    "binding": binding,
                    "sig_hex": "",
                    "sig_sha256": "",
                }
            )
            return SigningLease(
                key_id=self.key_id,
                scope_digest=scope.scope_digest,
                slot=-1,
                tier="stateless",
                binding_digest=binding,
                checkpoint=self.checkpoint,
            )

    def commit_release(self, lease: SigningLease, signature: bytes) -> WalCheckpoint:
        """Store-then-Sign step 2: record exact released signature bytes for idempotent replay."""
        if not signature:
            raise StorageError("EMPTY_SIGNATURE")
        if lease.key_id != self.key_id or lease.scope_digest != self.scope.scope_digest:
            raise StorageError("LEASE_SCOPE_MISMATCH")
        if lease.slot < 0:
            return self.checkpoint
        with ExclusiveFileLock(self.lock_path):
            st = self._slots.get(lease.slot)
            if st is None or st["binding"] != lease.binding_digest:
                raise StorageError("RELEASE_WITHOUT_MATCHING_RESERVE")
            sig_sha = hashlib.sha256(signature).hexdigest()
            if st["status"] == "released":
                if st["sig_sha256"] != sig_sha:
                    raise StorageError("CONFLICTING_RELEASE_SIGNATURE")
                return self.checkpoint
            self._append_durable(
                {
                    "action": "release",
                    "slot": lease.slot,
                    "tier": lease.tier,
                    "binding": lease.binding_digest,
                    "sig_hex": signature.hex(),
                    "sig_sha256": sig_sha,
                }
            )
            return self.checkpoint


# ---------------------------------------------------------------------------
# Authenticated n-Site Redundancy (`SHRINCS/docs/state.md`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuthenticatedCounterEnvelope:
    """HMAC-authenticated counter record protecting remote/host storage against DoS or forgery."""

    key_id: str
    counter: int  # 0..254 active, 255 = COUNTER_EXHAUSTED
    epoch: int
    mac_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "counter": self.counter,
            "epoch": self.epoch,
            "mac_hex": self.mac_hex,
        }


class AuthenticatedReplicaSite:
    """One storage site (e.g., hardware NV, local SSD, encrypted cloud) storing authenticated counters."""

    def __init__(self, site_id: str, *, durable_hardware: bool = False) -> None:
        self.site_id = site_id
        self.durable_hardware = durable_hardware
        self._store: dict[str, AuthenticatedCounterEnvelope] = {}
        self.available: bool = True

    def write(self, env: AuthenticatedCounterEnvelope) -> None:
        if not self.available:
            raise StorageError(f"REPLICA_UNAVAILABLE:{self.site_id}")
        self._store[env.key_id] = env

    def read(self, key_id: str) -> AuthenticatedCounterEnvelope | None:
        if not self.available:
            return None
        return self._store.get(key_id)

    def inject_rollback(self, key_id: str, old_env: AuthenticatedCounterEnvelope) -> None:
        """Test helper: simulates an attacker or disk snapshot rolling back this single replica."""
        self._store[key_id] = old_env

    def inject_tampered_counter(self, key_id: str, forged_counter: int) -> None:
        """Test helper: simulates remote attacker inflating counter without MAC key (DoS attempt)."""
        cur = self._store.get(key_id)
        epoch = cur.epoch + 1 if cur else 1
        self._store[key_id] = AuthenticatedCounterEnvelope(
            key_id=key_id, counter=forged_counter, epoch=epoch, mac_hex="00" * 32
        )


class RedundantStateQuorum:
    """n-site authenticated redundancy implementing `SHRINCS/docs/state.md`.

    Properties:
    - Signs every state update with signer's `auth_key` (HMAC-SHA256).
    - Commits updated envelope to ALL `n` sites BEFORE signing (`Store-then-Sign`).
    - On read: verifies MAC on every site; ignores forged/unauthenticated tampered records
      (preventing remote counter-inflation DoS!); prioritizes `COUNTER_EXHAUSTED` over all
      numeric counters; resolves genuine rollback disagreements by taking the HIGHEST
      authentic counter (or failing closed to stateless if `strict_agreement=True`).
    """

    def __init__(
        self,
        auth_key32: bytes,
        sites: list[AuthenticatedReplicaSite],
        *,
        strict_agreement: bool = False,
    ) -> None:
        if len(auth_key32) != 32:
            raise StorageError("AUTH_KEY_MUST_BE_32B")
        if not sites:
            raise StorageError("NEED_AT_LEAST_ONE_SITE")
        self._auth_key = auth_key32
        self.sites = list(sites)
        self.strict_agreement = strict_agreement

    def _compute_mac(self, key_id: str, counter: int, epoch: int) -> str:
        payload = _canonical_json({"key_id": key_id, "counter": counter, "epoch": epoch})
        return hmac.new(self._auth_key, b"SHRINCS/REPLICA-MAC/v1\x00" + payload, hashlib.sha256).hexdigest()

    def verify_envelope(self, env: AuthenticatedCounterEnvelope) -> bool:
        if not (0 <= env.counter <= COUNTER_EXHAUSTED) or env.epoch < 0:
            return False
        exp = self._compute_mac(env.key_id, env.counter, env.epoch)
        return hmac.compare_digest(exp, env.mac_hex)

    def resolve_state(self, key_id: str) -> dict[str, Any]:
        """Audit all n sites and resolve the safest authentic counter."""
        authentic: list[tuple[str, AuthenticatedCounterEnvelope]] = []
        tampered: list[str] = []
        missing: list[str] = []
        unavailable: list[str] = []

        for site in self.sites:
            if not site.available:
                unavailable.append(site.site_id)
                continue
            env = site.read(key_id)
            if env is None:
                missing.append(site.site_id)
            elif self.verify_envelope(env):
                authentic.append((site.site_id, env))
            else:
                tampered.append(site.site_id)

        if not authentic:
            all_genuinely_empty = (not tampered) and (not unavailable) and (len(missing) == len(self.sites))
            return {
                "counter": 0 if all_genuinely_empty else COUNTER_EXHAUSTED,
                "epoch": 0,
                "force_stateless": not all_genuinely_empty,
                "disagreement": not all_genuinely_empty,
                "tampered_sites": tampered,
                "unavailable_sites": unavailable,
                "authentic_sites": [],
            }

        counters = [e.counter for _, e in authentic]
        disagreement = len(set(counters)) > 1 or bool(tampered) or bool(unavailable)
        exhausted = any(c == COUNTER_EXHAUSTED for c in counters)
        best_counter = COUNTER_EXHAUSTED if exhausted else max(counters)
        best_epoch = max(e.epoch for _, e in authentic)
        force_stateless = exhausted or (self.strict_agreement and disagreement)

        return {
            "counter": best_counter,
            "epoch": best_epoch,
            "force_stateless": force_stateless,
            "disagreement": disagreement,
            "tampered_sites": tampered,
            "unavailable_sites": unavailable,
            "authentic_sites": [sid for sid, _ in authentic],
        }

    def commit_all_sites(self, key_id: str, new_counter: int) -> AuthenticatedCounterEnvelope:
        """Store-then-Sign quorum write: MUST succeed on ALL n sites before signing."""
        if not (0 <= new_counter <= COUNTER_EXHAUSTED):
            raise StorageError("BAD_NEW_COUNTER")
        cur = self.resolve_state(key_id)
        if cur["force_stateless"] and new_counter != COUNTER_EXHAUSTED:
            raise StorageError("QUORUM_REQUIRES_STATELESS_FALLBACK")
        if new_counter < cur["counter"]:
            raise StorageError("NON_MONOTONIC_QUORUM_WRITE")
        epoch = cur["epoch"] + 1
        env = AuthenticatedCounterEnvelope(
            key_id=key_id,
            counter=new_counter,
            epoch=epoch,
            mac_hex=self._compute_mac(key_id, new_counter, epoch),
        )
        # Verify all sites available first, then write all
        for site in self.sites:
            if not site.available:
                raise StorageError(f"QUORUM_WRITE_BLOCKED_SITE_DOWN:{site.site_id}")
        for site in self.sites:
            site.write(env)
        return env
