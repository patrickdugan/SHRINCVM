"""Security regression tests for SHRINCVM-main audit findings (MAIN-F1..F6)."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import io
import json
import os
import struct
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.authority import Checkpoint, JournalError, LeafJournal
from shrincvm.bitvm.bool_verifier import (
    build_exec_step_netlist,
    build_wots_c_sum240_netlist,
    bytes_to_bits_msb,
)
from shrincvm.bitvm.chunked_protocol import (
    BitVMOperator,
    BitVMWatcher,
    ChunkRecord,
    WotsKeypair,
)
from shrincvm.bitvm.garble import Evaluator, Garbler, commit_label
from shrincvm.bitvm.taproot import (
    BIP341_NUMS_X,
    PrevOut,
    TapLeaf,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    serialize_tx_segwit,
    taproot_sighash,
    tweak_seckey,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (
    OP_ADD,
    OP_FROMALTSTACK,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    ScriptError,
    compile_disprove_exec_step,
    eval_tapscript,
    wots_witness_items,
)
from shrincvm.integration import SIGNING_CONTEXT, ShrincsAdapter
from shrincvm.reference import load_reference
from shrincvm.signing import GuardedSigner, MemoryStore, SigningError, StorageCheckpoint, TrustedAnchor
from shrincvm.transcript import PROFILE, Transcript


def _load_tool(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MainSecurityAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        dep = Path(os.environ.get("SHRINCVM_REFERENCE", ROOT / ".deps/shrincs-bip"))
        cls.has_ref = (dep / "impl/shrincs.py").is_file()
        if cls.has_ref:
            cls.ref, _ = load_reference(dep)
            cls.sk, cls.pk = cls.ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
            cls.ctx = b"SHRINCVM:claim:v2"
            cls.msg = (b"SHRINCVM-BITVM-AUDIT-" * 13)[:264]
            cls.sig0 = cls.ref.shrincs_sign(cls.msg, cls.ctx, cls.sk, 0, None)
            cls.program = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))
            cls.op = BitVMOperator(b"security-audit-wots-seed-001")
            cls.honest_bundle = cls.op.build_assert(
                cls.pk, cls.msg, cls.ctx, cls.sig0, cls.program, 2, (2, 5, 10, 9, 45), 45
            )
            cls.adapter = ShrincsAdapter(dep)

    # --- MAIN-F1: BitVMWatcher.audit structural, wiring & WOTS binding checks ---

    def test_f1_watcher_rejects_empty_truncated_reordered_and_extra_chunks(self) -> None:
        if not self.has_ref:
            self.skipTest("pinned upstream shrincs-bip checkout absent")
        watcher = BitVMWatcher()
        self.assertIsNone(watcher.audit(self.honest_bundle))

        # Empty chunk list must be caught (previously passed as honest!)
        empty_b = dataclasses.replace(self.honest_bundle, chunks=())
        w = watcher.audit(empty_b)
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "MISSING_CHUNK")

        # Truncated chunk list (dropping EXEC_BOUNDARY_OUT)
        trunc_b = dataclasses.replace(self.honest_bundle, chunks=self.honest_bundle.chunks[:-1])
        w = watcher.audit(trunc_b)
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "MISSING_CHUNK")

        # Reordered chunks
        reordered = list(self.honest_bundle.chunks)
        reordered[0], reordered[1] = reordered[1], reordered[0]
        w = watcher.audit(dataclasses.replace(self.honest_bundle, chunks=tuple(reordered)))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "CHUNK_STRUCTURE_MISMATCH")

        # Appended extra chunk
        extra = ChunkRecord("EXTRA_0", "UNKNOWN_KIND", {}, {})
        w = watcher.audit(dataclasses.replace(self.honest_bundle, chunks=self.honest_bundle.chunks + (extra,)))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "EXTRA_CHUNK")

    def test_f1_watcher_rejects_detached_root_deactivated_wots_f_and_wots_mismatch(self) -> None:
        if not self.has_ref:
            self.skipTest("pinned upstream shrincs-bip checkout absent")
        watcher = BitVMWatcher()

        # 1. Forged ROOT_EQ setting expected_sf_root_hex = fake_root and computed_sf_root_hex = fake_root
        patched_root = []
        for ch in self.honest_bundle.chunks:
            if ch.chunk_id == "ROOT_EQ":
                fake = "00" * 16
                new_in = dict(ch.inputs, computed_sf_root_hex=fake, expected_sf_root_hex=fake)
                patched_root.append(ChunkRecord(ch.chunk_id, ch.kind, new_in, {"accepted": True}))
            else:
                patched_root.append(ch)
        w = watcher.audit(dataclasses.replace(self.honest_bundle, chunks=tuple(patched_root)))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.chunk_id, "ROOT_EQ")
        self.assertEqual(w.reason, "DAG_WIRING_MISMATCH")

        # 2. Deactivating an active WOTS_F chunk (active=False, node_out=node_in)
        first_active = next(c for c in self.honest_bundle.chunks if c.kind == "WOTS_F" and c.inputs["active"])
        patched_f = []
        for ch in self.honest_bundle.chunks:
            if ch.chunk_id == first_active.chunk_id:
                new_in = dict(ch.inputs, active=False)
                patched_f.append(ChunkRecord(ch.chunk_id, ch.kind, new_in, {"node_out_hex": ch.inputs["node_in_hex"]}))
            else:
                patched_f.append(ch)
        w = watcher.audit(dataclasses.replace(self.honest_bundle, chunks=tuple(patched_f)))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.chunk_id, first_active.chunk_id)
        self.assertEqual(w.reason, "DAG_WIRING_MISMATCH")

        # 3. Missing wots_pubkeys entry must return DisproveWitness, not raise KeyError
        pks_missing = dict(self.honest_bundle.wots_pubkeys)
        pks_missing.pop("TRACE:0")
        w = watcher.audit(dataclasses.replace(self.honest_bundle, wots_pubkeys=pks_missing))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "MISSING_WOTS_PUBKEY")

        # 4. Split-brain WOTS opening (valid signature for a different TRACE:1 value than chunks)
        sigs_split = dict(self.honest_bundle.wots_openings)
        sigs_split["TRACE:1"] = self.op.commit_value("TRACE:1", struct.pack(">q", 999))
        w = watcher.audit(dataclasses.replace(self.honest_bundle, wots_openings=sigs_split))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "WOTS_VALUE_MISMATCH")

        # 5. Unknown program op rejected instead of silently multiplying
        bad_prog = (("SUB", 3),) + self.program[1:]
        w = watcher.audit(dataclasses.replace(self.honest_bundle, program=bad_prog))
        self.assertIsNotNone(w)
        assert w is not None
        self.assertEqual(w.reason, "INVALID_PROGRAM_STEP")

    # --- MAIN-F2: DISPROVE_EXEC_STEP non-aborting out-of-range + MUL overflow ---

    def test_f2_disprove_exec_step_slashes_out_of_range_int64_and_mul_overflow(self) -> None:
        kp_in = WotsKeypair(b"f2-audit-seed-0001", "TRACE:0", 8)
        kp_out = WotsKeypair(b"f2-audit-seed-0001", "TRACE:1", 8)

        # MUL 2: Operator commits out-of-range int64 whose lower 28 bits match honest transition!
        c_mul2 = compile_disprove_exec_step(0, "MUL", 2, kp_in.public_key, kp_out.public_key)
        for bad_in, bad_out in (
            (1 << 28, 0),
            (-(1 << 28) - 1, -2),
            ((1 << 32) + 5, 10),
            (5, (1 << 32) + 10),
            (0x5555555555555555, 0),
        ):
            s_in = kp_in.sign(struct.pack(">q", bad_in))
            s_out = kp_out.sign(struct.pack(">q", bad_out))
            ok, meta = eval_tapscript(c_mul2.script, wots_witness_items(s_out) + wots_witness_items(s_in))
            self.assertTrue(ok, f"Out-of-range ({bad_in}, {bad_out}) escaped disprove: {meta}")
            self.assertEqual(meta["final_alt"], 0)

        # Exact 28-bit negative boundary must NOT falsely slash honest transitions
        s_min_half = kp_in.sign(struct.pack(">q", -(1 << 27)))
        s_min = kp_out.sign(struct.pack(">q", -(1 << 28)))
        ok_honest, _ = eval_tapscript(c_mul2.script, wots_witness_items(s_min) + wots_witness_items(s_min_half))
        self.assertFalse(ok_honest)

        # MUL 10 / MUL -10 overflow beyond 4-byte CScriptNum must slash cleanly (never abort!)
        for operand in (10, -10, 1000, -(1 << 28)):
            c_mul = compile_disprove_exec_step(0, "MUL", operand, kp_in.public_key, kp_out.public_key)
            for big_in in ((1 << 28) - 1, -(1 << 28)):
                s_in = kp_in.sign(struct.pack(">q", big_in))
                s_out = kp_out.sign(struct.pack(">q", 0))
                ok, meta = eval_tapscript(c_mul.script, wots_witness_items(s_out) + wots_witness_items(s_in))
                self.assertTrue(ok, f"MUL {operand} with val_in={big_in} escaped disprove: {meta}")
                self.assertEqual(meta["final_alt"], 0)

        # Compile-time validation rejects bad op and out-of-range operand
        with self.assertRaises(ValueError):
            compile_disprove_exec_step(0, "SUB", 1, kp_in.public_key, kp_out.public_key)
        with self.assertRaises(ValueError):
            compile_disprove_exec_step(0, "ADD", 1 << 28, kp_in.public_key, kp_out.public_key)

    # --- MAIN-F3: BitVM3 Garbler & Evaluator integrity and reuse protections ---

    def test_f3_garbler_and_evaluator_security_invariants(self) -> None:
        nl = build_wots_c_sum240_netlist()
        seed = b"AUDIT-GARBLER-SEED-0001"
        g = Garbler(nl, seed)
        pkg = g.garble()

        # Re-garbling same Garbler instance is forbidden
        with self.assertRaises(RuntimeError):
            g.garble()

        # Cross-circuit seed reuse produces distinct Free-XOR delta
        nl_other = build_exec_step_netlist("MUL", 2)
        g_other = Garbler(nl_other, seed)
        self.assertNotEqual(g._delta, g_other._delta)

        # Opening a second distinct input vector on one garbled circuit is forbidden
        inp_a = bytes_to_bits_msb(bytes([0x78] * 16))
        inp_b = bytes_to_bits_msb(bytes([0x77]) + bytes([0x78] * 15))
        lbls_a = g.open_inputs(inp_a)
        self.assertEqual(g.open_inputs(inp_a), lbls_a)  # idempotent same input OK
        with self.assertRaises(RuntimeError):
            g.open_inputs(inp_b)

        # Non-binary input bits rejected strictly
        bad_bits = [2] + list(inp_a[1:])
        with self.assertRaises(ValueError):
            g.open_inputs(bad_bits)

        # Evaluator verifies tables_sha256, dimensions, and commitment counts
        with self.assertRaisesRegex(ValueError, "sha256"):
            Evaluator(nl, dataclasses.replace(pkg, tables_sha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "num_inputs"):
            Evaluator(nl, dataclasses.replace(pkg, num_inputs=nl.num_inputs - 1))
        with self.assertRaisesRegex(ValueError, "input_commitments"):
            Evaluator(nl, dataclasses.replace(pkg, input_commitments=pkg.input_commitments[:-1]))

        ev = Evaluator(nl, pkg)
        with self.assertRaises(ValueError):
            ev.evaluate(bad_bits, lbls_a)
        with self.assertRaises(ValueError):
            ev.check_equivocation(-1, bytes(16), bytes(16))
        self.assertIsNone(ev.check_equivocation(0, b"short", bytes(16)))
        with self.assertRaises(ValueError):
            commit_label("IN", 0, 2, bytes(16))

    # --- MAIN-F4: Tapscript VM bounds & Taproot validation ---

    def test_f4_eval_tapscript_and_taproot_validation(self) -> None:
        # Truncated pushdata & stack underflow raise ScriptError (not IndexError/struct.error)
        for bad_script in (
            bytes([10, 1, 2, 3]),                   # truncated direct push
            bytes([OP_PUSHDATA1]),                  # missing length byte
            bytes([OP_PUSHDATA1, 5, 1, 2]),         # truncated PUSHDATA1 body
            bytes([OP_PUSHDATA2, 1]),               # truncated PUSHDATA2 length
            bytes([OP_PUSHDATA2, 4, 0, 1, 2]),      # truncated PUSHDATA2 body
            bytes([OP_ADD]),                        # stack underflow
            bytes([OP_FROMALTSTACK]),               # altstack underflow
        ):
            with self.subTest(script=bad_script.hex()):
                with self.assertRaises(ScriptError):
                    eval_tapscript(bad_script, [])

        # Taproot duplicate leaf name & bad crypto inputs raise ValueError
        with self.assertRaisesRegex(ValueError, "duplicate TapLeaf name"):
            build_taptree(BIP341_NUMS_X, [TapLeaf("dup", b"\x51"), TapLeaf("dup", b"\x52")])
        with self.assertRaises(ValueError):
            xonly_pubkey(b"\x01" * 31)
        with self.assertRaises(ValueError):
            schnorr_sign(b"\x00" * 31, b"\x01" * 32)
        with self.assertRaises(ValueError):
            tweak_seckey(b"\x00" * 32, None)
        with self.assertRaises(ValueError):
            serialize_tx_segwit(2, [TxIn("00" * 32, 0)], [TxOut(1000, b"\x51")], [])
        with self.assertRaises(ValueError):
            taproot_sighash(
                2,
                [TxIn("00" * 32, 0)],
                [TxOut(1000, b"\x51")],
                [PrevOut(2000, b"\x51")],
                input_index=1,
            )

    # --- MAIN-F5: Cross-platform ZIP traversal & decompression bomb protection ---

    def test_f5_bundle_verifiers_reject_traversal_and_zip_bombs(self) -> None:
        bundle05 = _load_tool("bundle05")
        bundle01 = _load_tool("bundle")

        for mod in (bundle05, bundle01):
            # Backslash traversal, Windows drive path, and NUL byte
            for bad_name in ("..\\evil.txt", "C:evil.txt", "dir/a\x00b.txt", "/abs.txt"):
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    manifest = {"schema_version": 1, "files": {bad_name: {"bytes": 1, "sha256": "0" * 64}}}
                    zf.writestr("MANIFEST.json", json.dumps(manifest))
                    zf.writestr(bad_name, b"x")
                with self.subTest(tool=mod.__name__, name=bad_name):
                    with self.assertRaises(ValueError):
                        mod.verify_bundle(buf.getvalue())

            # Unsupported schema_version (including bool True == 1)
            for bad_ver in (2, True, "1"):
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    zf.writestr("MANIFEST.json", json.dumps({"schema_version": bad_ver, "files": {}}))
                with self.assertRaises(ValueError):
                    mod.verify_bundle(buf.getvalue())

            # Decompression bomb (20 MiB zeros compressed via DEFLATE to ~20 KiB)
            bomb_payload = b"\x00" * (20 * 1024 * 1024)
            bomb_buf = io.BytesIO()
            with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                manifest = {
                    "schema_version": 1,
                    "files": {"bomb.bin": {"bytes": len(bomb_payload), "sha256": hashlib.sha256(bomb_payload).hexdigest()}},
                }
                zf.writestr("MANIFEST.json", json.dumps(manifest))
                zf.writestr("bomb.bin", bomb_payload)
            self.assertLess(len(bomb_buf.getvalue()), 100_000)
            with self.assertRaisesRegex(ValueError, "size limit|invalid manifest entry|manifest mismatch"):
                mod.verify_bundle(bomb_buf.getvalue())

    # --- MAIN-F6: LeafJournal & GuardedSigner strict JSON + bool/component checks ---

    def test_f6_authority_and_signing_strict_deserialization_and_type_checks(self) -> None:
        j = LeafJournal("audit-key", 4)
        j.burn(0, b"m", b"c")
        cp = j.checkpoint

        # Non-bytes snapshot, bool version, float version, duplicate keys, NaN
        with self.assertRaisesRegex(JournalError, "BAD_SNAPSHOT"):
            LeafJournal.recover("not-bytes", cp)  # type: ignore[arg-type]
        raw_obj = json.loads(j.snapshot())
        for bad_ver in (True, 1.0):
            bad_obj = dict(raw_obj, version=bad_ver)
            with self.assertRaisesRegex(JournalError, "BAD_SNAPSHOT"):
                LeafJournal.recover(json.dumps(bad_obj).encode(), cp)
        dup_json = b'{"version":1,"version":1,"key_id":"audit-key","leaf_count":4,"events":[]}'
        with self.assertRaisesRegex(JournalError, "BAD_SNAPSHOT"):
            LeafJournal.recover(dup_json, Checkpoint(0, j._genesis))

        # GuardedSigner: reject bool counter in cache (`True == 1`) & duplicate JSON keys in store
        if not self.has_ref:
            return
        vectors_path = ROOT / "research/shrincvm02/fixtures/signed_transcripts.json"
        if not vectors_path.is_file():
            return
        data = json.loads(vectors_path.read_text())
        v = next(x for x in data["vectors"] if x["name"] == "honest")
        encoded = bytes.fromhex(v["encoded_hex"])
        sig = bytes.fromhex(v["signature_hex"])
        pk = bytes.fromhex(data["public_key_hex"])
        sk, _ = self.adapter.reference.shrincs_keygen(
            bytes.fromhex(data["public_test_seed_hex"]),
            bytes([self.adapter.reference.FXMSS_SHAPE_BALANCED, 2]),
        )
        tr = Transcript.decode(encoded)
        key_id = hashlib.sha256(pk).hexdigest()
        journal = LeafJournal(key_id, 4)
        journal.burn(0, encoded, SIGNING_CONTEXT)
        journal.release(0, encoded, SIGNING_CONTEXT, sig)
        req_id = hashlib.sha256(SIGNING_CONTEXT + b"\x00" + encoded).hexdigest()
        state = {
            "version": 2,
            "key_id": key_id,
            "profile": PROFILE,
            "journal": json.loads(journal.snapshot()),
            "stateless_calls": 0,
            "outputs": {req_id: {"counter": False, "message_hex": encoded.hex(), "signature_hex": sig.hex()}},
        }
        image = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        store = MemoryStore(image)
        anchor = TrustedAnchor(StorageCheckpoint(2, hashlib.sha256(image).hexdigest(), journal.checkpoint))
        signer = GuardedSigner(self.adapter, sk, pk, store, anchor)
        with self.assertRaisesRegex(SigningError, "CACHE_REQUEST_MISMATCH"):
            signer.sign(tr, 0)


if __name__ == "__main__":
    unittest.main()
