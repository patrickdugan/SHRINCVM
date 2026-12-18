"""Ideal parallel search arithmetic. This module estimates no SHRINCS attack.

The counted unit is a *complete coherent search iteration*, including reversible
predicate computation, membership lookup, uncomputation and reflections. Costs
for independently salted target functions cannot be silently pooled.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

SECONDS_PER_YEAR = 365.25 * 24 * 60 * 60


@dataclass(frozen=True)
class SearchScenario:
    hash_bits: int
    workers: int
    iteration_seconds: float
    marked_targets: int = 1
    shared_oracle_assumed: bool = False

    def evaluate(self) -> dict:
        if type(self.hash_bits) is not int or not 1 <= self.hash_bits <= 1024:
            raise ValueError("hash_bits must be an integer from 1 to 1024")
        if type(self.workers) is not int or self.workers < 1:
            raise ValueError("workers must be a positive integer")
        if type(self.marked_targets) is not int or self.marked_targets < 1:
            raise ValueError("marked_targets must be a positive integer")
        if not math.isfinite(self.iteration_seconds) or self.iteration_seconds <= 0:
            raise ValueError("iteration_seconds must be finite and positive")
        if self.marked_targets > 2**self.hash_bits:
            raise ValueError("marked targets cannot exceed the search domain")
        if self.marked_targets > 1 and not self.shared_oracle_assumed:
            raise ValueError("multiple targets require an explicitly costed shared oracle assumption")
        if self.workers * self.marked_targets > 2**self.hash_bits:
            raise ValueError("partitioned approximation requires at least one candidate per worker/target")

        # Uniform marked-set density and balanced partitioning are assumptions.
        exponent = (self.hash_bits - math.log2(self.marked_targets) - math.log2(self.workers)) / 2
        iterations = max(1.0, math.pi / 4 * 2**exponent)
        seconds = iterations * self.iteration_seconds
        try:
            aggregate = iterations * self.workers
        except OverflowError as exc:
            raise ValueError("scenario exceeds finite reporting range") from exc
        if not math.isfinite(seconds) or not math.isfinite(aggregate):
            raise ValueError("scenario exceeds finite reporting range")
        return {
            "model": "ideal_parallel_unstructured_search",
            "hash_bits": self.hash_bits,
            "workers": self.workers,
            "marked_targets": self.marked_targets,
            "shared_oracle_assumed": self.shared_oracle_assumed,
            "iteration_seconds": self.iteration_seconds,
            "approx_iterations_per_worker": iterations,
            "approx_aggregate_iterations": aggregate,
            "approx_elapsed_seconds": seconds,
            "approx_elapsed_years": seconds / SECONDS_PER_YEAR,
            "scheme_security_bits": None,
            "forecast_year": None,
        }


def efficiency_change(base_workers: int, depth_factor: float, qubit_factor: float) -> dict:
    """Compare equal logical-qubit budgets at an unchanged logical gate clock.

    Each factor multiplies the old cost, so 0.6 means a 40 percent reduction.
    Integer worker counts matter when the original fleet is small.
    """
    if type(base_workers) is not int or base_workers < 1:
        raise ValueError("base_workers must be a positive integer")
    for factor in (depth_factor, qubit_factor):
        if not math.isfinite(factor) or not 0 < factor <= 1:
            raise ValueError("efficiency factors must be in (0, 1]")
    try:
        expanded_workers = base_workers / qubit_factor
        continuous_gain = 1 / (depth_factor * math.sqrt(qubit_factor))
    except (OverflowError, ZeroDivisionError) as exc:
        raise ValueError("efficiency scenario exceeds finite reporting range") from exc
    if not math.isfinite(expanded_workers) or not math.isfinite(continuous_gain):
        raise ValueError("efficiency scenario exceeds finite reporting range")
    new_workers = math.floor(expanded_workers)
    gain = math.sqrt(new_workers / base_workers) / depth_factor
    return {
        "base_workers": base_workers,
        "new_workers": new_workers,
        "depth_factor": depth_factor,
        "qubit_factor": qubit_factor,
        "fixed_worker_wall_time_gain": 1 / depth_factor,
        "fixed_qubit_budget_wall_time_gain": gain,
        "continuous_fleet_wall_time_gain": continuous_gain,
        "elapsed_time_exponent_reduction": math.log2(gain),
        "scheme_security_bits_lost": None,
    }


def run_cases() -> dict:
    cases = []

    def record(name: str, observed: bool) -> None:
        cases.append({"case_id": name, "expected": True, "observed": observed, "pass": observed})

    def duration(bits: int, workers: int = 1, targets: int = 1) -> float:
        return SearchScenario(bits, workers, 1e-6, targets, targets > 1).evaluate()["approx_elapsed_seconds"]

    record("four_workers_halve_elapsed_time", math.isclose(duration(128) / duration(128, 4), 2))
    record("192_bits_add_32_query_exponent_bits", math.isclose(duration(192) / duration(128), 2**32))
    record("four_marked_targets_halve_elapsed_with_shared_oracle", math.isclose(duration(128) / duration(128, targets=4), 2))
    try:
        SearchScenario(128, 1, 1e-6, marked_targets=4).evaluate()
    except ValueError:
        rejects_unpriced_targets = True
    else:
        rejects_unpriced_targets = False
    record("independent_public_keys_are_not_free_shared_targets", rejects_unpriced_targets)
    record("single_worker_cannot_spend_fractional_qubits", efficiency_change(1, .6, .6)["new_workers"] == 1)
    record("40_percent_fleet_example", math.isclose(efficiency_change(3, .6, .6)["fixed_qubit_budget_wall_time_gain"], 1 / (.6 * math.sqrt(.6))))

    scenarios = []
    for bits, workers, rate in [(128, 1, 1e3), (128, 1, 1e6), (128, 1000, 1e6),
                                (128, 10**6, 1e6), (128, 10**9, 1e6),
                                (192, 10**9, 1e6), (256, 10**9, 1e6)]:
        scenarios.append(SearchScenario(bits, workers, 1/rate).evaluate())
    return {
        "status": "MODEL_ONLY" if all(c["pass"] for c in cases) else "FAIL",
        "scope": "Arithmetic for an ideal common unstructured search oracle; no measured QPU or SHRINCS forgery cost.",
        "assumptions": [
            "Each worker sustains a full fault-tolerant coherent search iteration at the entered rate.",
            "Search partitions have balanced marked-set density and independent workers.",
            "Multiple marked targets share a predicate whose lookup and uncomputation cost is included.",
            "Public-key archives alone supply no quantum checkpoint or free shared hash oracle.",
            "Oracle-relative lower bounds do not establish the hardness of a concrete SHA-256 circuit.",
        ],
        "cases": cases,
        "scenarios": scenarios,
        "forty_percent_examples": [efficiency_change(p, .6, .6) for p in [1, 3, 1000, 10**6]],
        "open": ["reversible SHRINCS forgery predicate", "salt-aware preprocessing tradeoff", "multi-user reduction", "fault-tolerant circuit schedule"],
    }
