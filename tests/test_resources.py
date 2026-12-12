"""Tests of units and assumptions that could otherwise overstate an attack."""

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from shrincvm.resources import SearchScenario, efficiency_change, run_cases


class ResourceTests(unittest.TestCase):
    def test_parallel_wall_time_and_total_work(self):
        one = SearchScenario(128, 1, 1e-6).evaluate()
        four = SearchScenario(128, 4, 1e-6).evaluate()
        self.assertAlmostEqual(one["approx_elapsed_seconds"] / four["approx_elapsed_seconds"], 2)
        self.assertAlmostEqual(four["approx_aggregate_iterations"] / one["approx_aggregate_iterations"], 2)

    def test_independent_keys_need_a_separate_oracle_model(self):
        with self.assertRaisesRegex(ValueError, "shared oracle"):
            SearchScenario(128, 1, 1e-6, 1000).evaluate()

    def test_four_marked_items_assumption_is_explicit(self):
        a = SearchScenario(128, 1, 1).evaluate()
        b = SearchScenario(128, 1, 1, 4, True).evaluate()
        self.assertEqual(a["approx_elapsed_seconds"] / b["approx_elapsed_seconds"], 2)

    def test_invalid_and_nonfinite_inputs(self):
        for scenario in [SearchScenario(0, 1, 1), SearchScenario(128, 0, 1),
                         SearchScenario(128, 1, 0), SearchScenario(128, 1, math.nan),
                         SearchScenario(128, 1, math.inf), SearchScenario(2, 8, 1),
                         SearchScenario(2, 1, 1, 5, True), SearchScenario(True, 1, 1)]:
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                scenario.evaluate()

    def test_fleet_rounding_and_clock_assumptions(self):
        self.assertAlmostEqual(efficiency_change(1, .6, .6)["fixed_qubit_budget_wall_time_gain"], 1/.6)
        self.assertAlmostEqual(efficiency_change(3, .6, .6)["fixed_qubit_budget_wall_time_gain"], 1/(.6*math.sqrt(.6)))
        with self.assertRaises(ValueError):
            efficiency_change(1, 0, .6)

    def test_no_scheme_or_calendar_claim(self):
        r = SearchScenario(128, 1, 1).evaluate()
        self.assertIsNone(r["scheme_security_bits"])
        self.assertIsNone(r["forecast_year"])
        self.assertIsNone(efficiency_change(3, .6, .6)["scheme_security_bits_lost"])

    def test_reporting_range_rejects_infinity(self):
        with self.assertRaisesRegex(ValueError, "finite reporting"):
            SearchScenario(1024, 1, 1e308).evaluate()
        with self.assertRaisesRegex(ValueError, "finite reporting"):
            efficiency_change(1, .6, 1e-320)
        with self.assertRaisesRegex(ValueError, "finite reporting"):
            efficiency_change(1, 1e-320, 1e-320)
        with self.assertRaisesRegex(ValueError, "finite reporting"):
            SearchScenario(1024, 2**1024, 1).evaluate()

    def test_receipt(self):
        self.assertTrue(all(c["pass"] for c in run_cases()["cases"]))


if __name__ == "__main__":
    unittest.main()
