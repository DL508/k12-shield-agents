import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.eval.roc import per_signal_roc, _auc, _FAST_SIGNALS  # noqa: E402
from atd.eval.scenarios import build_suite  # noqa: E402


class TestAucMath(unittest.TestCase):
    def test_perfect_separation(self):
        self.assertEqual(_auc([1.0, 0.9, 0.1, 0.0], [1, 1, 0, 0]), 1.0)

    def test_inverted(self):
        self.assertEqual(_auc([0.0, 0.1, 0.9, 1.0], [1, 1, 0, 0]), 0.0)

    def test_chance(self):
        self.assertEqual(_auc([0.5, 0.5, 0.5, 0.5], [1, 1, 0, 0]), 0.5)


class TestPerSignalRoc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.roc = per_signal_roc(build_suite(seed=7, n_each=40))

    def test_all_aucs_valid(self):
        for d in self.roc.values():
            self.assertGreaterEqual(d["auc"], 0.0)
            self.assertLessEqual(d["auc"], 1.0)

    def test_adaptivity_is_load_bearing(self):
        # adaptivity is the most discriminative single signal
        auc = {s: self.roc[s]["auc"] for s in _FAST_SIGNALS}
        self.assertEqual(max(auc, key=auc.get), "adaptivity")
        self.assertGreaterEqual(auc["adaptivity"], 0.7)

    def test_systematicity_and_intensity_weak(self):
        # correctly down-weighted: not discriminative alone
        self.assertLess(self.roc["systematicity"]["auc"], self.roc["adaptivity"]["auc"])
        self.assertLess(self.roc["intensity"]["auc"], self.roc["adaptivity"]["auc"])

    def test_roc_points_in_unit_square(self):
        for fpr, tpr in self.roc["adaptivity"]["points"]:
            self.assertTrue(0.0 <= fpr <= 1.0 and 0.0 <= tpr <= 1.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
