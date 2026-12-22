import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from abhyasa.cli import main
from abhyasa.core import SCENARIOS, generate, score

START = datetime(2026, 12, 14, 9, tzinfo=timezone.utc)


class GenerateTests(unittest.TestCase):
    def test_deterministic(self):
        a, b = (generate(list(SCENARIOS), 7, START)[0] for _ in range(2))
        self.assertEqual([e.text for e in a], [e.text for e in b])
        self.assertNotEqual([e.text for e in a], [e.text for e in generate(list(SCENARIOS), 8, START)[0]])

    def test_time_order_and_unique_attackers(self):
        events, truth = generate(list(SCENARIOS), 3, START)
        self.assertEqual([e.when for e in events], sorted(e.when for e in events))
        ips = [a["ip"] for a in truth["attacks"]]
        self.assertEqual(len(ips), len(set(ips)))
        self.assertFalse(set(ips) & set(truth["benign_ips"]))

    def test_documentation_addresses_only(self):
        events, _ = generate(list(SCENARIOS), 3, START)
        self.assertTrue(all(e.ip.startswith(("203.0.113.", "198.51.100.")) for e in events))

    def test_each_scenario_uses_its_log(self):
        for name, (_, log, _, _) in SCENARIOS.items():
            events, _ = generate([name], 1, START, noise=0)
            self.assertEqual({e.log for e in events}, {log}, name)


class ScoreTests(unittest.TestCase):
    truth = {"attacks": [{"ip": "203.0.113.1", "log": "auth"}, {"ip": "203.0.113.2", "log": "web"}],
             "benign_ips": ["198.51.100.1"]}

    def test_mixed(self):
        r = score(self.truth, ["203.0.113.1", "198.51.100.1"])
        self.assertEqual((r["precision"], r["recall"], r["false_positives"]), (0.5, 0.5, ["198.51.100.1"]))

    def test_one_log(self):
        self.assertEqual(score(self.truth, ["203.0.113.1"], "auth")["recall"], 1.0)

    def test_nothing_flagged(self):
        self.assertEqual(score(self.truth, [])["recall"], 0.0)


class CliTests(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["generate", "-o", tmp, "--start", "2026-12-14T09:00"]), 0)
            truth = json.loads((Path(tmp) / "truth.json").read_text())
            flagged = Path(tmp) / "flagged.txt"
            flagged.write_text("\n".join(a["ip"] for a in truth["attacks"]))
            self.assertEqual(main(["score", f"{tmp}/truth.json", str(flagged)]), 0)
            flagged.write_text("")
            self.assertEqual(main(["score", f"{tmp}/truth.json", str(flagged)]), 1)


if __name__ == "__main__":
    unittest.main()
