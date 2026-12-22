import unittest
from pathlib import Path

import validate_rules

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestValidateRules(unittest.TestCase):
    def test_repo_local_rules_are_valid(self):
        rules = (REPO_ROOT / "local.rules").read_text(encoding="utf-8")
        ok, errors, count = validate_rules.validate_rules(rules)
        self.assertTrue(ok, msg=errors)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(count, 4)

    def test_rejects_duplicate_sid_and_missing_msg(self):
        bad = (
            'alert icmp any any -> any any ( msg:"One"; sid:1000001; rev:1; )\n'
            'alert tcp any any -> any 80 ( sid:1000001; rev:1; )\n'
        )
        ok, errors, count = validate_rules.validate_rules(bad)
        self.assertFalse(ok)
        self.assertEqual(count, 2)
        joined = "\n".join(errors)
        self.assertIn("missing quoted msg", joined)
        self.assertIn("duplicate sid 1000001", joined)

    def test_rejects_bad_action_and_unbalanced_parens(self):
        bad = (
            'notify tcp any any -> any 22 ( msg:"Bad action"; sid:1000010; rev:1; )\n'
            'alert icmp any any -> any any ( msg:"Missing close"; sid:1000011; rev:1;\n'
        )
        ok, errors, _ = validate_rules.validate_rules(bad)
        self.assertFalse(ok)
        joined = "\n".join(errors)
        self.assertIn("unsupported action", joined)
        self.assertIn("unbalanced parentheses", joined)


if __name__ == "__main__":
    unittest.main()
