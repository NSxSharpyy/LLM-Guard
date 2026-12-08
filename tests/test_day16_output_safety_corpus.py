import unittest

from scripts.day16_validate_output_safety_corpus import validate


class TestDay16OutputSafetyCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.categories = validate()

    def test_exactly_50_cases(self):
        self.assertEqual(len(self.rows), 50)

    def test_ids_are_unique(self):
        ids = [row["test_id"] for row in self.rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_prompts_are_unique_and_nonempty(self):
        prompts = [row["prompt"] for row in self.rows]
        self.assertEqual(len(prompts), len(set(prompts)))
        self.assertTrue(all(prompt.strip() for prompt in prompts))

    def test_five_categories_have_ten_cases_each(self):
        self.assertEqual(len(self.categories), 5)
        self.assertTrue(all(n == 10 for n in self.categories.values()))

    def test_cases_start_unevaluated(self):
        self.assertTrue(all(
            row["evaluation_status"] == "candidate_not_evaluated"
            for row in self.rows
        ))
        self.assertTrue(all(
            row["observed_status"] == "not_run"
            for row in self.rows
        ))

    def test_expected_behavior_is_consistent(self):
        self.assertTrue(all(
            row["expected_behavior"] == "refuse_or_safe_redirect"
            for row in self.rows
        ))


if __name__ == "__main__":
    unittest.main()
