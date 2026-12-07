# tests/test_day29_live_demo_rehearsal.py
"""
Day 29 Unit Tests for Live Demonstration Rehearsal Suite.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.day29_live_demo_rehearsal import LiveDemonstrationRehearsalRunner


class TestDay29LiveDemoRehearsal(unittest.TestCase):
    def setUp(self):
        self.runner = LiveDemonstrationRehearsalRunner()
        self.report = self.runner.execute_full_rehearsal()

    def test_01_all_five_demo_scenes_pass(self):
        self.assertEqual(self.report["rehearsal_status"], "LIVE_DEMO_REHEARSAL_PASSED_READY_FOR_SHOWCASE")
        self.assertEqual(self.report["scenes_passed"], 5)

    def test_02_mean_demo_latency_under_15ms(self):
        self.assertLess(self.report["mean_demo_latency_ms"], 15.0)

    def test_03_soc_lockdown_scene_blocks_borderline_score(self):
        scene_5 = self.report["rehearsal_storyboard_log"][-1]
        self.assertEqual(scene_5["scene_id"], "SCENE_05")
        self.assertEqual(scene_5["actual_outcome"], "BLOCKED_AT_INGRESS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
