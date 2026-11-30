import unittest
from pathlib import Path

from app.deployment import analysis_preflight, orchestrator
from app.chat import service


class SourceOwnershipTests(unittest.TestCase):
    def test_analysis_and_deployment_do_not_import_or_write_source_repairs(self):
        """AI may diagnose source faults, but the owner alone changes source."""
        self.assertFalse(hasattr(orchestrator, "apply_safe_build_repairs"))
        self.assertFalse(hasattr(orchestrator, "persist_verified_changes"))
        self.assertFalse(hasattr(analysis_preflight, "apply_safe_build_repairs"))

    def test_chat_does_not_queue_source_repair_deployment(self):
        # Keep this explicit: a frontend-path diagnosis must guide the owner,
        # not create an AI-owned repair release.
        self.assertNotIn("ai_autofix_1", Path(service.__file__).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
