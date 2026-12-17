"""G9 historical schema/byte inventory — smallest slice with zero code/test coverage.

G9 remains OPEN per LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md:
  — G9 inventory is a draft unsigned preparation artifact
  — Claims no owner approval, no signature, no policy in effect
  — G8 and G9 remain OPEN until the owner reviews and signs
  — Generated from repository code at base commit only; no instance/B2/service access

This test makes NO authorization claim: it does not claim G9 is closed, that
authority is granted/closed, or that any qualification/production capability
exists. It only verifies the inventory document structure and OPEN state per the spec.
"""
import os
import unittest
from pathlib import Path


G9_INVENTORY = Path("docs/lbs/LBS-G9-HISTORICAL-SCHEMA-INVENTORY.md")


class TestG9InventoryDocument(unittest.TestCase):
    """Verify G9 inventory document structure and OPEN state."""

    def test_g9_inventory_exists(self):
        """G9 inventory document must exist at the expected path."""
        self.assertTrue(G9_INVENTORY.exists(),
                        "G9 inventory document not found at %s" % G9_INVENTORY)

    def test_g9_inventory_explicitly_states_open(self):
        """G9 inventory must explicitly state G8 and G9 remain OPEN."""
        content = G9_INVENTORY.read_text()
        self.assertIn("G8 and G9 remain OPEN", content,
                      "G9 inventory must state G8 and G9 remain OPEN")

    def test_g9_inventory_not_signed_not_adopted(self):
        """G9 inventory must declare it is NOT signed and NOT adopted."""
        content = G9_INVENTORY.read_text()
        self.assertIn("DRAFT — UNSIGNED — NOT ADOPTED.", content,
                      "G9 inventory must declare it is unsigned and not adopted")

    def test_g9_inventory_generation_method_code_only(self):
        """G9 inventory must state it was generated from code only, no instance/B2/service access."""
        content = G9_INVENTORY.read_text()
        self.assertIn("Generated from repository code at that commit only", content,
                      "G9 inventory must state code-only generation from repo")
        self.assertIn("no instance/B2/service access", content,
                      "G9 inventory must state no instance/B2/service access was read")

    def test_g9_inventory_no_authorization_claim(self):
        """G9 test must not claim G9 is closed or authority is granted."""
        content = G9_INVENTORY.read_text()
        # Verify the document does NOT claim closure
        self.assertNotIn("CLOSED", content,
                         "G9 inventory must not claim G9 is closed")
        self.assertNotIn("authority granted", content.lower(),
                         "G9 inventory must not claim authority is granted")
        self.assertNotIn("G9 is closed", content,
                         "G9 inventory must not state G9 is closed")
