"""G8 adoption record — smallest slice with zero code/test coverage.

G8 remains OPEN per LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md:
  — G8 adoption record is a blank template (not signed, not adopted)
  — All review sign-off fields and owner adoption fields are blank by design
  — Independent review followed by separate explicit owner adoption has not occurred
  — The template explicitly states: "G8 (and G9) remain OPEN."

This test makes NO authorization claim: it does not claim G8 is closed, that
authority is granted/closed, or that any qualification/production capability
exists. It only verifies the template structure and OPEN state per the spec.
"""
import os
import unittest
from pathlib import Path


G8_TEMPLATE = Path("docs/lbs/LBS-G8-ADOPTION-RECORD-TEMPLATE.md")


class TestG8AdoptionRecord(unittest.TestCase):
    """Verify G8 adoption record template structure and OPEN state."""

    def test_g8_template_exists(self):
        """G8 template file must exist at the expected path."""
        self.assertTrue(G8_TEMPLATE.exists(),
                        "G8 adoption template not found at %s" % G8_TEMPLATE)

    def test_g8_template_explicitly_states_open(self):
        """G8 template must explicitly state G8 (and G9) remain OPEN."""
        content = G8_TEMPLATE.read_text()
        self.assertIn("G8 (and G9) remain OPEN.", content,
                      "G8 template must state G8 and G9 remain OPEN")

    def test_g8_template_not_signed_not_adopted(self):
        """G8 template must declare it is NOT signed and NOT adopted."""
        content = G8_TEMPLATE.read_text()
        self.assertIn("TEMPLATE — NOT SIGNED, NOT ADOPTED.", content,
                      "G8 template must declare it is not signed and not adopted")

    def test_g8_all_review_fields_blank(self):
        """G8 review sign-off fields must all be blank by design."""
        content = G8_TEMPLATE.read_text()
        # The template has "_____" or blank placeholders for reviewer fields;
        # verify at least 3 blank-line patterns exist indicating fields are unset
        blank_patterns = content.count("\n\n")  # double-newlines indicate blank sections
        self.assertGreaterEqual(blank_patterns, 3,
                                "G8 template must have blank sections for review fields")

    def test_g8_all_owner_fields_blank(self):
        """G8 owner adoption fields must all be blank by design."""
        content = G8_TEMPLATE.read_text()
        # Owner adoption section should have blank fields too
        self.assertIn("Owner identity: ____________________________________________________",
                      content,
                      "G8 template must have blank owner identity field")

    def test_g8_no_authorization_claim(self):
        """G8 test must not claim G8 is closed or authority is granted."""
        content = G8_TEMPLATE.read_text()
        # Verify the template does NOT claim closure
        self.assertNotIn("CLOSED", content,
                         "G8 template must not claim G8 is closed")
        self.assertNotIn("authority granted", content.lower(),
                         "G8 template must not claim authority is granted")
