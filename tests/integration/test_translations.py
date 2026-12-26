"""Our `uk.csv` only fills gaps: no row may give a value for a text (with its context) that Frappe already translates.

A translation applies to the whole site, so an override would change the standard wording on every screen."""

import csv
from pathlib import Path

import frappe
import pytest
from babel.messages.pofile import read_po

from tests.test_pages import STANDARD

PACKAGE = Path(__file__).resolve().parents[2] / "foss_agent_access"


def standard_uk():
	with open(Path(frappe.get_app_path("frappe", "locale", "uk.po")), "rb") as handle:
		catalog = read_po(handle)
	return {
		f"{m.id}:{m.context}" if m.context else m.id for m in catalog if m.id and m.string and not m.fuzzy
	}


@pytest.mark.skipif(
	frappe.__version__.startswith("15."), reason="the rule is set against the Frappe 16 catalogue"
)
def test_no_row_overrides_a_standard_translation():
	with open(PACKAGE / "translations" / "uk.csv", encoding="utf-8", newline="") as handle:
		ours = {
			f"{row[0]}:{row[2]}" if len(row) > 2 and row[2] else row[0] for row in csv.reader(handle) if row
		}
	standard = standard_uk()
	assert not ours & standard, sorted(ours & standard)
	assert STANDARD <= standard, STANDARD - standard
