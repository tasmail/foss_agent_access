import json
from pathlib import Path

import pytest

DOCTYPES = Path(__file__).resolve().parent.parent / "foss_agent_access" / "agent_access" / "doctype"
NAMES = {
	"agent_access_settings": "Agent Access Settings",
	"agent_access_client": "Agent Access Client",
	"agent_access_grant": "Agent Access Grant",
	"agent_access_code": "Agent Access Code",
	"agent_access_log": "Agent Access Log",
}


def load(folder):
	return json.loads((DOCTYPES / folder / f"{folder}.json").read_text())


@pytest.mark.parametrize("folder", NAMES)
def test_only_system_manager_has_any_permission(folder):
	for permission in load(folder)["permissions"]:
		assert permission["role"] == "System Manager"


def test_the_token_tables_cannot_be_edited_or_created_by_hand():
	for folder in ("agent_access_grant", "agent_access_code"):
		doc = load(folder)
		assert all(field.get("read_only") == 1 for field in doc["fields"])
		for permission in doc["permissions"]:
			assert not (set(permission) & {"create", "write", "submit", "import", "share"})
		assert doc["autoname"] == "Prompt"


def test_the_tables_hold_hashes_and_no_plain_token_field():
	fields = {f["fieldname"] for f in load("agent_access_grant")["fields"]} | {
		f["fieldname"] for f in load("agent_access_code")["fields"]
	}
	assert {"access_token_hash", "refresh_token_hash", "code_hash", "retired_refresh_hashes"} <= fields
	assert not {"access_token", "refresh_token", "code", "token", "client_secret"} & fields


def test_the_log_has_no_field_for_arguments_or_results_and_cannot_be_edited():
	doc = load("agent_access_log")
	names = {f["fieldname"] for f in doc["fields"]}
	assert {
		"user",
		"client_id",
		"tool",
		"document_type",
		"record_name",
		"row_count",
		"filter_fields",
		"result",
		"duration_ms",
		"client_ip",
	} == names
	assert not names & {
		"arguments",
		"args",
		"result_data",
		"response",
		"values",
		"filters",
		"data",
		"content",
	}
	assert all(f["read_only"] == 1 for f in doc["fields"])
	for permission in doc["permissions"]:
		assert not (set(permission) & {"create", "write", "submit", "import", "share"})
