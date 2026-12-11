import json
from pathlib import Path

import pytest

DOCTYPES = Path(__file__).resolve().parent.parent / "foss_agent_access" / "agent_access" / "doctype"
FIELD_TYPES = {"Check", "Data", "Float", "Int", "Link", "Small Text", "Table"}
NAMES = {
	"agent_access_settings": "Agent Access Settings",
	"agent_access_client": "Agent Access Client",
	"agent_access_redirect_uri": "Agent Access Redirect URI",
	"agent_access_grant": "Agent Access Grant",
	"agent_access_code": "Agent Access Code",
	"agent_access_role": "Agent Access Role",
	"agent_access_rule": "Agent Access Rule",
	"agent_access_log": "Agent Access Log",
}


def load(folder):
	return json.loads((DOCTYPES / folder / f"{folder}.json").read_text())


@pytest.mark.parametrize("folder", NAMES)
def test_each_doctype_is_complete_and_in_the_module(folder):
	doc = load(folder)
	assert doc["name"] == NAMES[folder] and doc["module"] == "Agent Access" and doc["doctype"] == "DocType"
	assert (DOCTYPES / folder / "__init__.py").is_file()
	controller = (DOCTYPES / folder / f"{folder}.py").read_text()
	class_name = NAMES[folder].replace(" ", "")
	assert f"class {class_name}(Document)" in controller
	fieldnames = [field["fieldname"] for field in doc["fields"]]
	assert doc["field_order"] == fieldnames and len(set(fieldnames)) == len(fieldnames)
	assert {field["fieldtype"] for field in doc["fields"]} <= FIELD_TYPES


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


def test_the_settings_are_a_single_switch_off_by_default():
	doc = load("agent_access_settings")
	assert doc["issingle"] == 1
	fields = {f["fieldname"]: f for f in doc["fields"]}
	assert set(fields) == {"enabled", "public_address", "connect_roles", "rules", "log_retention_days"}
	assert (
		fields["connect_roles"]["options"] == "Agent Access Role"
		and fields["rules"]["options"] == "Agent Access Rule"
	)
	assert fields["enabled"]["fieldtype"] == "Check" and fields["enabled"]["default"] == "0"


def test_the_client_has_one_row_per_redirect_uri_and_a_loopback_flag():
	doc = load("agent_access_client")
	fields = {f["fieldname"]: f for f in doc["fields"]}
	assert fields["redirect_uris"]["fieldtype"] == "Table"
	assert fields["redirect_uris"]["options"] == "Agent Access Redirect URI"
	assert fields["loopback"]["default"] == "0"
	assert load("agent_access_redirect_uri")["istable"] == 1


def test_the_settings_cannot_be_created_or_deleted_by_hand_and_the_client_name_is_unique():
	for permission in load("agent_access_settings")["permissions"]:
		assert not (set(permission) & {"create", "delete", "share", "import", "export"})
	fields = {f["fieldname"]: f for f in load("agent_access_client")["fields"]}
	assert fields["display_name"]["unique"] == 1 and fields["display_name"]["reqd"] == 1
	assert fields["redirect_uris"]["reqd"] == 1


def test_the_policy_rows_are_child_tables_with_role_type_read_and_draft():
	rule = load("agent_access_rule")
	fields = {f["fieldname"]: f for f in rule["fields"]}
	assert rule["istable"] == 1 and set(fields) == {"role", "document_type", "read", "draft"}
	assert fields["role"]["options"] == "Role" and fields["document_type"]["options"] == "DocType"
	assert fields["read"]["default"] == "1" and fields["draft"]["default"] == "0"
	role = load("agent_access_role")
	assert role["istable"] == 1 and [f["fieldname"] for f in role["fields"]] == ["role"]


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


def test_the_retention_setting_defaults_to_90_days():
	fields = {f["fieldname"]: f for f in load("agent_access_settings")["fields"]}
	assert (
		fields["log_retention_days"]["fieldtype"] == "Int" and fields["log_retention_days"]["default"] == "90"
	)


def test_the_log_user_is_plain_text_so_that_a_user_can_be_deleted_before_the_rows_expire():
	user = next(f for f in load("agent_access_log")["fields"] if f["fieldname"] == "user")
	assert user["fieldtype"] == "Data" and "options" not in user
