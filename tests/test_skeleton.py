import importlib
import re
from pathlib import Path

try:
	import tomllib
except ModuleNotFoundError:  # Python 3.10
	import tomli as tomllib

# Hooks switched on so far: the well-known redirects, CORS, the page headers, the token confinement and the uninstall revoke.
ACTIVE_HOOKS = {
	"website_redirects",
	"after_request",
	"before_request",
	"auth_hooks",
	"before_uninstall",
	"default_log_clearing_doctypes",
	"portal_menu_items",
}

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "foss_agent_access"
METADATA_HOOKS = {
	"app_name",
	"app_title",
	"app_publisher",
	"app_description",
	"app_email",
	"app_license",
	"required_apps",
}


def test_the_package_imports_and_has_a_version():
	package = importlib.import_module("foss_agent_access")
	assert re.fullmatch(r"\d+\.\d+\.\d+", package.__version__)


def test_hooks_name_the_app_and_activate_only_the_expected_hooks():
	hooks = importlib.import_module("foss_agent_access.hooks")
	assert hooks.app_name == "foss_agent_access"
	assert hooks.app_license == "mit"
	assert hooks.required_apps == ["frappe"]
	assert {name for name in vars(hooks) if not name.startswith("_")} == METADATA_HOOKS | ACTIVE_HOOKS


def test_no_assistant_is_known_yet():
	known = importlib.import_module("foss_agent_access.known_assistants")
	assert known.KNOWN_ASSISTANTS == []


def test_the_module_in_modules_txt_has_its_folder():
	modules = (PACKAGE / "modules.txt").read_text().splitlines()
	assert modules == ["Agent Access"]
	assert (PACKAGE / "agent_access" / "__init__.py").is_file()
	assert (PACKAGE / "patches.txt").read_text().split() == [
		"[pre_model_sync]",
		"[post_model_sync]",
		"foss_agent_access.patches.drop_removed_doctypes",
	]
	assert (PACKAGE / "patches" / "drop_removed_doctypes.py").is_file()


def test_frappe_is_a_bench_dependency_not_a_pip_one():
	project = tomllib.loads((ROOT / "pyproject.toml").read_text())
	assert project["project"]["dependencies"] == []
	assert project["tool"]["bench"]["frappe-dependencies"]["frappe"] == ">=15.0.0,<16.0.0"
	assert project["project"]["requires-python"] == ">=3.10"
	assert project["project"]["license"] == {"file": "LICENSE"}
