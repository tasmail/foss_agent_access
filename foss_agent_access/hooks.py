app_name = "foss_agent_access"
app_title = "AI Assistant Access"
app_publisher = "FOSS-On-Line"
app_description = "AI Assistant Access: lets users connect their own AI assistants to their ERPNext account"
app_email = "foss@foss.ua"
app_license = "mit"

required_apps = ["frappe"]

# The metadata documents are served by whitelisted methods; these redirects put them at the well-known paths of RFC 9728
# (with the one path suffix of RFC 9728 that names our MCP endpoint: other suffixes are not redirected, and Frappe caches
# every distinct redirected path) and RFC 8414. The status is explicit because Frappe defaults to a cached 301.
website_redirects = [
	{
		"source": r"/\.well-known/oauth-protected-resource(/api/method/foss_agent_access\.mcp\.handle)?",
		"target": "/api/method/foss_agent_access.api.protected_resource_metadata",
		"redirect_http_status": 307,
	},
	{
		"source": r"/\.well-known/oauth-authorization-server",
		"target": "/api/method/foss_agent_access.api.authorization_server_metadata",
		"redirect_http_status": 307,
	},
]

# CORS headers for registered browser origins, on this app's routes only.
after_request = ["foss_agent_access.cors.add_headers", "foss_agent_access.pages.add_headers"]

# Token confinement (plan 6.1): our token is set aside on the MCP path only, and refused everywhere else.
before_request = ["foss_agent_access.auth.strip_bearer"]
auth_hooks = ["foss_agent_access.auth.authenticate"]

# Switching the module off revokes every grant (in the settings); removing the app revokes them too.
before_uninstall = ["foss_agent_access.setup.before_uninstall"]

# Log Settings deletes activity log rows older than 90 days (the administrator may change the days there).
default_log_clearing_doctypes = {"Agent Access Log": 90}

# A link in the portal menu of the website for every signed-in user.
portal_menu_items = [{"title": "Connected assistants", "route": "/assistant-connections", "role": ""}]
