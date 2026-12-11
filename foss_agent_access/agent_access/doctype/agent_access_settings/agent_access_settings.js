frappe.ui.form.on("Agent Access Settings", {
	refresh(frm) {
		frm.add_custom_button(__("Connected assistants"), () => {
			window.open("/assistant-connections");
		});
	},
});
