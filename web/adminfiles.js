"use strict";

// The admin's "all uploads" panel, shared by /admin and the main page.
// Uses $, el, fmtSize and toast from the page's own script.

async function adminApi(path, body) {
	const r = await fetch(path, {
		method: body ? "POST" : "GET",
		headers: body ? { "Content-Type": "application/json" } : {},
		body: body ? JSON.stringify(body) : undefined,
	});
	const data = await r.json().catch(() => ({}));
	if (!r.ok) throw Object.assign(new Error(data.error || `HTTP ${r.status}`), { status: r.status });
	return data;
}

// Fills section and returns { load }. onSignedOut runs after signing out and
// when the server no longer accepts the session.
function adminPanel(section, onSignedOut) {
	const dateFmt = new Intl.DateTimeFormat("de-DE", { dateStyle: "short", timeStyle: "medium" });
	const fmtDate = (t) => dateFmt.format(new Date(t * 1000));
	const cronText = (c) => c ? `${fmtDate(c.time)}, ${c.numDeleted} gelöscht, ${c.errors} Fehler` : "noch nie";

	const api = async (path, body) => {
		try { return await adminApi(path, body); }
		catch (err) {
			if (err.status === 401) onSignedOut();
			throw err;
		}
	};

	const stats = el("div", { class: "stats" });
	const rows = el("tbody");
	const th = (text, cls = "") => el("th", { class: cls }, text);
	section.replaceChildren(
		el("div", { class: "section-head" },
			el("h2", {}, "Alle Uploads"),
			el("span", { class: "actions" },
				el("button", { type: "button", class: "btn btn-sm", onclick: cleanup }, "Aufräumen jetzt ausführen"),
				el("button", { type: "button", class: "btn btn-ghost btn-sm", onclick: logout }, "Abmelden"),
			),
		),
		stats,
		el("div", { class: "table-wrap" }, el("table", {},
			el("thead", {}, el("tr", {},
				th("ID"), th("Dateiname"), th("UUID", "hide-sm"), th("Zeit", "hide-sm"), th("Größe", "num"), th("CRC32", "hide-md"), th("", "num"))),
			rows,
		)),
	);

	function fileRow(f) {
		return el("tr", { class: f.deleted ? "deleted" : "" },
			el("td", { class: "mono" }, String(f.id)),
			el("td", { class: "fname" }, f.deleted ? f.filename : el("a", { href: f.url, target: "_blank", rel: "noopener" }, f.filename)),
			el("td", { class: "hide-sm mono uuid" }, f.owner || "–"),
			el("td", { class: "hide-sm" }, fmtDate(f.time)),
			el("td", { class: "num" }, f.deleted ? "gelöscht" : fmtSize(f.size)),
			el("td", { class: "hide-md mono" }, f.crc32.toString(16).padStart(8, "0")),
			el("td", { class: "num" }, f.deleted ? "" : el("span", { class: "actions" },
				f.inline ? downloadLink(f.url, f.filename) : "",
				el("button", { type: "button", class: "btn btn-ghost btn-sm btn-danger", onclick: (e) => remove(f, e.currentTarget) }, "Löschen"))),
		);
	}

	async function load() {
		const data = await api("/api/admin/uploads");
		const active = data.files.filter((f) => !f.deleted);
		const total = active.reduce((s, f) => s + f.size, 0);
		stats.replaceChildren(
			el("span", {}, "Aktiv: ", el("strong", {}, String(active.length))),
			el("span", {}, "Gesamt: ", el("strong", {}, String(data.files.length))),
			el("span", {}, "Belegt: ", el("strong", {}, fmtSize(total))),
			el("span", {}, "Letztes Aufräumen: ", el("strong", {}, cronText(data.cron))),
		);
		rows.replaceChildren(...data.files.map(fileRow));
	}

	async function remove(f, btn) {
		if (!confirm(`${f.filename} löschen?`)) return;
		btn.disabled = true;
		try { await api("/api/admin/delete", { id: f.id }); await load(); }
		catch (err) { btn.disabled = false; toast(err.message); }
	}

	async function cleanup() {
		try {
			const c = await api("/api/admin/cleanup", {});
			toast(`Aufgeräumt: ${c.numDeleted} gelöscht, ${c.errors} Fehler`);
			await load();
		} catch (err) { toast(err.message); }
	}

	async function logout() {
		try { await adminApi("/api/admin/logout", {}); } catch {}
		onSignedOut();
	}

	return { load };
}
