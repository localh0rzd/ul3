"use strict";

const $ = (s) => document.querySelector(s);

function el(tag, props = {}, ...children) {
	const e = document.createElement(tag);
	for (const [k, v] of Object.entries(props)) {
		if (k === "class") e.className = v;
		else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
		else e[k] = v;
	}
	for (const c of children) if (c != null) e.append(c);
	return e;
}

const fmtSize = (n) => {
	if (!n) return "–";
	const u = ["B", "KB", "MB", "GB"]; let i = 0;
	while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
	return `${n.toFixed(i && n < 10 ? 1 : 0)} ${u[i]}`;
};
let toastTimer;
function toast(msg) {
	const t = $("#toast"); t.textContent = msg; t.classList.add("show");
	clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), 2200);
}

function showLogin() {
	$("#panel").hidden = true; $("#login-card").hidden = false;
}

const panel = adminPanel($("#panel"), showLogin);

async function load() {
	await panel.load();
	$("#login-card").hidden = true;
	$("#panel").hidden = false;
}

$("#login").addEventListener("submit", async (e) => {
	e.preventDefault();
	$("#login-msg").textContent = "Prüfe…";
	try {
		await adminApi("/api/admin/login", { password: $("#pw").value });
		$("#pw").value = "";
		await load();
		$("#login-msg").textContent = "";
	}
	catch (err) { $("#login-msg").textContent = err.message; }
});

try { sessionStorage.removeItem("ul3-admin"); } catch {} // password kept there by older versions
load().catch(() => {}); // signed in already if the session cookie is still valid
