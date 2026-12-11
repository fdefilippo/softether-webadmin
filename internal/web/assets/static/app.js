// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// Every action of the panel is a classic POST form: the page waits for the
// daemon, which waits for the VPN Server. While it waits, a veil with a
// spinner covers the page, the rest of the page is inert (no clicks, no
// keyboard), a polite live region says so, and no other form is sent (a
// second submit would repeat the action). Without this script the forms work
// the same, only without the veil.
(function () {
	"use strict";

	var busy = false;

	function isPost(form) {
		return (form.getAttribute("method") || "").toLowerCase() === "post";
	}

	// The page parts made inert: everything but the veil and the live region.
	function parts() {
		var out = [];
		for (var el = document.body.firstElementChild; el; el = el.nextElementSibling) {
			if (el.id !== "busy" && el.id !== "busy-status" && el.tagName !== "SCRIPT") {
				out.push(el);
			}
		}
		return out;
	}

	function show() {
		var veil = document.getElementById("busy");
		if (veil) {
			veil.hidden = false;
		}
		var live = document.getElementById("busy-status");
		if (live) {
			live.textContent = live.getAttribute("data-text");
		}
		// After the submit event: the form data is built once the event is
		// over, and the pressed button must still be part of it.
		setTimeout(function () {
			parts().forEach(function (el) {
				el.inert = true;
			});
		}, 0);
	}

	function hide() {
		busy = false;
		var veil = document.getElementById("busy");
		if (veil) {
			veil.hidden = true;
		}
		var live = document.getElementById("busy-status");
		if (live) {
			live.textContent = "";
		}
		parts().forEach(function (el) {
			el.inert = false;
		});
		document.querySelectorAll("form[aria-busy]").forEach(function (f) {
			f.removeAttribute("aria-busy");
		});
	}

	document.addEventListener("submit", function (e) {
		var form = e.target;
		if (e.defaultPrevented || !(form instanceof HTMLFormElement) || !isPost(form)) {
			return;
		}
		if (busy) {
			e.preventDefault();
			return;
		}
		busy = true;
		form.setAttribute("aria-busy", "true");
		show();
	});

	// Back and forward may show the page again from the browser's cache, as
	// it was when it was left: with the veil on.
	window.addEventListener("pageshow", function (e) {
		if (e.persisted) {
			hide();
		}
	});
})();
