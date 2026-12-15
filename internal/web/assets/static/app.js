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

// A choice among many names is a text field (pick.go): this makes it a
// combobox. Once three characters are typed it asks the panel for the
// matching names and shows them in a list under the field; the arrows move in
// the list, Enter takes a name, Escape closes it. The field may hold any text:
// the server checks the name. The value the form sends is in a hidden field,
// since a choice that is not a name (such as "No group") shows a text of its
// own.
(function () {
	"use strict";

	var MIN = 3;
	var DELAY = 250;

	function runes(s) {
		return Array.from(s).length;
	}

	function setup(input) {
		var box = input.closest(".pick");
		var list = document.getElementById(input.id + "-list");
		var note = document.getElementById(input.id + "-note");
		var status = document.getElementById(input.id + "-status");
		if (!box || !list || !note || !status) {
			return;
		}
		var fixed = Array.prototype.map.call(list.children, function (li) {
			return { value: li.getAttribute("data-value"), label: li.textContent, fixed: true };
		});
		var hidden = document.createElement("input");
		hidden.type = "hidden";
		hidden.name = input.name;
		hidden.value = input.value;
		input.removeAttribute("name");
		box.appendChild(hidden);
		fixed.forEach(function (f) {
			if (f.value !== "" && f.value === input.value) {
				input.value = f.label;
			}
		});
		input.setAttribute("role", "combobox");
		input.setAttribute("aria-autocomplete", "list");
		input.setAttribute("aria-expanded", "false");
		input.setAttribute("aria-controls", list.id);

		var options = [];
		var active = -1;
		var timer = 0;
		var seq = 0;
		var ctrl = null;

		function say(text) {
			note.textContent = text;
			note.hidden = text === "";
		}

		function close() {
			clearTimeout(timer);
			list.hidden = true;
			input.setAttribute("aria-expanded", "false");
			input.removeAttribute("aria-activedescendant");
			active = -1;
			say("");
		}

		// show lists the fixed choices, then the names found.
		function show(found, message) {
			options = fixed.concat(found);
			active = -1;
			input.removeAttribute("aria-activedescendant");
			list.textContent = "";
			options.forEach(function (o, i) {
				var li = document.createElement("li");
				li.id = input.id + "-opt-" + i;
				li.setAttribute("role", "option");
				li.setAttribute("aria-selected", "false");
				li.setAttribute("dir", "auto");
				if (o.fixed) {
					li.setAttribute("data-fixed", "");
				}
				li.textContent = o.label;
				list.appendChild(li);
			});
			say(message);
			if (options.length === 0) {
				list.hidden = true;
				input.setAttribute("aria-expanded", "false");
			} else {
				list.hidden = false;
				input.setAttribute("aria-expanded", "true");
			}
		}

		function move(step) {
			if (options.length === 0) {
				return;
			}
			active = active < 0 && step < 0 ? options.length - 1 : (active + step + options.length) % options.length;
			Array.prototype.forEach.call(list.children, function (li, i) {
				li.setAttribute("aria-selected", i === active ? "true" : "false");
			});
			var li = list.children[active];
			input.setAttribute("aria-activedescendant", li.id);
			li.scrollIntoView({ block: "nearest" });
		}

		function choose(i) {
			var o = options[i];
			input.value = o.fixed ? o.label : o.value;
			hidden.value = o.value;
			close();
		}

		function search() {
			var q = input.value.trim();
			if (ctrl) {
				ctrl.abort();
				ctrl = null;
			}
			if (runes(q) < MIN) {
				if (fixed.length > 0 && document.activeElement === input) {
					show([], "");
				} else {
					close();
				}
				return;
			}
			var mine = ++seq;
			var url = input.getAttribute("data-pick-url");
			url += (url.indexOf("?") < 0 ? "?" : "&") + "q=" + encodeURIComponent(q);
			ctrl = typeof AbortController === "function" ? new AbortController() : null;
			fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" }, signal: ctrl ? ctrl.signal : undefined })
				.then(function (r) {
					if (!r.ok) {
						throw new Error(String(r.status));
					}
					return r.json();
				})
				.then(function (ans) {
					if (mine !== seq || document.activeElement !== input) {
						return;
					}
					var found = (ans.items || []).map(function (it) {
						return { value: it.value, label: it.label, fixed: false };
					});
					var msg = found.length === 0 ? box.getAttribute("data-none") : ans.more ? box.getAttribute("data-more") : "";
					show(found, msg);
					status.textContent = box.getAttribute("data-some").replace("%d", String(found.length)) + (ans.more ? " " + box.getAttribute("data-more") : "");
				})
				.catch(function (err) {
					if (mine !== seq || (err && err.name === "AbortError")) {
						return;
					}
					show([], box.getAttribute("data-fail"));
					status.textContent = box.getAttribute("data-fail");
				});
		}

		input.addEventListener("input", function () {
			hidden.value = input.value;
			clearTimeout(timer);
			timer = setTimeout(search, DELAY);
		});

		input.addEventListener("keydown", function (e) {
			var open = !list.hidden;
			switch (e.key) {
				case "ArrowDown":
				case "ArrowUp":
					e.preventDefault();
					if (!open) {
						search();
					} else {
						move(e.key === "ArrowDown" ? 1 : -1);
					}
					break;
				case "Enter":
					if (open && active >= 0) {
						e.preventDefault();
						choose(active);
					}
					break;
				case "Escape":
					if (open || !note.hidden) {
						e.preventDefault();
						close();
					}
					break;
				case "Tab":
					close();
					break;
			}
		});

		input.addEventListener("blur", close);

		// A click on the list must not take the focus from the field first.
		list.addEventListener("mousedown", function (e) {
			e.preventDefault();
		});
		list.addEventListener("click", function (e) {
			var li = e.target.closest("li[role=option]");
			if (li) {
				choose(Array.prototype.indexOf.call(list.children, li));
			}
		});
	}

	document.querySelectorAll("input[data-pick-url]").forEach(setup);
})();
