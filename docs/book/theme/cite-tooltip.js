/* Offline hover/focus/Escape accessible citation popover for the Elysia OS book. */
(function () {
  "use strict";

  var registry = Object.create(null);

  function loadRegistry() {
    var nodes = document.querySelectorAll("script.elysia-cite-data");
    for (var i = 0; i < nodes.length; i++) {
      try {
        var parsed = JSON.parse(nodes[i].textContent || "{}");
        var keys = Object.keys(parsed);
        for (var j = 0; j < keys.length; j++) {
          registry[keys[j]] = parsed[keys[j]];
        }
      } catch (_err) {
        /* Ignore malformed embedded JSON safely. */
      }
    }
  }

  function ensurePopover() {
    var pop = document.getElementById("elysia-cite-popover");
    if (!pop) {
      pop = document.createElement("div");
      pop.id = "elysia-cite-popover";
      pop.setAttribute("role", "tooltip");
      pop.setAttribute("aria-hidden", "true");
      document.body.appendChild(pop);
    }
    return pop;
  }

  function hidePopover() {
    var pop = document.getElementById("elysia-cite-popover");
    if (pop) {
      pop.style.display = "none";
      pop.setAttribute("aria-hidden", "true");
    }
  }

  function appendLine(parent, cls, text) {
    if (!text) return;
    var el = document.createElement("div");
    el.className = cls;
    el.textContent = text;
    parent.appendChild(el);
  }

  function showPopover(target) {
    var key = target.getAttribute("data-cite-key");
    var entry = key ? registry[key] : null;
    if (!entry) return;

    var pop = ensurePopover();
    while (pop.firstChild) pop.removeChild(pop.firstChild);

    appendLine(pop, "cite-title", entry.title + (entry.year ? " (" + entry.year + ")" : ""));
    var meta = entry.attribution || entry.author || "";
    if (entry.doi) {
      meta += (meta ? " · " : "") + "DOI: " + entry.doi;
    } else if (entry.doi_waiver) {
      meta += (meta ? " · " : "") + entry.doi_waiver;
    }
    appendLine(pop, "cite-meta", meta);
    appendLine(pop, "cite-summary", entry.summary);
    appendLine(pop, "cite-license", entry.license);

    pop.style.display = "block";
    pop.setAttribute("aria-hidden", "false");

    var rect = target.getBoundingClientRect();
    var top = rect.bottom + 6;
    var left = Math.min(Math.max(8, rect.left), Math.max(8, window.innerWidth - 430));
    if (top + pop.offsetHeight > window.innerHeight - 8) {
      top = Math.max(8, rect.top - pop.offsetHeight - 6);
    }
    pop.style.top = top + "px";
    pop.style.left = left + "px";
  }

  function init() {
    loadRegistry();
    document.addEventListener("mouseover", function (ev) {
      if (ev.target && ev.target.classList && ev.target.classList.contains("elysia-cite")) {
        showPopover(ev.target);
      }
    });
    document.addEventListener("mouseout", function (ev) {
      if (ev.target && ev.target.classList && ev.target.classList.contains("elysia-cite")) {
        hidePopover();
      }
    });
    document.addEventListener("focusin", function (ev) {
      if (ev.target && ev.target.classList && ev.target.classList.contains("elysia-cite")) {
        showPopover(ev.target);
      }
    });
    document.addEventListener("focusout", function (ev) {
      if (ev.target && ev.target.classList && ev.target.classList.contains("elysia-cite")) {
        hidePopover();
      }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") hidePopover();
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
