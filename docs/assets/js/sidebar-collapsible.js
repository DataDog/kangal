// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Keep closed sidebar sections out of the tab order and the accessibility tree.
// A closed section only has a grid height of zero, so its links stay focusable.
// For each collapsible trigger, this script syncs the content element with the
// trigger data-state: "inert" when closed, and aria-expanded on the trigger.
// It also covers the nested sections of the theme (sidebar_section.html).
(function () {
  var TRIGGER = 'button[data-slot="collapsible-trigger"]';

  function contentOf(trigger) {
    var next = trigger.nextElementSibling;
    if (next && next.getAttribute("data-slot") === "collapsible-content") return next;
    return null;
  }

  function sync(trigger) {
    var content = contentOf(trigger);
    if (!content) return;
    var open = trigger.getAttribute("data-state") === "open";
    if (open) {
      content.removeAttribute("inert");
    } else {
      content.setAttribute("inert", "");
    }
    trigger.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function start() {
    var triggers = document.querySelectorAll(TRIGGER);
    for (var i = 0; i < triggers.length; i++) sync(triggers[i]);

    if (!window.MutationObserver) return;
    var observer = new MutationObserver(function (mutations) {
      for (var j = 0; j < mutations.length; j++) {
        var target = mutations[j].target;
        if (target.matches && target.matches(TRIGGER)) sync(target);
      }
    });
    for (var k = 0; k < triggers.length; k++) {
      observer.observe(triggers[k], { attributes: true, attributeFilter: ["data-state"] });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
