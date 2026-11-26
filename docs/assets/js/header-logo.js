// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

function hideThemeLogos(scope) {
  var root = scope || document;
  var logoCandidates = root.querySelectorAll(
    [
      ".md-header__button.md-logo",
      ".md-logo",
      ".navbar-brand img",
      ".navbar-brand svg",
      "header .logo img",
      "header .logo svg",
      ".site-logo img",
      ".site-logo svg",
      ".navbar .logo img",
      ".navbar .logo svg",
      "header svg[aria-label='logo']",
      "header [class*='logo'] svg",
      "header [class*='logo'] img",
      "header [class*='brand'] svg",
      "header [class*='brand'] img",
    ].join(",")
  );
  for (var l = 0; l < logoCandidates.length; l++) {
    var el = logoCandidates[l];
    if (el.getAttribute && el.getAttribute("data-kangal-logo") !== null) continue;
    el.style.display = "none";
  }
}

document.addEventListener("DOMContentLoaded", function () {
  // Try a set of common brand/title selectors first (Material, base, custom themes)
  var selectors = [
    ".md-header__title",
    ".md-header-nav__title",
    ".navbar-brand",
    ".sidebar .brand",
    "header .brand",
    ".site-name",
    ".docs-title",
    ".sidebar .site-name",
    ".logo",
    ".site-logo",
  ];

  var titleEl = null;
  for (var i = 0; i < selectors.length; i++) {
    var cand = document.querySelector(selectors[i]);
    if (cand) {
      titleEl = cand;
      break;
    }
  }

  // Fallback: find an element whose text is exactly "Kangal"
  if (!titleEl) {
    var all = document.querySelectorAll("header, .sidebar, .md-header, .navbar, .site-header, nav");
    outer: for (var j = 0; j < all.length; j++) {
      var container = all[j];
      var nodes = container.querySelectorAll("a, div, span, h1, h2");
      for (var k = 0; k < nodes.length; k++) {
        var n = nodes[k];
        if ((n.textContent || "").trim() === "Kangal") {
          titleEl = n;
          break outer;
        }
      }
    }
  }

  if (!titleEl) return;

  hideThemeLogos(document);

  // Avoid duplicate insertion on hot reload or re-renders
  if (titleEl.querySelector("img[data-kangal-logo]")) return;

  var img = document.createElement("img");
  // Use the same URL as the <link rel="icon"> so path resolution works on all subpages
  var fav = document.querySelector("link[rel~='icon']");
  var iconUrl = fav && fav.href ? fav.href : "kangal.png";
  img.src = iconUrl;
  img.alt = "Kangal";
  // No width/height attributes: header-logo.css sets the height and the
  // image keeps its own (non-square) ratio.
  img.style.marginRight = "6px";
  img.style.verticalAlign = "middle";
  img.setAttribute("data-kangal-logo", "");

  if (titleEl.firstChild) {
    titleEl.insertBefore(img, titleEl.firstChild);
  } else {
    titleEl.appendChild(img);
  }

  // After inserting our logo, hide any sibling SVGs/images or decorative spans adjacent to the title
  ;(function hideSiblings() {
    // Images/SVGs except our injected one
    var sibIcons = titleEl.querySelectorAll("svg, img:not([data-kangal-logo])");
    for (var s = 0; s < sibIcons.length; s++) {
      sibIcons[s].style.display = "none";
    }
    // Decorative text marks like //, |, —, etc., often wrapped in spans
    var sibSpans = titleEl.querySelectorAll("span, i, b, strong");
    for (var t = 0; t < sibSpans.length; t++) {
      var txt = (sibSpans[t].textContent || "").trim();
      if (txt && txt.length <= 3 && /^[\\/|—_\-]+$/.test(txt)) {
        sibSpans[t].style.display = "none";
      }
      // Collapse spans that use utility classes like size-8 flex flex-row justify-center items-center
      var cls = sibSpans[t].className || "";
      if (
        typeof cls === "string" &&
        cls.indexOf("size-8") !== -1 &&
        cls.indexOf("flex") !== -1 &&
        cls.indexOf("items-center") !== -1
      ) {
        sibSpans[t].style.display = "none";
        sibSpans[t].style.width = "0";
        sibSpans[t].style.height = "0";
        sibSpans[t].style.margin = "0";
        sibSpans[t].style.padding = "0";
      }
    }
  })();

  // In case the theme re-renders header after load (hot reload/hydration), observe changes
  var header = document.querySelector("header, .md-header, .site-header, .navbar");
  if (header && window.MutationObserver) {
    var observer = new MutationObserver(function (mutations) {
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === "childList" || m.type === "attributes") {
          hideThemeLogos(header);
        }
      }
    });
    observer.observe(header, { childList: true, subtree: true, attributes: true });
  }

  // Last-resort periodic sweep for a short period
  var sweeps = 0;
  var interval = setInterval(function () {
    hideThemeLogos(document);
    sweeps++;
    if (sweeps > 10) clearInterval(interval);
  }, 500);
});


