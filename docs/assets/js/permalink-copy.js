// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Copy-on-click for heading permalinks
(function () {
  function onReady(fn) {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', fn);
    } else {
      fn();
    }
  }

  onReady(function () {
    var selector = 'h1 a[href^="#"], h2 a[href^="#"], h3 a[href^="#"], h4 a[href^="#"], h5 a[href^="#"], h6 a[href^="#"]';
    var anchors = document.querySelectorAll(selector);
    anchors.forEach(function (a) {
      a.addEventListener('click', function (e) {
        // If user is holding a modifier, let default behavior happen
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
          return;
        }
        e.preventDefault();
        try {
          var id = a.getAttribute('href') || '';
          var url = window.location.origin + window.location.pathname + id;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(url).then(function () {
              a.setAttribute('data-copied', 'true');
              window.setTimeout(function () {
                a.removeAttribute('data-copied');
              }, 1200);
            });
          } else {
            // Fallback: use location hash update
            window.location.hash = id.replace('#', '');
          }
        } catch (_) {
          // Best-effort: ignore
        }
      });
    });
  });
})();


