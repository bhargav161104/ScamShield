/*
 * ScamShield - shared front-end behaviour (no inline scripts anywhere).
 *   1. Mobile navigation toggle
 *   2. Form loading state (disables submit button while the server works)
 *   3. Character counters for textareas
 *   4. Decorative animated background (drifting "trust network" constellation)
 *   5. "Ethical hacker" falling code rain on a second background canvas
 */
(function () {
  "use strict";

  // 1. Mobile navigation toggle
  var toggle = document.querySelector("[data-nav-toggle]");
  var nav = document.querySelector("[data-nav]");
  if (toggle && nav) {
    var closeNav = function () {
      nav.classList.remove("is-open");
      toggle.setAttribute("aria-expanded", "false");
    };

    toggle.addEventListener("click", function () {
      var isOpen = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        closeNav();
      }
    });

    nav.addEventListener("click", function (event) {
      if (event.target && event.target.tagName === "A") {
        closeNav();
      }
    });

    window.addEventListener("resize", function () {
      if (window.innerWidth > 1040) {
        closeNav();
      }
    });
  }

  // 2. Loading state on submit (prevents accidental double submissions and
  //    shows a branded notice if the free-hosted backend is still waking up)
  var loadingForms = document.querySelectorAll("form[data-loading-form]");
  loadingForms.forEach(function (form) {
    form.addEventListener("submit", function (event) {
      var button = form.querySelector('button[type="submit"]');
      if (!button) {
        return;
      }
      if (form.dataset.submitting === "true" || button.dataset.loading === "true") {
        // Block a second submit (double click, Enter, or scripted re-submit):
        // the same POST must never be sent twice.
        event.preventDefault();
        return;
      }
      form.dataset.submitting = "true";
      button.dataset.loading = "true";
      button.dataset.originalText = button.textContent;
      var loadingText = button.getAttribute("data-loading-text") || "Working...";
      button.textContent = loadingText;
      button.disabled = true;
      var noticeTimer = window.setTimeout(function () {
        if (form.dataset.submitting === "true") {
          showSlowSubmitNotice();
        }
      }, 6000);
      // Keep the form submittable: a disabled submit button does not block
      // the submit event that is already in progress, and its name is unused.
      window.setTimeout(function () {
        if (!button.disabled) {
          return;
        }
        // Re-enable if the page is restored from the back/forward cache.
        window.addEventListener("pageshow", function onShow() {
          window.removeEventListener("pageshow", onShow);
          window.clearTimeout(noticeTimer);
          removeSlowSubmitNotice();
          form.dataset.submitting = "false";
          restoreButton(button);
        });
      }, 0);
    });
  });

  function showSlowSubmitNotice() {
    if (document.querySelector("[data-slow-submit-overlay]")) {
      return;
    }
    var overlay = document.createElement("div");
    overlay.className = "slow-submit-overlay";
    overlay.setAttribute("data-slow-submit-overlay", "");
    overlay.setAttribute("role", "status");
    overlay.setAttribute("aria-live", "polite");

    var card = document.createElement("div");
    card.className = "slow-submit-card";

    var brand = document.createElement("p");
    brand.className = "slow-submit-brand";
    brand.appendChild(document.createTextNode("Scam"));
    var brandAccent = document.createElement("span");
    brandAccent.textContent = "Shield";
    brand.appendChild(brandAccent);

    var spinner = document.createElement("div");
    spinner.className = "slow-submit-spinner";
    spinner.setAttribute("aria-hidden", "true");

    var title = document.createElement("p");
    title.className = "slow-submit-title";
    title.textContent = "Waking up ScamShield… Please wait.";

    var text = document.createElement("p");
    text.className = "slow-submit-text";
    text.textContent = "Your form was submitted once. Please do not refresh, close this tab or press submit again while the secure free-hosted backend finishes starting.";

    card.appendChild(brand);
    card.appendChild(spinner);
    card.appendChild(title);
    card.appendChild(text);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
  }

  function removeSlowSubmitNotice() {
    var existing = document.querySelector("[data-slow-submit-overlay]");
    if (existing && existing.parentNode) {
      existing.parentNode.removeChild(existing);
    }
  }

  function restoreButton(button) {
    if (button.dataset.loading !== "true") {
      return;
    }
    button.disabled = false;
    button.textContent = button.dataset.originalText || button.textContent;
    button.dataset.loading = "false";
  }

  // 3. Character counters (e.g. textarea#message-input + [data-char-counter])
  var counters = document.querySelectorAll("[data-char-counter]");
  counters.forEach(function (counter) {
    var target = document.getElementById(counter.getAttribute("data-char-counter"));
    if (!target) {
      return;
    }
    var max = target.getAttribute("maxlength");
    var update = function () {
      var length = target.value.length;
      counter.textContent = max ? length + " / " + max : String(length);
    };
    target.addEventListener("input", update);
    update();
  });

  // 4. Decorative background network on <canvas data-bg-network>
  //    Drifting nodes joined by faint lines; moving the pointer briefly links
  //    nearby nodes to it (like a scan). Pauses in hidden tabs, draws a single
  //    static frame when the user prefers reduced motion.
  var bgCanvas = document.querySelector("[data-bg-network]");
  if (bgCanvas && bgCanvas.getContext) {
    var ctx = bgCanvas.getContext("2d");
    var reduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    var width = 0;
    var height = 0;
    var nodes = [];
    var rafId = null;
    var pointer = { x: -9999, y: -9999, active: false };
    var LINK_DISTANCE = 150;
    var POINTER_DISTANCE = 190;

    var resizeCanvas = function () {
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      bgCanvas.width = Math.round(width * dpr);
      bgCanvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      var target = Math.max(22, Math.min(64, Math.round((width * height) / 28000)));
      if (width < 640) {
        target = Math.min(target, 26);
      }
      if (nodes.length > target) {
        nodes.length = target;
      }
      while (nodes.length < target) {
        nodes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.32,
          vy: (Math.random() - 0.5) * 0.32,
          r: Math.random() * 1.6 + 0.9,
          tone: Math.random() < 0.28 ? "teal" : "blue"
        });
      }
      nodes.forEach(function (node) {
        node.x = Math.min(Math.max(node.x, 0), width);
        node.y = Math.min(Math.max(node.y, 0), height);
      });
    };

    var drawNetwork = function () {
      ctx.clearRect(0, 0, width, height);

      for (var i = 0; i < nodes.length; i++) {
        var a = nodes[i];

        for (var j = i + 1; j < nodes.length; j++) {
          var b = nodes[j];
          var dx = a.x - b.x;
          var dy = a.y - b.y;
          var dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < LINK_DISTANCE) {
            var alpha = (1 - dist / LINK_DISTANCE) * 0.32;
            ctx.strokeStyle = "rgba(63, 169, 255, " + alpha.toFixed(3) + ")";
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }

        if (pointer.active) {
          var pdx = a.x - pointer.x;
          var pdy = a.y - pointer.y;
          var pdist = Math.sqrt(pdx * pdx + pdy * pdy);
          if (pdist < POINTER_DISTANCE) {
            var pAlpha = (1 - pdist / POINTER_DISTANCE) * 0.55;
            ctx.strokeStyle = "rgba(38, 224, 176, " + pAlpha.toFixed(3) + ")";
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.stroke();
          }
        }

        // soft halo then bright core
        ctx.fillStyle = a.tone === "teal" ? "rgba(38, 224, 176, 0.16)" : "rgba(63, 169, 255, 0.16)";
        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r * 3.2, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = a.tone === "teal" ? "rgba(38, 224, 176, 0.85)" : "rgba(110, 190, 255, 0.85)";
        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    var stepNetwork = function () {
      for (var i = 0; i < nodes.length; i++) {
        var node = nodes[i];
        node.x += node.vx;
        node.y += node.vy;
        if (node.x < -20) { node.x = width + 20; }
        if (node.x > width + 20) { node.x = -20; }
        if (node.y < -20) { node.y = height + 20; }
        if (node.y > height + 20) { node.y = -20; }
      }
      drawNetwork();
      rafId = window.requestAnimationFrame(stepNetwork);
    };

    var startNetwork = function () {
      if (rafId === null && !reduceMotion) {
        rafId = window.requestAnimationFrame(stepNetwork);
      }
    };

    var stopNetwork = function () {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
    };

    resizeCanvas();
    if (reduceMotion) {
      drawNetwork();
    } else {
      // Draw one frame immediately, then animate.
      drawNetwork();
      startNetwork();

      window.addEventListener("pointermove", function (event) {
        pointer.x = event.clientX;
        pointer.y = event.clientY;
        pointer.active = true;
      }, { passive: true });
      window.addEventListener("pointerleave", function () {
        pointer.active = false;
      });
      window.addEventListener("blur", function () {
        pointer.active = false;
      });
    }

    var resizeTimer = null;
    window.addEventListener("resize", function () {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(function () {
        resizeCanvas();
        if (reduceMotion || document.hidden) {
          drawNetwork();
        }
      }, 120);
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        stopNetwork();
      } else {
        startNetwork();
      }
    });
  }

  // 5. "Ethical hacker" falling code rain on <canvas data-bg-code>
  //    Low-opacity columns of glyphs falling down the backdrop. Paused in
  //    hidden tabs; draws a single static frame when reduced motion is on.
  var codeCanvas = document.querySelector("[data-bg-code]");
  if (codeCanvas && codeCanvas.getContext) {
    var codeCtx = codeCanvas.getContext("2d");
    var codeReduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    var GLYPHS = "01<>/{}[]#$%&*+=ABCDEF";
    var CODE_FONT_SIZE = 14;
    var CODE_TRAIL = 5;
    var CODE_COLUMN_GAP = 18;
    var codeWidth = 0;
    var codeHeight = 0;
    var columns = [];
    var codeTimer = null;

    var randomGlyph = function () {
      return GLYPHS.charAt(Math.floor(Math.random() * GLYPHS.length));
    };

    var seedColumns = function () {
      var count = Math.max(12, Math.min(90, Math.floor(codeWidth / CODE_COLUMN_GAP)));
      var rows = Math.max(1, Math.ceil(codeHeight / CODE_FONT_SIZE));
      columns = [];
      for (var i = 0; i < count; i++) {
        columns.push({
          x: i * CODE_COLUMN_GAP + 4,
          y: Math.random() * rows,
          speed: 0.35 + Math.random() * 0.75,
          rows: rows,
          tone: Math.random() < 0.3 ? "teal" : "blue",
          glyphs: [],
          lastRow: null
        });
      }
    };

    var resizeCodeCanvas = function () {
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      codeWidth = window.innerWidth;
      codeHeight = window.innerHeight;
      codeCanvas.width = Math.round(codeWidth * dpr);
      codeCanvas.height = Math.round(codeHeight * dpr);
      codeCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
      codeCtx.font = CODE_FONT_SIZE + "px ui-monospace, Consolas, monospace";
      codeCtx.textBaseline = "top";
      seedColumns();
    };

    var drawCodeColumn = function (col) {
      for (var t = 0; t < CODE_TRAIL; t++) {
        var glyph = col.glyphs[t];
        if (!glyph) {
          continue;
        }
        var rowIndex = Math.floor(col.y) - t;
        if (rowIndex < 0) {
          continue;
        }
        var y = rowIndex * CODE_FONT_SIZE;
        if (y > codeHeight) {
          continue;
        }
        var fade = 1 - t / CODE_TRAIL;
        if (t === 0) {
          codeCtx.fillStyle = "rgba(196, 255, 238, " + (0.75 * fade).toFixed(3) + ")";
        } else if (col.tone === "teal") {
          codeCtx.fillStyle = "rgba(38, 224, 176, " + (0.5 * fade).toFixed(3) + ")";
        } else {
          codeCtx.fillStyle = "rgba(63, 169, 255, " + (0.5 * fade).toFixed(3) + ")";
        }
        codeCtx.fillText(glyph, col.x, y);
      }
    };

    var tickCode = function () {
      codeCtx.clearRect(0, 0, codeWidth, codeHeight);
      for (var i = 0; i < columns.length; i++) {
        var col = columns[i];
        col.y += col.speed;
        var row = Math.floor(col.y);
        if (row !== col.lastRow) {
          col.lastRow = row;
          col.glyphs.unshift(randomGlyph());
          if (col.glyphs.length > CODE_TRAIL) {
            col.glyphs.length = CODE_TRAIL;
          }
        }
        if (row - CODE_TRAIL > col.rows) {
          col.y = -Math.random() * 10 - 1;
          col.speed = 0.35 + Math.random() * 0.75;
          col.lastRow = Math.floor(col.y);
          col.glyphs = [];
        }
        drawCodeColumn(col);
      }
    };

    var paintStaticCode = function () {
      codeCtx.clearRect(0, 0, codeWidth, codeHeight);
      for (var i = 0; i < columns.length; i++) {
        var col = columns[i];
        col.y = Math.floor(Math.random() * col.rows);
        col.lastRow = Math.floor(col.y);
        col.glyphs = [];
        for (var g = 0; g < CODE_TRAIL; g++) {
          col.glyphs.push(randomGlyph());
        }
        drawCodeColumn(col);
      }
    };

    var startCode = function () {
      if (codeTimer === null && !codeReduceMotion) {
        codeTimer = window.setInterval(tickCode, 95);
      }
    };

    var stopCode = function () {
      if (codeTimer !== null) {
        window.clearInterval(codeTimer);
        codeTimer = null;
      }
    };

    resizeCodeCanvas();
    if (codeReduceMotion) {
      paintStaticCode();
    } else {
      tickCode();
      startCode();
    }

    var codeResizeTimer = null;
    window.addEventListener("resize", function () {
      window.clearTimeout(codeResizeTimer);
      codeResizeTimer = window.setTimeout(function () {
        resizeCodeCanvas();
        if (codeReduceMotion || document.hidden) {
          paintStaticCode();
        } else {
          tickCode();
        }
      }, 150);
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        stopCode();
      } else {
        startCode();
      }
    });
  }
})();
