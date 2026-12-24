(function () {
  function paintIcons(root) {
    if (!window.lucide || typeof lucide.createIcons !== "function") return;
    lucide.createIcons({
      root: root || document,
      attrs: {
        "stroke-width": 1.75,
        "aria-hidden": "true"
      }
    });
  }

  paintIcons();

  var toggle = document.querySelector(".nav-toggle");
  var nav = document.querySelector(".site-nav");

  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      var icon = toggle.querySelector("[data-lucide], .lucide");
      if (icon) {
        var next = document.createElement("i");
        next.setAttribute("data-lucide", open ? "x" : "menu");
        next.className = "size-4";
        icon.replaceWith(next);
        paintIcons(toggle);
      }
    });
  }

  var ledger = document.querySelector(".ledger");
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (ledger && !reduceMotion) {
    var rows = ledger.querySelectorAll("li");
    ledger.classList.add("is-revealing");
    rows.forEach(function (row, index) {
      window.setTimeout(function () {
        row.classList.add("is-in");
      }, 90 + index * 110);
    });
  }

  function setCopyLabel(button, label, iconName) {
    button.replaceChildren();
    var icon = document.createElement("i");
    icon.setAttribute("data-lucide", iconName);
    icon.className = "size-3.5";
    button.appendChild(icon);
    button.appendChild(document.createTextNode(label));
    paintIcons(button);
  }

  function escapeHtml(text) {
    return text.replace(/[&<>"']/g, function (ch) {
      return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch];
    });
  }

  function token(className, text) {
    return '<span class="' + className + '">' + escapeHtml(text) + "</span>";
  }

  function highlightShellLine(line) {
    if (/^\s*#/.test(line)) return token("hljs-comment", line);
    var match = line.match(/^(\s*)(\S+)(.*)$/);
    if (!match) return escapeHtml(line);
    var html = escapeHtml(match[1]) + token("hljs-title", match[2]);
    var rest = match[3];
    var pattern = /("[^"]*"|'[^']*'|\s+|--?[A-Za-z0-9][\w.-]*|[^\s]+)/g;
    var part;
    while ((part = pattern.exec(rest))) {
      var value = part[0];
      if (/^\s+$/.test(value)) html += value;
      else if (value.charAt(0) === '"' || value.charAt(0) === "'") html += token("hljs-string", value);
      else if (value.charAt(0) === "-") html += token("hljs-attr", value);
      else html += escapeHtml(value);
    }
    return html;
  }

  function highlightShell(block) {
    var source = block.textContent;
    block.classList.add("hljs");
    block.innerHTML = source.split("\n").map(highlightShellLine).join("\n");
  }

  document.querySelectorAll(".code-block pre code").forEach(function (block) {
    if (block.classList.contains("language-bash") || block.classList.contains("language-shell")) {
      highlightShell(block);
      return;
    }
    if (window.hljs && typeof hljs.highlightElement === "function") {
      hljs.highlightElement(block);
    }
  });

  document.querySelectorAll(".code-block").forEach(function (block) {
    var pre = block.querySelector("pre");
    if (!pre) return;

    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy-btn";
    setCopyLabel(button, "Copy", "copy");
    button.addEventListener("click", function () {
      var text = pre.innerText;
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        setCopyLabel(button, "Select the code to copy", "copy");
        return;
      }
      var copied = function () {
        setCopyLabel(button, "Copied", "check");
        window.setTimeout(function () {
          setCopyLabel(button, "Copy", "copy");
        }, 1600);
      };
      var fallback = function () {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.left = "-9999px";
        document.body.appendChild(area);
        area.select();
        try {
          if (document.execCommand("copy")) {
            copied();
          } else {
            setCopyLabel(button, "Copy failed", "copy");
          }
        } catch (err) {
          setCopyLabel(button, "Copy failed", "copy");
        }
        document.body.removeChild(area);
      };
      navigator.clipboard.writeText(text).then(copied, fallback);
    });
    block.appendChild(button);
  });
})();
