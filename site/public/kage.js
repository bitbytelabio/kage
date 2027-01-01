(function () {
  function copyText(text, btn) {
    var done = function () {
      var prev = btn.dataset.label || btn.textContent;
      btn.dataset.label = prev;
      btn.textContent = "Copied";
      btn.dataset.copied = "true";
      window.setTimeout(function () {
        btn.textContent = prev;
        delete btn.dataset.copied;
      }, 1600);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(fallback);
    } else {
      fallback();
    }
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        done();
      } catch (_e) {}
      document.body.removeChild(ta);
    }
  }

  // Direct copy buttons (hero install, terminal blocks, tabs, install cards).
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      copyText(btn.getAttribute("data-copy") || "", btn);
    });
  });

  // Auto-add copy buttons to rendered guide code blocks.
  document.querySelectorAll(".prose pre").forEach(function (pre) {
    if (pre.parentElement && pre.parentElement.classList.contains("code-wrap")) return;
    var wrap = document.createElement("div");
    wrap.className = "code-wrap";
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "code-copy-btn";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code block");
    btn.addEventListener("click", function () {
      var code = pre.querySelector("code");
      copyText((code ? code.textContent : pre.textContent) || "", btn);
    });
    wrap.appendChild(btn);
  });

  // Hero video playback control with prefers-reduced-motion handling.
  var video = document.getElementById("kage-hero-video");
  var vbtn = document.getElementById("kage-video-toggle");
  if (video && vbtn) {
    var rm = window.matchMedia("(prefers-reduced-motion: reduce)");
    var sync = function () {
      var playing = !video.paused && !video.ended;
      vbtn.textContent = playing ? "Pause" : "Play";
      vbtn.setAttribute("aria-pressed", playing ? "true" : "false");
      vbtn.setAttribute("aria-label", playing ? "Pause intro video" : "Play intro video");
    };
    video.removeAttribute("controls");
    video.addEventListener("play", sync);
    video.addEventListener("pause", sync);
    video.addEventListener("ended", sync);
    vbtn.addEventListener("click", function () {
      if (video.paused) {
        video.play().catch(function () {});
      } else {
        video.pause();
      }
    });
    if (rm.matches) {
      video.pause();
      video.removeAttribute("autoplay");
    } else {
      video.play().catch(function () {});
    }
    var onRmChange = function (e) {
      if (e.matches) video.pause();
    };
    if (rm.addEventListener) rm.addEventListener("change", onRmChange);
    sync();
  }

  // Accessible ARIA tablist for agent setup.
  document.querySelectorAll("[data-tabs]").forEach(function (root) {
    var tabs = Array.prototype.slice.call(root.querySelectorAll('[role="tab"]'));
    var panels = Array.prototype.slice.call(root.querySelectorAll('[role="tabpanel"]'));
    var select = function (idx, focus) {
      tabs.forEach(function (t, i) {
        var active = i === idx;
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.setAttribute("tabindex", active ? "0" : "-1");
        if (panels[i]) panels[i].hidden = !active;
      });
      if (focus && tabs[idx]) tabs[idx].focus();
    };
    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () {
        select(i, false);
      });
      tab.addEventListener("keydown", function (e) {
        var next = null;
        if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
        else if (e.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
        else if (e.key === "Home") next = 0;
        else if (e.key === "End") next = tabs.length - 1;
        if (next !== null) {
          e.preventDefault();
          select(next, true);
        }
      });
    });
    select(0, false);
  });
})();
