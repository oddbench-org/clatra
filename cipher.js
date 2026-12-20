// Once, on load: the names on the right turn from plain text into what the
// sync service actually stores.
(function () {
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  var alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  var cells = document.querySelectorAll(".views code[data-plain]");
  cells.forEach(function (cell, row) {
    var target = cell.textContent;
    var plain = cell.getAttribute("data-plain");
    var start = null;
    var delay = 500 + row * 140;
    var length = 900;
    cell.setAttribute("aria-hidden", "true");
    cell.textContent = plain;
    cell.classList.add("turning");
    function frame(now) {
      if (start === null) start = now + delay;
      var t = Math.max(0, Math.min(1, (now - start) / length));
      var size = Math.round(plain.length + (target.length - plain.length) * t);
      var fixed = Math.floor(size * t);
      var text = target.slice(0, fixed);
      for (var i = fixed; i < size; i++) {
        text += i < plain.length && t < 0.35 ? plain[i] : alphabet[(Math.random() * 64) | 0];
      }
      cell.textContent = text;
      if (t < 1) {
        requestAnimationFrame(frame);
      } else {
        cell.textContent = target;
        cell.classList.remove("turning");
        cell.removeAttribute("aria-hidden");
      }
    }
    requestAnimationFrame(frame);
  });
})();
