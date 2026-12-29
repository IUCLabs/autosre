"use strict";

// dropBefore is the before ref a drop sends, "" for the end, or null when the drop moves nothing or would pass incidents the page does not show.
function dropBefore(refs, from, to, truncated) {
  var n = refs.length;
  if (from < 0 || from >= n || to < 0 || to > n || to === from || to === from + 1) return null;
  if (to === n) return truncated ? null : "";
  return refs[to];
}

if (typeof module !== "undefined") module.exports = { dropBefore: dropBefore };

(function () {
  if (typeof document === "undefined") return;
  var list = document.querySelector("ol.queue[data-reorder]");
  var form = document.getElementById("queue-drop");
  if (!list || !form || !form.elements.ref || !form.elements.before) return;
  var rows = Array.prototype.slice.call(list.querySelectorAll("li.queue-item[data-ref]"));
  if (rows.length < 2) return;
  var refs = rows.map(function (li) { return li.getAttribute("data-ref"); });
  var truncated = list.hasAttribute("data-truncated");
  var from = -1;
  var sent = false;

  function clear() {
    rows.forEach(function (li) { li.classList.remove("queue-drop-before", "queue-drop-after"); });
  }

  function target(li, e) {
    var i = rows.indexOf(li);
    var box = li.getBoundingClientRect();
    return e.clientY < box.top + box.height / 2 ? i : i + 1;
  }

  function mark(t) {
    clear();
    if (t < 0) return;
    if (t < rows.length) rows[t].classList.add("queue-drop-before");
    else rows[rows.length - 1].classList.add("queue-drop-after");
  }

  window.addEventListener("pageshow", function () { sent = false; });

  rows.forEach(function (li) {
    var grip = document.createElement("span");
    grip.className = "queue-grip";
    grip.setAttribute("aria-hidden", "true");
    grip.setAttribute("draggable", "true");
    grip.textContent = "\u2807";
    li.insertBefore(grip, li.firstChild);

    grip.addEventListener("dragstart", function (e) {
      if (sent) { e.preventDefault(); return; }
      from = rows.indexOf(li);
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", refs[from]);
      if (e.dataTransfer.setDragImage) e.dataTransfer.setDragImage(li, 0, 0);
      li.classList.add("queue-dragging");
    });

    li.addEventListener("dragover", function (e) {
      if (from < 0) return;
      var t = target(li, e);
      if (dropBefore(refs, from, t, truncated) === null) {
        mark(-1);
        return;
      }
      e.preventDefault();
      e.dataTransfer.dropEffect = "move";
      mark(t);
    });

    li.addEventListener("drop", function (e) {
      if (from < 0) return;
      e.preventDefault();
      var before = dropBefore(refs, from, target(li, e), truncated);
      var ref = refs[from];
      clear();
      if (before === null || sent) return;
      sent = true;
      form.elements.ref.value = ref;
      form.elements.before.value = before;
      form.submit();
    });

    grip.addEventListener("dragend", function () {
      li.classList.remove("queue-dragging");
      clear();
      from = -1;
    });
  });

  list.addEventListener("dragleave", function (e) {
    if (!list.contains(e.relatedTarget)) clear();
  });

  var hint = document.getElementById("queue-drag-hint");
  if (hint) {
    list.setAttribute("aria-describedby", "queue-drag-hint");
    hint.hidden = false;
  }
})();
