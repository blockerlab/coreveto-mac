// SPDX-License-Identifier: Apache-2.0
"use strict";

(function () {
  const params = new URLSearchParams(location.search);
  const style = params.get("style") || "standard";
  const reason = params.get("reason") || "CoreGuard policy rule";
  const targetURL = params.get("url") || "";

  if (style === "blank") {
    document.title = "";
    document.body.className = "blank";
    return;
  }

  if (style === "simple") {
    document.body.className = "simple";
    document.getElementById("title").textContent = "Blocked";
    document.getElementById("message").textContent = reason;
    document.getElementById("detail").style.display = "none";
    return;
  }

  document.getElementById("message").textContent = reason;
  const detailEl = document.getElementById("detail");
  if (targetURL) {
    detailEl.textContent = targetURL;
  } else {
    detailEl.style.display = "none";
  }
})();
