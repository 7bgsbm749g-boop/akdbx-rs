/* Private UI: no storage, telemetry, remote libraries, console, or image upload. */
"use strict";
(() => {
  const images = document.getElementById("images");
  const camera = document.getElementById("camera");
  const manual = document.getElementById("manual");
  const hidden = document.getElementById("payloads");
  const message = document.getElementById("message");
  const form = hidden.form;
  let busy = false;
  let payloads = [];
  let inputRevision = 0;
  function invalidate() {
    inputRevision++;
    payloads = [];
    hidden.value = "";
    message.textContent = "";
  }
  function clear() {
    invalidate();
    for (const element of [images, camera, manual, hidden]) element.value = "";
  }
  const NOT_CONFIRMED = "Import not confirmed. Check the request status; use a complete supported export or a fresh request.";
  const NOTHING_IMPORTED = "Nothing was imported. The request was interrupted. Try again.";
  class NothingDone extends Error {}
  // A whole page from the broker; a cut reply or a proxy's error page is not one.
  async function brokerPage(response) {
    if (!response.headers.get("Content-Type")?.startsWith("text/html")) throw new Error();
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    if (!page.querySelector("main > .sheet #portal-title")) throw new Error();
    return {ok: response.ok, text: page.querySelector("main > .sheet p")?.textContent ?? ""};
  }
  // A lost reply is asked for again with the same request ID, as on the other
  // private pages, until a minute passes without an answer (0.69.0).
  async function askAgain(id) {
    for (let since = performance.now(); ;) {
      const left = 60000 - (performance.now() - since);
      if (left <= 0) throw new Error();
      let answer = null;
      try {
        const response = await fetch(form.action, {headers: {"X-Akdbx-Result": id},
          signal: AbortSignal.timeout?.(Math.min(20000, Math.ceil(left))),
          credentials: "same-origin", cache: "no-store", redirect: "error"});
        answer = response.headers.get("X-Akdbx-Result");
        if (answer === "done") return await brokerPage(response);
      } catch {
        answer = null;
      }
      if (answer === "none") throw new NothingDone();
      if (answer === "unknown") throw new Error();
      if (answer === "working") since = performance.now();
      const pause = Math.min(answer === "working" ? 250 : 2000, 60000 - (performance.now() - since));
      if (pause <= 0) throw new Error();
      await new Promise(resume => setTimeout(resume, pause));
    }
  }
  async function request(body) {
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    try {
      return await brokerPage(await fetch(form.action, {method: "POST", body, headers: {"X-Akdbx-Request": id},
        cache: "no-store", credentials: "same-origin", redirect: "error"}));
    } catch {
      return await askAgain(id);
    }
  }
  images.onchange = () => { camera.value = ""; invalidate(); };
  camera.onchange = () => { images.value = ""; invalidate(); };
  manual.oninput = invalidate;
  async function decode(revision) {
    const selected = Array.from(camera.files.length ? camera.files : images.files);
    if (!selected.length || selected.length > 8) throw new Error();
    const result = [];
    for (const file of selected) {
      if (!file.size || file.size > 4 * 1024 * 1024 || !/^image\/(png|jpeg|webp)$/.test(file.type)) throw new Error();
      const url = URL.createObjectURL(file);
      const image = new Image();
      const canvas = document.createElement("canvas");
      let pixels;
      try {
        image.src = url;
        await image.decode();
        if (revision !== inputRevision) return false;
        if (!image.naturalWidth || !image.naturalHeight || image.naturalWidth > 4096 || image.naturalHeight > 4096) throw new Error();
        canvas.width = image.naturalWidth;
        canvas.height = image.naturalHeight;
        const ctx = canvas.getContext("2d", {willReadFrequently: true});
        ctx.drawImage(image, 0, 0);
        pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const qr = jsQR(pixels.data, canvas.width, canvas.height);
        if (!qr || !qr.data || qr.data.length > 8192) throw new Error();
        result.push(qr.data);
      } finally {
        if (pixels) pixels.data.fill(0);
        canvas.width = canvas.height = 0;
        image.src = "";
        URL.revokeObjectURL(url);
      }
    }
    if (revision !== inputRevision) return false;
    payloads = result;
    manual.value = "";
    message.textContent = "QR data read privately. Select Review accounts to continue.";
    return true;
  }
  document.getElementById("decode").onclick = async () => {
    if (busy) return;
    busy = true;
    const revision = inputRevision;
    try { await decode(revision); }
    catch {
      if (revision === inputRevision) {
        clear(); message.textContent = "Could not read a supported QR image. Try PNG/JPEG/WebP or enter the original setup key.";
      }
    }
    finally { busy = false; }
  };
  form.onsubmit = async event => {
    event.preventDefault();
    if (busy) return;
    busy = true;
    let revision = inputRevision;
    try {
      if (manual.value.trim()) payloads = [manual.value.trim()];
      else if (!payloads.length && !await decode(revision)) return;
      if (revision !== inputRevision) return;
      const body = new URLSearchParams({payloads: JSON.stringify(payloads)});
      clear();
      revision = inputRevision;
      const reply = await request(body);
      if (revision !== inputRevision) return;
      // The broker's own refusal: nothing was imported, and the page says why.
      if (!reply.ok) { message.textContent = reply.text || NOT_CONFIRMED; return; }
      location.replace("/totp/review" + location.search);
    } catch (error) {
      if (revision === inputRevision) {
        clear();
        message.textContent = error instanceof NothingDone ? NOTHING_IMPORTED : NOT_CONFIRMED;
      }
    } finally { busy = false; }
  };
  addEventListener("pagehide", clear);
  addEventListener("pageshow", clear);
})();
