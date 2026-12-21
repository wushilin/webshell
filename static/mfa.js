// Check the code without leaving the page, so a wrong one changes nothing but
// the message. Without scripts the form still posts normally.
(function () {
  const form = document.querySelector("form");
  const btn = document.getElementById("verify");
  const otp = document.getElementById("otp");
  const error = document.getElementById("error");
  const LABEL = btn.textContent;
  let busy = false;
  function rearm() { busy = false; btn.disabled = false; btn.textContent = LABEL; }
  form.addEventListener("submit", async (e) => {
    if (e.submitter && e.submitter.formAction.endsWith("/webshell/mfa/cancel")) return;
    e.preventDefault();
    // One at a time: a second click would resubmit a code already consumed.
    if (busy || btn.disabled) return;
    busy = true;
    btn.disabled = true;
    btn.textContent = "Verifying…";
    let reply;
    try {
      const response = await fetch(form.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body: new URLSearchParams(new FormData(form)),
        signal: AbortSignal.timeout(30000),
      });
      reply = await response.json();
    } catch (_) {
      reply = { error: "Could not check that code. Try again, or reload this page." };
    }
    if (reply.next) { location.assign(reply.next); return; }
    error.textContent = reply.error;
    otp.value = "";
    if (reply.ended) { btn.textContent = LABEL; otp.disabled = true; return; }
    rearm();
    otp.focus();
  });
  window.addEventListener("pageshow", (e) => { if (e.persisted) rearm(); });
})();
