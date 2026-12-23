/**
 * XENO — Same-origin WebAuthn Passkey browser client script (`GET /admin/assets/passkey-ui.js`).
 * Served with `Content-Type: application/javascript; charset=utf-8`, `Cache-Control: no-store`,
 * and loaded strictly under `script-src 'self'; connect-src 'self'` (zero inline scripts, zero eval).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

export const PASSKEY_UI_SCRIPT = `(function () {
  "use strict";

  var unsupportedMessage = "This browser does not support passkeys. If you opened XENO inside an app, open the same admin URL in an external browser that supports passkeys.";

  function b64uToBytes(str) {
    var normalized = String(str).replace(/-/g, "+").replace(/_/g, "/");
    while (normalized.length % 4 !== 0) {
      normalized += "=";
    }
    var bin = atob(normalized);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function utf8ToBytes(str) {
    return new TextEncoder().encode(String(str));
  }

  function bytesToB64u(buf) {
    var bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }

  function setStatus(el, msg, isError) {
    if (!el) return;
    el.textContent = msg;
    el.style.display = "block";
    el.classList.toggle("err", Boolean(isError));
    el.classList.toggle("ok", !isError);
  }

  function safeReturnPath(raw) {
    if (typeof raw !== "string" || raw.length > 2048 || !raw.startsWith("/oauth/authorize?")) return "/admin";
    if (!raw.startsWith("/") || raw.startsWith("//") || raw.indexOf("\\\\") !== -1) {
      return "/admin";
    }
    return raw;
  }

  async function enrollPasskey(btn, statusEl, labelInput) {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) {
      setStatus(statusEl, unsupportedMessage, true);
      return;
    }
    btn.disabled = true;
    setStatus(statusEl, "Starting passkey enrollment...", false);
    try {
      var optRes = await fetch("/admin/passkeys/register/options", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Xeno-Control-Plane": "1"
        },
        body: "{}"
      });
      var opts = await optRes.json();
      if (!optRes.ok) {
        throw new Error(opts.error_description || opts.error || "Failed to fetch registration options");
      }

      var publicKey = {
        challenge: b64uToBytes(opts.challenge),
        rp: opts.rp,
        user: {
          id: utf8ToBytes(opts.user.id),
          name: opts.user.name,
          displayName: opts.user.displayName
        },
        pubKeyCredParams: opts.pubKeyCredParams,
        authenticatorSelection: opts.authenticatorSelection,
        excludeCredentials: (opts.excludeCredentials || []).map(function (c) {
          return { type: "public-key", id: b64uToBytes(c.id) };
        }),
        timeout: opts.timeout || 120000
      };

      setStatus(statusEl, "Confirm with your passkey...", false);
      var cred = await navigator.credentials.create({ publicKey: publicKey });
      if (!cred || !cred.response) {
        throw new Error("Passkey creation was cancelled or returned no response");
      }

      var label = labelInput && labelInput.value ? labelInput.value.trim().slice(0, 64) : "Device Passkey";
      var payload = {
        challenge: opts.challenge,
        credentialId: cred.id || bytesToB64u(cred.rawId),
        clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
        attestationObject: bytesToB64u(cred.response.attestationObject),
        label: label || "Device Passkey"
      };

      var verifyRes = await fetch("/admin/passkeys/register/verify", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Xeno-Control-Plane": "1"
        },
        body: JSON.stringify(payload)
      });
      var verified = await verifyRes.json();
      if (!verifyRes.ok) {
        throw new Error(verified.error_description || verified.error || "Passkey verification failed");
      }

      document.body.dataset.xenoPasskeyStatus = "enrolled";
      setStatus(statusEl, "Passkey enrolled successfully. Refreshing dashboard...", false);
      window.location.assign("/admin");
    } catch (err) {
      document.body.dataset.xenoPasskeyStatus = "error";
      setStatus(statusEl, err && err.message ? err.message : "Passkey enrollment failed", true);
      btn.disabled = false;
    }
  }

  async function loginWithPasskey(btn, statusEl) {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      setStatus(statusEl, unsupportedMessage, true);
      return;
    }
    btn.disabled = true;
    setStatus(statusEl, "Requesting passkey sign-in challenge...", false);
    try {
      var optRes = await fetch("/admin/passkeys/login/options", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: "{}"
      });
      var opts = await optRes.json();
      if (!optRes.ok) {
        throw new Error(opts.error_description || opts.error || "Failed to fetch login options");
      }

      var publicKey = {
        challenge: b64uToBytes(opts.challenge),
        rpId: opts.rpId,
        userVerification: opts.userVerification || "required",
        timeout: opts.timeout || 120000,
        allowCredentials: (opts.allowCredentials || []).map(function (c) {
          return { type: "public-key", id: b64uToBytes(c.id) };
        })
      };

      setStatus(statusEl, "Authenticate with your passkey...", false);
      var cred = await navigator.credentials.get({ publicKey: publicKey });
      if (!cred || !cred.response) {
        throw new Error("Passkey sign-in was cancelled or returned no response");
      }

      var payload = {
        challenge: opts.challenge,
        credentialId: cred.id || bytesToB64u(cred.rawId),
        clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
        authenticatorData: bytesToB64u(cred.response.authenticatorData),
        signature: bytesToB64u(cred.response.signature)
      };

      var verifyRes = await fetch("/admin/passkeys/login/verify", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      var verified = await verifyRes.json();
      if (!verifyRes.ok) {
        throw new Error(verified.error_description || verified.error || "Passkey login verification failed");
      }

      document.body.dataset.xenoPasskeyStatus = "authenticated";
      setStatus(statusEl, "Signed in with passkey. Redirecting...", false);
      var target = safeReturnPath(btn.getAttribute("data-return-to"));
      window.location.assign(target);
    } catch (err) {
      document.body.dataset.xenoPasskeyStatus = "error";
      setStatus(statusEl, err && err.message ? err.message : "Passkey sign-in failed", true);
      btn.disabled = false;
    }
  }

  async function stepUpWithPasskey(btn, statusEl, context) {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      setStatus(statusEl, unsupportedMessage, true);
      return;
    }
    btn.disabled = true;
    setStatus(statusEl, "Requesting passkey verification...", false);
    try {
      var optRes = await fetch("/admin/passkeys/step-up/options", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Xeno-Control-Plane": "1"
        },
        body: JSON.stringify(context || {})
      });
      var opts = await optRes.json();
      if (!optRes.ok) {
        throw new Error(opts.error_description || opts.error || "Failed to start passkey verification");
      }

      var publicKey = {
        challenge: b64uToBytes(opts.challenge),
        rpId: opts.rpId,
        userVerification: opts.userVerification || "required",
        timeout: opts.timeout || 120000,
        allowCredentials: (opts.allowCredentials || []).map(function (c) {
          return { type: "public-key", id: b64uToBytes(c.id) };
        })
      };

      setStatus(statusEl, "Verify with your existing passkey...", false);
      var cred = await navigator.credentials.get({ publicKey: publicKey });
      if (!cred || !cred.response) {
        throw new Error("Passkey verification was cancelled");
      }

      var payload = {
        challenge: opts.challenge,
        credentialId: cred.id || bytesToB64u(cred.rawId),
        clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
        authenticatorData: bytesToB64u(cred.response.authenticatorData),
        signature: bytesToB64u(cred.response.signature)
      };

      Object.assign(payload, context);
      var verifyRes = await fetch("/admin/passkeys/step-up/verify", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Xeno-Control-Plane": "1"
        },
        body: JSON.stringify(payload)
      });
      var verified = await verifyRes.json();
      if (!verifyRes.ok) {
        throw new Error(verified.error_description || verified.error || "Passkey verification failed");
      }

      if (context) return verified;
      document.body.dataset.xenoPasskeyStatus = "step_up_verified";
      setStatus(statusEl, "Passkey verified. Refreshing...", false);
      window.location.assign(btn.dataset.returnHere === "true" ? window.location.pathname : "/admin");
    } catch (err) {
      document.body.dataset.xenoPasskeyStatus = "error";
      setStatus(statusEl, err && err.message ? err.message : "Passkey verification failed", true);
      btn.disabled = false;
    }
  }

  function initUpdate() {
    var file = document.getElementById("xeno-update-file");
    if (!file) return;
    var check = document.getElementById("xeno-update-check");
    var mirror = document.getElementById("xeno-update-mirror");
    var install = document.getElementById("xeno-update-install");
    var status = document.getElementById("xeno-update-status");
    var review = document.getElementById("xeno-update-review");
    var selected = null;
    async function post(path, body) {
      var res = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" }, body: JSON.stringify(body) });
      var result = await res.json();
      if (!res.ok) throw new Error(result.error_description || result.error || "Update request failed");
      return result;
    }
    async function inspect(useMirror) {
      selected = null; install.hidden = true; review.hidden = true;
      check.disabled = true; if (mirror) mirror.disabled = true;
      try {
        var input = { mirror: true };
        if (!useMirror) {
          if (!file.files[0] || file.files[0].size > 9 * 1024 * 1024) throw new Error("Select a signed package of at most 9 MiB");
          input = { release: JSON.parse(await file.files[0].text()) };
        }
        selected = await post("/admin/updates/check", input);
        review.textContent = JSON.stringify(selected.manifest, null, 2);
        review.hidden = false; install.hidden = false;
        setStatus(status, "Signature and digest verified. Review the package before authorizing installation.", false);
      } catch (err) { setStatus(status, err.message, true); }
      finally { check.disabled = false; if (mirror) mirror.disabled = false; }
    }
    check.addEventListener("click", function () { inspect(false); });
    if (mirror) mirror.addEventListener("click", function () { inspect(true); });
    file.addEventListener("change", function () { selected = null; review.hidden = true; install.hidden = true; });
    install.addEventListener("click", async function () {
      if (!selected) return;
      var approved = selected;
      check.disabled = true; if (mirror) mirror.disabled = true; file.disabled = true;
      try {
        var stepUp = await stepUpWithPasskey(install, status, { updateReviewId: approved.reviewId });
        var grant = stepUp && stepUp.updateGrant;
        if (!grant) return;
        var result = await post("/admin/updates/install", { release: approved.release, reviewId: approved.reviewId, grant: grant, confirm: true });
        if (result.status === "staged") {
          setStatus(status, "Update staged. Restart the managed Node service to activate it.", false);
        } else {
          var blob = new Blob([JSON.stringify(result.release)], { type: "application/json" });
          var url = URL.createObjectURL(blob); var link = document.createElement("a");
          link.href = url; link.download = "xeno-signed-update.json"; link.click();
          setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
          setStatus(status, "Verified package downloaded. Complete the host-specific operator installation procedure.", false);
        }
        selected = null; install.hidden = true;
      } catch (err) { setStatus(status, err.message, true); }
      finally { install.disabled = false; check.disabled = false; if (mirror) mirror.disabled = false; file.disabled = false; }
    });
  }

  function initProviderSettings(stepUpBtn, statusEl) {
    var copy = document.getElementById("zotero-copy-callback");
    if (copy) copy.addEventListener("click", async function () {
      var input = document.getElementById("zotero-provider-callback");
      var status = document.getElementById("zotero-copy-status");
      status.hidden = false;
      try {
        await navigator.clipboard.writeText(input.value);
        status.textContent = "Callback URL copied.";
      } catch {
        input.focus();
        input.select();
        status.textContent = "Copy the selected callback URL.";
      }
    });
    var settings = document.querySelector("[data-provider-step-up]");
    if (!settings || !stepUpBtn) return false;
    var grants = settings.querySelectorAll('input[name="grant"]');
    var submitButtons = settings.querySelectorAll('button[type="submit"]');
    function clearGrant() {
      grants.forEach(function (input) { input.value = ""; });
      submitButtons.forEach(function (button) { button.disabled = true; });
      stepUpBtn.disabled = false;
    }
    window.addEventListener("pagehide", function () {
      settings.querySelectorAll('input[type="password"]').forEach(function (input) { input.value = ""; });
      clearGrant();
    });
    stepUpBtn.addEventListener("click", async function () {
      var stepUp = await stepUpWithPasskey(stepUpBtn, statusEl, { providerSettingsRevision: settings.dataset.providerStepUp });
      if (!stepUp || !stepUp.providerSettingsGrant) return;
      grants.forEach(function (input) { input.value = stepUp.providerSettingsGrant; });
      submitButtons.forEach(function (button) { button.disabled = false; });
      setStatus(statusEl, "Passkey verified. You can submit one change.", false);
      if (typeof stepUp.validUntilMs === "number") window.setTimeout(function () {
        clearGrant();
        setStatus(statusEl, "Verification expired. Verify again to submit a change.", true);
      }, Math.max(0, Math.min(300000, stepUp.validUntilMs - Date.now())));
    });
    return true;
  }

  function init() {
    initUpdate();
    var statusEl = document.getElementById("xeno-passkey-status");
    var enrollBtn = document.getElementById("xeno-passkey-enroll-btn");
    if (enrollBtn) {
      var labelInput = document.getElementById("xeno-passkey-label");
      enrollBtn.addEventListener("click", function () {
        enrollPasskey(enrollBtn, statusEl, labelInput);
      });
    }
    var loginBtn = document.getElementById("xeno-passkey-login-btn");
    if (loginBtn) {
      loginBtn.addEventListener("click", function () {
        loginWithPasskey(loginBtn, statusEl);
      });
    }
    var stepUpBtn = document.getElementById("xeno-passkey-stepup-btn");
    if (!initProviderSettings(stepUpBtn, statusEl) && stepUpBtn) {
      stepUpBtn.addEventListener("click", function () {
        stepUpWithPasskey(stepUpBtn, statusEl);
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
`;
