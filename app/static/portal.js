// authelia-py portal: drives the JSON API (/api/v1) for WebAuthn, TOTP, Duo and settings.
"use strict";

(() => {
  const API = "/api/v1";
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content ?? "";

  // Translations of the strings below, rendered into the page by the server (empty in
  // English). Every user-visible literal goes through t() so `pybabel extract` finds it.
  let messages = {};
  try {
    messages = JSON.parse(document.getElementById("i18n-messages")?.textContent || "{}");
  } catch { messages = {}; }
  const t = (message, params = {}) =>
    (messages[message] || message).replace(/%\((\w+)\)s/g, (_, name) => String(params[name] ?? ""));

  async function api(method, path, body) {
    const response = await fetch(API + path, {
      method,
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    if (response.status !== 204) {
      try { data = await response.json(); } catch { data = null; }
    }
    if (!response.ok) {
      const detail = typeof data?.detail === "string" ? data.detail : t("Request failed.");
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function setStatus(text, kind = "") {
    const el = document.getElementById("status") || document.getElementById("passkey-status");
    if (!el) return;
    el.textContent = text;
    el.className = "status " + kind;
  }

  function goTo(url) {
    window.location.assign(url || "/authenticated");
  }

  // ---- base64url <-> ArrayBuffer ------------------------------------------------------
  const b64urlToBuffer = (value) => {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)).buffer;
  };
  const bufferToB64url = (buffer) =>
    btoa(String.fromCharCode(...new Uint8Array(buffer)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  function creationOptions(json) {
    if (window.PublicKeyCredential?.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(json);
    }
    return {
      ...json,
      challenge: b64urlToBuffer(json.challenge),
      user: { ...json.user, id: b64urlToBuffer(json.user.id) },
      excludeCredentials: (json.excludeCredentials || []).map((c) => ({ ...c, id: b64urlToBuffer(c.id) })),
    };
  }

  function requestOptions(json) {
    if (window.PublicKeyCredential?.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(json);
    }
    return {
      ...json,
      challenge: b64urlToBuffer(json.challenge),
      allowCredentials: (json.allowCredentials || []).map((c) => ({ ...c, id: b64urlToBuffer(c.id) })),
    };
  }

  function credentialToJSON(credential) {
    if (typeof credential.toJSON === "function") return credential.toJSON();
    const r = credential.response;
    const json = {
      id: credential.id,
      rawId: bufferToB64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
      clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
      response: { clientDataJSON: bufferToB64url(r.clientDataJSON) },
    };
    if (r.attestationObject) {
      json.response.attestationObject = bufferToB64url(r.attestationObject);
      json.response.transports = r.getTransports?.() ?? [];
    } else {
      json.response.authenticatorData = bufferToB64url(r.authenticatorData);
      json.response.signature = bufferToB64url(r.signature);
      if (r.userHandle) json.response.userHandle = bufferToB64url(r.userHandle);
    }
    return json;
  }

  async function webauthnAssert(optionsPath) {
    const options = await api("GET", optionsPath);
    const publicKey = requestOptions(options.publicKey ?? options);
    const credential = await navigator.credentials.get({ publicKey });
    return credentialToJSON(credential);
  }

  // ---- login page: passkey ------------------------------------------------------------
  const passkeyButton = document.getElementById("passkey-login");
  if (passkeyButton) {
    passkeyButton.addEventListener("click", async () => {
      passkeyButton.disabled = true;
      setStatus(t("Waiting for your passkey…"));
      try {
        const credential = await webauthnAssert("/firstfactor/passkey");
        const remember = document.querySelector('input[name="keep_me_logged_in"]')?.checked ?? false;
        const result = await api("POST", "/firstfactor/passkey", {
          credential,
          keep_me_logged_in: remember,
          target_url: passkeyButton.dataset.target || null,
        });
        const target = passkeyButton.dataset.target;
        goTo(result?.redirect || (target ? "/?rd=" + encodeURIComponent(target) : "/"));
      } catch (error) {
        setStatus(error.message || t("Passkey sign-in failed."), "error");
      } finally {
        passkeyButton.disabled = false;
      }
    });
  }

  // ---- second factor page ---------------------------------------------------------------
  const secondFactor = document.getElementById("second-factor");
  if (secondFactor) {
    const target = secondFactor.dataset.target || null;
    const methods = (secondFactor.dataset.methods || "").split(",").filter(Boolean);
    const tabs = secondFactor.querySelectorAll("[data-method]");
    const panels = secondFactor.querySelectorAll("[data-panel]");
    let info = null;

    const select = (method) => {
      tabs.forEach((t) => t.setAttribute("aria-selected", String(t.dataset.method === method)));
      panels.forEach((p) => { p.hidden = p.dataset.panel !== method; });
      setStatus("");
      if (info) {
        const registered = { totp: info.has_totp, webauthn: info.has_webauthn, mobile_push: true }[method];
        const panel = secondFactor.querySelector(`[data-panel="${method}"]`);
        panel?.querySelector("[data-unregistered]")?.toggleAttribute("hidden", !!registered);
      }
      if (method === "mobile_push") loadDuoDevices();
    };
    tabs.forEach((t) => t.addEventListener("click", () => {
      select(t.dataset.method);
      api("POST", "/user/info/2fa_method", { method: t.dataset.method }).catch(() => {});
    }));

    api("GET", "/user/info").then((data) => {
      info = data;
      select(methods.includes(data.method) ? data.method : methods[0]);
    }).catch(() => select(methods[0]));

    const done = (result) => {
      setStatus(t("Authenticated."), "ok");
      goTo(result?.redirect || (target ? target : "/authenticated"));
    };

    document.getElementById("totp-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const token = new FormData(event.target).get("token");
      try {
        done(await api("POST", "/secondfactor/totp", { token, target_url: target }));
      } catch (error) {
        setStatus(error.message, "error");
        event.target.reset();
      }
    });

    document.getElementById("webauthn-start")?.addEventListener("click", async (event) => {
      event.target.disabled = true;
      setStatus(t("Waiting for your security key…"));
      try {
        const credential = await webauthnAssert("/secondfactor/webauthn");
        done(await api("POST", "/secondfactor/webauthn", { credential, target_url: target }));
      } catch (error) {
        setStatus(error.message || t("Security key verification failed."), "error");
      } finally {
        event.target.disabled = false;
      }
    });

    let duoLoaded = false;
    async function loadDuoDevices() {
      if (duoLoaded) return;
      duoLoaded = true;
      try {
        const data = await api("GET", "/secondfactor/duo_devices");
        if (data.result === "enroll" && data.enroll_url) {
          const link = document.getElementById("duo-enroll");
          if (link) { link.href = data.enroll_url; link.closest("[data-enroll]").hidden = false; }
        }
        const devices = data.devices || [];
        if (devices.length > 1) {
          const selectEl = document.getElementById("duo-device");
          selectEl.innerHTML = "";
          devices.forEach((d) => {
            const option = document.createElement("option");
            option.value = d.device;
            option.textContent = d.display_name || d.device;
            selectEl.appendChild(option);
          });
          selectEl.closest("[data-devices]").hidden = false;
        }
      } catch { /* Duo not ready: the push button still reports the error */ }
    }

    document.getElementById("duo-start")?.addEventListener("click", async (event) => {
      event.target.disabled = true;
      setStatus(t("Push sent. Approve it on your device…"));
      try {
        const device = document.getElementById("duo-device");
        if (device && !device.closest("[data-devices]").hidden) {
          await api("POST", "/secondfactor/duo_device", { device: device.value, method: "push" });
        }
        const result = await api("POST", "/secondfactor/duo", { target_url: target });
        if (result.result === "allow") done(result);
        else if (result.result === "enroll" && result.enroll_url) setStatus(t("No Duo device enrolled."), "error");
        else setStatus(t("The push was denied."), "error");
      } catch (error) {
        setStatus(error.message, "error");
      } finally {
        event.target.disabled = false;
      }
    });
  }

  // ---- settings page ------------------------------------------------------------------
  const settings = document.getElementById("settings");
  if (settings) {
    const methods = (settings.dataset.methods || "").split(",").filter(Boolean);
    const explain = (error) => {
      if (error.status === 403) return t("Verify your identity first (email code above).");
      return error.message;
    };

    // Elevation
    const elevationStart = document.getElementById("elevation-start");
    const elevationForm = document.getElementById("elevation-form");
    elevationStart?.addEventListener("click", async () => {
      try {
        await api("POST", "/user/session/elevation");
        elevationForm.hidden = false;
        setStatus(t("A code has been sent to your email."), "ok");
      } catch (error) { setStatus(error.message, "error"); }
    });
    elevationForm?.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await api("PUT", "/user/session/elevation", { code: new FormData(event.target).get("code") });
        document.querySelector("[data-elevated]").hidden = false;
        document.querySelector("[data-not-elevated]").hidden = true;
        setStatus(t("Identity verified."), "ok");
      } catch (error) { setStatus(error.message, "error"); }
    });

    // Preferred method + TOTP state
    const refreshInfo = async () => {
      const info = await api("GET", "/user/info");
      const preferred = document.getElementById("preferred-method");
      if (preferred) preferred.value = info.method;
      const totpState = document.querySelector("[data-totp-state]");
      if (totpState) {
        totpState.textContent = info.has_totp ? t("An authenticator app is registered.") : t("No authenticator app registered.");
        document.getElementById("totp-delete").hidden = !info.has_totp;
        document.getElementById("totp-register").textContent = info.has_totp ? t("Replace authenticator app") : t("Register authenticator app");
      }
      return info;
    };
    refreshInfo().catch((error) => setStatus(error.message, "error"));

    document.getElementById("preferred-method")?.addEventListener("change", async (event) => {
      try {
        await api("POST", "/user/info/2fa_method", { method: event.target.value });
        setStatus(t("Preferred method saved."), "ok");
      } catch (error) { setStatus(error.message, "error"); }
    });

    // TOTP
    document.getElementById("totp-register")?.addEventListener("click", async () => {
      try {
        const data = await api("PUT", "/secondfactor/totp/register");
        const qr = document.getElementById("totp-qr");
        qr.innerHTML = "";
        const img = document.createElement("img");
        img.src = data.qr_svg;
        img.alt = t("QR code for your authenticator app");
        qr.appendChild(img);
        document.getElementById("totp-secret").textContent = data.secret;
        document.getElementById("totp-setup").hidden = false;
      } catch (error) { setStatus(explain(error), "error"); }
    });
    document.getElementById("totp-confirm")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await api("POST", "/secondfactor/totp/register", { token: new FormData(event.target).get("token") });
        document.getElementById("totp-setup").hidden = true;
        setStatus(t("Authenticator app registered."), "ok");
        await refreshInfo();
      } catch (error) { setStatus(explain(error), "error"); }
    });
    document.getElementById("totp-delete")?.addEventListener("click", async () => {
      if (!window.confirm(t("Remove the authenticator app?"))) return;
      try {
        await api("DELETE", "/secondfactor/totp");
        setStatus(t("Authenticator app removed."), "ok");
        await refreshInfo();
      } catch (error) { setStatus(explain(error), "error"); }
    });

    // WebAuthn
    const list = document.getElementById("webauthn-list");
    const renderCredentials = async () => {
      if (!list) return;
      const credentials = await api("GET", "/secondfactor/webauthn/credentials");
      list.innerHTML = "";
      if (!credentials.length) {
        const empty = document.createElement("li");
        empty.textContent = t("No security keys registered.");
        list.appendChild(empty);
      }
      credentials.forEach((c) => {
        const item = document.createElement("li");
        const label = document.createElement("span");
        const used = c.last_used_at
          ? t("last used %(date)s", { date: new Date(c.last_used_at + "Z").toLocaleDateString(document.documentElement.lang) })
          : t("never used");
        label.textContent = `${c.description} · ${used}`;
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "danger";
        remove.textContent = t("Remove");
        remove.addEventListener("click", async () => {
          if (!window.confirm(t("Remove %(name)s?", { name: c.description }))) return;
          try {
            await api("DELETE", `/secondfactor/webauthn/credential/${encodeURIComponent(c.id)}`);
            await renderCredentials();
          } catch (error) { setStatus(explain(error), "error"); }
        });
        item.append(label, remove);
        list.appendChild(item);
      });
    };
    if (methods.includes("webauthn")) renderCredentials().catch(() => {});

    document.getElementById("webauthn-register")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const description = new FormData(event.target).get("description");
      try {
        const options = await api("PUT", "/secondfactor/webauthn/credential/register", { description });
        const publicKey = creationOptions(options.publicKey ?? options);
        const credential = await navigator.credentials.create({ publicKey });
        await api("POST", "/secondfactor/webauthn/credential/register", { credential: credentialToJSON(credential) });
        event.target.reset();
        setStatus(t("Security key registered."), "ok");
        await renderCredentials();
      } catch (error) { setStatus(explain(error), "error"); }
    });

    // Password
    document.getElementById("password-change")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = new FormData(event.target);
      try {
        await api("POST", "/change-password", {
          old_password: form.get("old_password"),
          new_password: form.get("new_password"),
        });
        event.target.reset();
        setStatus(t("Password changed."), "ok");
      } catch (error) { setStatus(explain(error), "error"); }
    });
  }
})();
