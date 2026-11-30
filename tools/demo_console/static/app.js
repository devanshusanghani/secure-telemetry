"use strict";

const TOKEN = document.querySelector('meta[name="console-token"]').content;

function post(path, body) {
  return fetch(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-console-token": TOKEN,
    },
    body: JSON.stringify(body),
  }).then((response) =>
    response.json().catch(() => ({ detail: `HTTP ${response.status} (not JSON)` })));
}

function addText(parent, className, text) {
  const element = document.createElement("div");
  element.className = className;
  element.textContent = text;
  parent.append(element);
  return element;
}

function certName(cert) {
  if (Array.isArray(cert.san) && cert.san.length) return cert.san[0];
  for (const group of cert.subject || []) {
    for (const item of group || []) {
      if (item[0] === "commonName") return item[1];
    }
  }
  return "unknown";
}

function renderStep(panel, step, title) {
  const timeline = panel.querySelector("ol.timeline");
  if (!timeline) return;

  const item = document.createElement("li");
  item.className = "step";

  const header = document.createElement("header");
  const request = step.request || {};
  const heading = document.createElement("strong");
  heading.textContent = `${title}: ${request.method || "?"} ${request.path || "?"}`;
  const pill = document.createElement("span");
  pill.className = "status-pill";
  pill.textContent = String(step.status ?? 0);
  header.append(heading, pill);
  item.append(header);

  const tls = document.createElement("section");
  tls.className = "tls-block";
  (step.events || []).forEach((event, index) => {
    const row = document.createElement("div");
    row.className = "tls-event";
    row.style.setProperty("--i", String(index));
    const arrow = event.direction === "client->server" ? "→" : "←";
    row.textContent = `${arrow} ${event.message} · ${event.bytes} bytes · ${event.t_ms} ms`;
    tls.append(row);
  });

  const tlsInfo = step.tls || {};
  const cert = tlsInfo.server_cert || {};
  const certBox = document.createElement("div");
  certBox.className = "cert-box";
  if (tlsInfo.trace === "unavailable") {
    certBox.textContent = "TLS trace unavailable";
  } else {
    const fingerprint = typeof cert.sha256 === "string" ? cert.sha256.slice(0, 16) : "unknown";
    certBox.textContent = `Certificate: ${certName(cert)} · SHA-256 ${fingerprint} · ${tlsInfo.version || "unknown"} · ${tlsInfo.cipher || "unknown"}`;
  }
  tls.append(certBox);
  item.append(tls);

  const http = document.createElement("section");
  http.className = "http-block";
  addText(http, "http-row request", `→ ${request.method || "?"} ${request.path || "?"} (encrypted)`);
  addText(http, "http-row response", `← ${step.status ?? 0} ${statusReason(step.status)}`);
  item.append(http);

  const body = document.createElement("pre");
  body.textContent = JSON.stringify(step.body, null, 2);
  item.append(body);
  timeline.prepend(item);
}

function detailText(detail) {
  return typeof detail === "string" ? detail : JSON.stringify(detail);
}

function statusReason(status) {
  const reasons = {
    0: "connection failed", 200: "OK", 201: "Created", 202: "Accepted",
    204: "No Content", 400: "Bad Request", 401: "Unauthorized",
    403: "Forbidden", 404: "Not Found", 409: "Conflict",
    422: "Unprocessable Content", 429: "Too Many Requests",
    500: "Internal Server Error", 503: "Service Unavailable",
  };
  return reasons[status] || "";
}

function rawValue(panel, name) {  // untrimmed: a password may start or end with a space
  const input = panel.querySelector(`[name="${name}"]`);
  return input ? input.value : "";
}

function inputValue(panel, name) {
  const input = panel.querySelector(`[name="${name}"]`);
  return input ? input.value.trim() : "";
}

function setStatus(panel, text) {
  const line = panel.querySelector(".status, [data-status]");
  if (line) line.textContent = text;
}

// The live diagram is decoration: nothing it does may stop a panel from working.
let diagramRequest = 0;  // the newest click wins; a late answer to an older click is not drawn

function withDiagram(draw) {
  const sequence = globalThis.ConsoleSequence;
  const diagram = document.getElementById("sequence");
  if (!sequence || !diagram) return;
  try { draw(sequence, diagram); } catch (error) { console.warn("diagram:", error); }
}

function diagramStart(action, panelLabel, user, title) {
  const id = ++diagramRequest;
  withDiagram((S, el) => S.render(el, S.pendingSequence(action, panelLabel, user), title,
    { animate: false }));
  return id;
}

function diagramDeny(id, action, panelLabel, user, title, text) {
  if (id !== diagramRequest) return;
  withDiagram((S, el) => {
    const rows = S.pendingSequence(action, panelLabel, user);
    rows.push({ from: "console", to: "browser", kind: "deny", label: text });
    S.render(el, rows, title, { animate: false });
  });
}

function diagramDone(id, action, panelLabel, user, title, result) {
  if (id !== diagramRequest) return;
  if (result && result.detail) {
    diagramDeny(id, action, panelLabel, user, title,
      `refused by the console: ${detailText(result.detail)}`);
    return;
  }
  withDiagram((S, el) => S.render(el, S.buildSequence(action, panelLabel, user, result), title,
    { animate: true }));
}

function actionArgs(panel, action) {
  const other = inputValue(panel, "other");
  const tidText = inputValue(panel, "tid");
  const args = {
    asset: inputValue(panel, "asset"),
    other,
    code: inputValue(panel, "code"),
    tid: /^\d+$/.test(tidText) ? Number(tidText) : tidText,
  };
  if (action === "grant") args.grantee = other;
  if (action === "offer") args.buyer = other;
  if (action === "invite" || action === "redeem") args.username = other;
  if (action === "invite") args.show = true;
  return args;
}

function showInviteHandoff(panel, other, secret) {
  let note = panel.querySelector(".handoff-note");
  if (!note) {
    note = document.createElement("small");
    note.className = "handoff-note";
    panel.append(note);
  }
  note.textContent = `hand this code to ${other}: ${secret}`;

  // ready the other panel for the invitee: Redeem there needs only one press
  for (const candidate of document.querySelectorAll(".person[data-panel]")) {
    if (candidate === panel) continue;
    for (const [name, value] of [["code", secret], ["other", other]]) {
      const field = candidate.querySelector(`[name="${name}"]`);
      if (field) field.value = value;
    }
    setStatus(candidate, `invite for ${other} is ready: press "Redeem code as other user"`);
    break;
  }
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action], a[data-action]");
  if (!button) return;
  const panel = button.closest(".person[data-panel]");
  if (!panel) return;
  event.preventDefault();

  const action = button.dataset.action;
  const user = inputValue(panel, "user");
  button.disabled = true;
  setStatus(panel, "working…");

  try {
    if (action === "login") {
      // typed only on daily-server (via the SSH tunnel); locally the console fills them in
      const login = { user };
      const password = rawValue(panel, "password");
      const otp = inputValue(panel, "otp");
      if (password) login.password = password;
      if (otp) login.code = otp;
      for (const name of ["password", "otp"]) {  // cleared before sending, whatever happens next
        const field = panel.querySelector(`[name="${name}"]`);
        if (field) field.value = "";
      }
      const panelLabel = `Person ${panel.dataset.panel}`;
      const title = `${panelLabel} · ${user} · ${action}`;
      const id = diagramStart(action, panelLabel, user, title);
      let result;
      try { result = await post("/c/login", login); } catch (error) {
        diagramDeny(id, action, panelLabel, user, title, `no answer: ${error.message}`);
        throw error;
      }
      diagramDone(id, action, panelLabel, user, title, result);
      if (result.detail) { setStatus(panel, `refused: ${detailText(result.detail)}`); return; }
      (result.steps || []).forEach((step, index) => renderStep(panel, step, `login ${index + 1}`));
      setStatus(panel, result.ok ? `logged in as ${user}` : "login failed");
      return;
    }

    const args = actionArgs(panel, action);
    const hint = {
      redeem: (!args.other && "type the new account's user name in other user first")
        || (!args.code && "put the invite code in the code field (Invite fills it in the other panel)"),
      accept: args.tid === "" && 'no transfer id yet: press "Find my offer" first',
      offer: !args.other && "type the buyer in other user first",
      invite: !args.other && "type the new person's user name in other user first",
    }[action];
    if (hint) { setStatus(panel, hint); return; }
    const panelLabel = `Person ${panel.dataset.panel}`;
    const title = `${panelLabel} · ${user} · ${action}`;
    const id = diagramStart(action, panelLabel, user, title);
    let step;
    try { step = await post("/c/do", { user, action, args }); } catch (error) {
      diagramDeny(id, action, panelLabel, user, title, `no answer: ${error.message}`);
      throw error;
    }
    diagramDone(id, action, panelLabel, user, title, step);
    if (step.detail) { setStatus(panel, `refused: ${detailText(step.detail)}`); return; }
    renderStep(panel, step, action);
    if (action === "pending") {
      const tid = panel.querySelector('[name="tid"]');
      if (tid) tid.value = step.transfer_id != null ? String(step.transfer_id) : "";
      if (step.transfer_id == null) {
        setStatus(panel, `no offer for ${user} yet: the owner must press "Offer to other user" first`);
        return;
      }
    }
    if (action === "redeem" && step.status === 201 && step.note) {
      const userField = panel.querySelector('[name="user"]');
      if (userField) userField.value = args.other;  // the new account: press Log in next
      for (const name of ["code", "other"]) {
        const field = panel.querySelector(`[name="${name}"]`);
        if (field) field.value = "";
      }
    }
    if (action === "invite" && step.secret_for_handoff) {
      showInviteHandoff(panel, args.other, String(step.secret_for_handoff));
    }
    const ok = step.status >= 200 && step.status < 300;
    setStatus(panel, step.note
      || (ok ? `${action} complete` : `${action}: ${step.status} ${statusReason(step.status)}`));
  } catch (error) {
    setStatus(panel, `error: ${error.message}`);
  } finally {
    button.disabled = false;
  }
});
