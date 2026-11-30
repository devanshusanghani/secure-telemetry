"use strict";

// Live sequence diagram for the demo console: what the browser, the console,
// the API and the PDP/DB say to each other during one button press.
// The page CSP is `default-src 'self'`, so every element below is built with
// createElementNS/setAttribute/textContent and every value stays a string the
// browser sets through the DOM. Values returned by the API are never drawn:
// labels carry methods, paths, status reasons and body key names only.

(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";

  const LIFELINES = [
    { id: "browser", title: "Browser" },
    { id: "console", title: "Console 127.0.0.1:8088" },
    { id: "api", title: "API :9443 (TLS 1.3)" },
    { id: "store", title: "PDP + encrypted DB" },
  ];
  const FIRST_X = 120;
  const GAP_X = 240;
  const VIEWBOX_WIDTH = 960;

  const TLS_NAMES = {
    CLIENT_HELLO: "ClientHello",
    SERVER_HELLO: "ServerHello",
    ENCRYPTED_EXTENSIONS: "EncryptedExtensions",
    CERTIFICATE: "Certificate",
    CERTIFICATE_VERIFY: "CertificateVerify",
    FINISHED: "Finished",
    NEWSESSION_TICKET: "NewSessionTicket",
  };

  const REASONS = {
    0: "connection failed", 200: "OK", 201: "Created", 202: "Accepted",
    204: "No Content", 400: "Bad Request", 401: "Unauthorized",
    403: "Forbidden", 404: "Not Found", 409: "Conflict",
    422: "Unprocessable Content", 429: "Too Many Requests",
    500: "Internal Server Error", 503: "Service Unavailable",
  };

  // button actions that read better as prose in the first arrow
  const ACTION_LABELS = { login: "log in" };

  function lifelineX(id) {
    const index = LIFELINES.findIndex((line) => line.id === id);
    return FIRST_X + GAP_X * (index >= 0 ? index : 0);
  }

  function svg(name) {
    return document.createElementNS(SVG_NS, name);
  }

  function actionLabel(action) {
    return ACTION_LABELS[action] || String(action || "?");
  }

  function statusReason(status) {
    return REASONS[status] || "";
  }

  function firstMessage(action, panelName, user) {
    return {
      from: "browser",
      to: "console",
      kind: "request",
      label: `${panelName} as ${user}: ${actionLabel(action)}`,
    };
  }

  function certName(tls) {
    const cert = (tls && tls.server_cert) || {};
    if (Array.isArray(cert.san) && cert.san.length) return String(cert.san[0]);
    const subject = Array.isArray(cert.subject) ? cert.subject : [];
    for (const group of subject) {
      const items = Array.isArray(group) ? group : [group];
      for (const item of items) {
        if (Array.isArray(item) && item[0] === "commonName") return String(item[1]);
        if (typeof item === "string" && item.slice(0, 3) === "CN=") return item.slice(3);
      }
    }
    return "unknown";
  }

  // What the server checks for each console route (first match wins; the
  // second path segment under /assets and the one under /transfers is any id).
  function serverCheck(method, path) {
    const m = String(method || "").toUpperCase();
    const segments = String(path || "").split("?")[0].split("/").filter(Boolean);
    const head = segments[0];
    const leaf = segments[segments.length - 1];

    if (m === "POST" && head === "auth" && segments.length === 2) {
      if (leaf === "login") return "argon2id password check · lockout counter · 2-minute MFA token";
      if (leaf === "mfa") return "TOTP check (±30 s, each code once) · session stored hashed";
      if (leaf === "reauth") return "TOTP check · sensitive actions allowed for 5 min";
      if (leaf === "redeem-invite") {
        return "invite code hash · new Individual account + audit, one transaction";
      }
    }
    if (m === "POST" && head === "invites" && segments.length === 1) {
      return "dealer or owner, fresh MFA? · code stored as a hash (24 h)";
    }
    if (m === "GET" && head === "me" && segments.length === 1) {
      return "account label and role per vehicle (labels grant nothing)";
    }
    if (head === "assets" && segments.length === 3) {
      if (m === "GET" && leaf === "access") return "owner? · owner, live grants, pending transfer";
      if (m === "GET" && leaf === "audit") return "owner? · this ownership's audit events";
      if (m === "GET" && (leaf === "latest" || leaf === "telemetry")) {
        return "PDP: owner, or a grant for every signal? · decrypt rows · audit";
      }
      if (m === "POST" && leaf === "enroll") return "one-time code hash · no owner yet? · owner set";
      if (m === "POST" && leaf === "grants") {
        return "PDP: owner with fresh MFA? · grant stored for this epoch";
      }
      if (m === "POST" && leaf === "transfers") {
        return "PDP: owner with fresh MFA? · offer stored (24 h)";
      }
    }
    if (m === "POST" && head === "transfers" && segments.length === 3 && leaf === "accept") {
      return "PDP: the named buyer, fresh MFA? · owner := buyer, epoch + 1, grants gone";
    }
    return "PDP decision · audit";
  }

  function bodySummary(body) {
    if (!body || typeof body !== "object" || Array.isArray(body)) return "";
    if (typeof body.error === "string") return "· " + body.error;  // a short reason code
    return "· {" + Object.keys(body).slice(0, 3).join(", ") + "}";
  }

  function replyLabel(status, body) {
    const parts = [String(status ?? 0), statusReason(status)].filter(Boolean);
    const summary = bodySummary(body);
    if (summary) parts.push(summary);
    return parts.join(" ");
  }

  function stepMessages(step) {
    const messages = [];
    const request = (step && step.request) || {};
    const method = request.method || "";
    const path = request.path || "";
    const status = step && step.status != null ? step.status : 0;

    if (status === 0) {
      const error = step && step.body && step.body.error != null ? String(step.body.error) : "";
      messages.push({
        from: "console",
        to: "api",
        kind: "deny",
        label: error ? `connection failed: ${error}` : "connection failed",
      });
      return messages;
    }

    for (const event of (step && step.events) || []) {
      const toServer = event.direction !== "server->client";
      messages.push({
        from: toServer ? "console" : "api",
        to: toServer ? "api" : "console",
        kind: "tls",
        label: TLS_NAMES[event.message] || String(event.message || "?"),
      });
    }

    const tls = (step && step.tls) || {};
    if (tls.version) {
      messages.push({
        from: "console",
        to: "console",
        kind: "note",
        label: `${tls.version} · ${tls.cipher || "unknown"} · certificate ${certName(tls)} verified`,
      });
    }

    messages.push({
      from: "console",
      to: "api",
      kind: "request",
      label: `${method} /v1${path} (encrypted)`,
    });
    messages.push({
      from: "api",
      to: "store",
      kind: "check",
      label: serverCheck(method, path),
    });
    messages.push({
      from: "api",
      to: "console",
      kind: status >= 400 ? "deny" : "reply",
      label: replyLabel(status, step && step.body),
    });
    return messages;
  }

  function buildSequence(action, panelName, user, result) {
    const messages = [firstMessage(action, panelName, user)];
    const steps = Array.isArray(result && result.steps)
      ? result.steps
      : action === "login" ? [] : [result];
    for (const step of steps) {
      if (step) messages.push(...stepMessages(step));
    }

    let ok;
    let label;
    if (action === "login") {
      ok = !!(result && result.ok);
      label = ok ? "logged in · the session stays in the console" : "login refused";
    } else {
      const last = steps[steps.length - 1] || {};
      const status = last.status != null ? last.status : 0;
      ok = status >= 200 && status < 300;
      label = [String(status), statusReason(status)].filter(Boolean).join(" ");
    }
    messages.push({ from: "console", to: "browser", kind: ok ? "reply" : "deny", label });
    return messages;
  }

  function pendingSequence(action, panelName, user) {
    const message = firstMessage(action, panelName, user);
    message.label += " (waiting…)";
    return [message];
  }

  function render(container, messages, title, options) {
    if (!container) return;
    const rows = Array.isArray(messages) ? messages : [];
    const animate = !!(options && options.animate);

    const HEAD_TOP = 20;
    const HEAD_HEIGHT = 36;
    const HEAD_WIDTH = 220;
    const FIRST_ROW = 80;
    const BOTTOM_PAD = 24;

    const titleElement = document.createElement("p");
    titleElement.className = "seq-title";
    titleElement.textContent = title || "";

    const positions = [];
    let y = FIRST_ROW;
    for (const message of rows) {
      positions.push(y);
      y += message.kind === "tls" ? 20 : 28;
    }
    const bottom = rows.length ? positions[positions.length - 1] : HEAD_TOP + HEAD_HEIGHT;
    const height = bottom + BOTTOM_PAD;

    const diagram = svg("svg");
    diagram.setAttribute("class", "seq");
    diagram.setAttribute("width", "100%");
    diagram.setAttribute("height", String(height));
    diagram.setAttribute("viewBox", `0 0 ${VIEWBOX_WIDTH} ${height}`);

    const defs = svg("defs");
    // one arrowhead per colour, so a red (denied) or grey (handshake) line gets a matching head
    for (const [id, fill] of [["seq-arrow", "#1d2733"], ["seq-arrow-deny", "#a01818"],
      ["seq-arrow-tls", "#8b9aa8"]]) {
      const marker = svg("marker");
      marker.setAttribute("id", id);
      marker.setAttribute("viewBox", "0 0 10 10");
      marker.setAttribute("refX", "9");
      marker.setAttribute("refY", "5");
      marker.setAttribute("markerWidth", "7");
      marker.setAttribute("markerHeight", "7");
      marker.setAttribute("orient", "auto");
      const arrowHead = svg("path");
      arrowHead.setAttribute("d", "M 0 1 L 9 5 L 0 9 z");
      arrowHead.setAttribute("fill", fill);
      marker.append(arrowHead);
      defs.append(marker);
    }
    diagram.append(defs);

    for (const line of LIFELINES) {
      const x = lifelineX(line.id);
      const headGroup = svg("g");
      headGroup.setAttribute("class", "seq-head");
      const box = svg("rect");
      box.setAttribute("x", String(x - HEAD_WIDTH / 2));
      box.setAttribute("y", String(HEAD_TOP));
      box.setAttribute("width", String(HEAD_WIDTH));
      box.setAttribute("height", String(HEAD_HEIGHT));
      box.setAttribute("rx", "6");
      const boxText = svg("text");
      boxText.setAttribute("x", String(x));
      boxText.setAttribute("y", String(HEAD_TOP + HEAD_HEIGHT / 2));
      boxText.setAttribute("text-anchor", "middle");
      boxText.setAttribute("dominant-baseline", "central");
      boxText.setAttribute("font-size", "13");
      boxText.textContent = line.title;
      headGroup.append(box, boxText);
      diagram.append(headGroup);

      const life = svg("line");
      life.setAttribute("class", "seq-life");
      life.setAttribute("x1", String(x));
      life.setAttribute("y1", String(HEAD_TOP + HEAD_HEIGHT));
      life.setAttribute("x2", String(x));
      life.setAttribute("y2", String(height - 8));
      diagram.append(life);
    }

    const NOTE_WIDTH = 560;
    rows.forEach((message, index) => {
      const rowY = positions[index];
      const group = svg("g");
      let classes = `seq-row seq-${message.kind}`;
      if (animate) {
        classes += " seq-anim";
        group.style.setProperty("--d", `${index * 120}ms`);
      }
      group.setAttribute("class", classes);

      if (message.kind === "note") {
        const x = lifelineX(message.from);
        const boxX = Math.max(8, Math.min(VIEWBOX_WIDTH - 8 - NOTE_WIDTH, x - NOTE_WIDTH / 2));
        const box = svg("rect");
        box.setAttribute("x", String(boxX));
        box.setAttribute("y", String(rowY - 14));
        box.setAttribute("width", String(NOTE_WIDTH));
        box.setAttribute("height", "20");
        box.setAttribute("rx", "4");
        const boxText = svg("text");
        boxText.setAttribute("x", String(boxX + NOTE_WIDTH / 2));  // centred in its (clamped) box
        boxText.setAttribute("y", String(rowY - 4));
        boxText.setAttribute("text-anchor", "middle");
        boxText.setAttribute("dominant-baseline", "central");
        boxText.setAttribute("font-size", "11");
        boxText.textContent = message.label;
        group.append(box, boxText);
      } else {
        const x1 = lifelineX(message.from);
        const x2 = lifelineX(message.to);
        const line = svg("line");
        line.setAttribute("x1", String(x1));
        line.setAttribute("y1", String(rowY));
        line.setAttribute("x2", String(x2));
        line.setAttribute("y2", String(rowY));
        const head = { deny: "seq-arrow-deny", tls: "seq-arrow-tls" }[message.kind] || "seq-arrow";
        line.setAttribute("marker-end", `url(#${head})`);
        const label = svg("text");
        label.setAttribute("x", String((x1 + x2) / 2));
        label.setAttribute("y", String(rowY - 6));
        label.setAttribute("text-anchor", "middle");
        label.setAttribute("font-size", message.kind === "tls" ? "11" : "13");
        label.textContent = message.label;
        group.append(line, label);
      }
      diagram.append(group);
    });

    container.replaceChildren(titleElement, diagram);
  }

  const API = { LIFELINES, buildSequence, serverCheck, pendingSequence, render };
  globalThis.ConsoleSequence = API;
  if (typeof module !== "undefined") module.exports = API;
})();
