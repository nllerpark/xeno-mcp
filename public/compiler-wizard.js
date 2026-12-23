/**
 * XENO / XENOMORPH — Static browser OpenAPI-to-MCP policy wizard.
 * Pure local browser logic: zero network calls, zero plaintext secrets, strict secret-ref validation.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

(function () {
  const specFile = document.getElementById("spec-file");
  const specText = document.getElementById("spec-text");
  const inspectBtn = document.getElementById("inspect-btn");
  const inspectStatus = document.getElementById("inspect-status");
  const serviceIdInput = document.getElementById("service-id");
  const baseOriginInput = document.getElementById("base-origin");
  const basePathInput = document.getElementById("base-path");
  const authTypeSelect = document.getElementById("auth-type");
  const authFieldsDiv = document.getElementById("auth-fields");
  const allowWriteCheckbox = document.getElementById("allow-write");
  const respectBackoffCheckbox = document.getElementById("respect-backoff");
  const operationsListDiv = document.getElementById("operations-list");
  const buildPolicyBtn = document.getElementById("build-policy-btn");
  const policyError = document.getElementById("policy-error");
  const policyOutput = document.getElementById("policy-output");
  const cliOutput = document.getElementById("cli-output");

  const SECRET_REF_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
  const SERVICE_ID_RE = /^[a-z][a-z0-9_-]{1,31}$/;
  let discoveredOps = [];

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderAuthFields() {
    const t = authTypeSelect.value;
    if (t === "none") {
      authFieldsDiv.innerHTML = `<p class="hint">No upstream credentials attached.</p>`;
      return;
    }
    if (t === "bearer") {
      authFieldsDiv.innerHTML = `
        <div class="field-row"><label for="auth-scheme">OpenAPI securityScheme name</label><input id="auth-scheme" type="text" value="bearerAuth" /></div>
        <div class="field-row"><label for="auth-secret-ref">Host Secret Reference Name (env/secret name ONLY, NEVER raw token)</label><input id="auth-secret-ref" type="text" value="API_BEARER_TOKEN" /></div>
      `;
      return;
    }
    if (t === "apiKeyHeader") {
      authFieldsDiv.innerHTML = `
        <div class="field-row"><label for="auth-scheme">OpenAPI securityScheme name</label><input id="auth-scheme" type="text" value="apiKeyAuth" /></div>
        <div class="field-row"><label for="auth-header">Header Name (e.g. X-API-Key)</label><input id="auth-header" type="text" value="X-API-Key" /></div>
        <div class="field-row"><label for="auth-secret-ref">Host Secret Reference Name (env/secret name ONLY, NEVER raw key)</label><input id="auth-secret-ref" type="text" value="SERVICE_API_KEY" /></div>
      `;
      return;
    }
    if (t === "apiKeyAuthorization") {
      authFieldsDiv.innerHTML = `
        <p class="hint">For a security scheme of type apiKey, in header, named Authorization. The host sends the opaque key as the exact header value.</p>
        <div class="field-row"><label for="auth-scheme">OpenAPI securityScheme name</label><input id="auth-scheme" type="text" value="apiKeyAuth" /></div>
        <div class="field-row"><label for="auth-secret-ref">Host Secret Reference Name (env/secret name ONLY, NEVER raw key)</label><input id="auth-secret-ref" type="text" value="SERVICE_API_KEY" /></div>
      `;
      return;
    }
    authFieldsDiv.innerHTML = `
      <div class="field-row"><label for="auth-scheme">OpenAPI oauth2 securityScheme name</label><input id="auth-scheme" type="text" value="providerOAuth" /></div>
      <div class="field-row"><label for="oauth-issuer">Pinned HTTPS Issuer URL (RFC 9207)</label><input id="oauth-issuer" type="url" placeholder="https://auth.example.com" /></div>
      <div class="field-row"><label for="oauth-auth-url">Pinned HTTPS Authorization URL</label><input id="oauth-auth-url" type="url" placeholder="https://auth.example.com/oauth/authorize" /></div>
      <div class="field-row"><label for="oauth-token-url">Pinned HTTPS Token URL</label><input id="oauth-token-url" type="url" placeholder="https://auth.example.com/oauth/token" /></div>
      <div class="field-row"><label for="oauth-cid-ref">Host Secret Ref for client_id</label><input id="oauth-cid-ref" type="text" value="UPSTREAM_CLIENT_ID" /></div>
      <div class="field-row"><label for="oauth-csec-ref">Optional Host Secret Ref for client_secret</label><input id="oauth-csec-ref" type="text" placeholder="UPSTREAM_CLIENT_SECRET" /></div>
      <div class="field-row"><label for="oauth-scopes">Operator-Approved Upstream Scopes (space-separated)</label><input id="oauth-scopes" type="text" value="records:read" /></div>
    `;
  }

  function extractOpsFromJsonSpec(doc) {
    const ops = [];
    if (Array.isArray(doc.servers) && doc.servers[0] && typeof doc.servers[0].url === "string") {
      try {
        const u = new URL(doc.servers[0].url);
        if (!baseOriginInput.value.trim()) baseOriginInput.value = u.origin;
        if (!basePathInput.value.trim() && u.pathname && u.pathname !== "/") {
          basePathInput.value = u.pathname.replace(/\/+$/, "");
        }
      } catch {
        // leave for manual entry
      }
    } else if (doc.swagger === "2.0" && typeof doc.host === "string") {
      if (!baseOriginInput.value.trim()) baseOriginInput.value = "https://" + doc.host;
      if (!basePathInput.value.trim() && typeof doc.basePath === "string" && doc.basePath !== "/") {
        basePathInput.value = doc.basePath.replace(/\/+$/, "");
      }
    }

    const paths = doc.paths && typeof doc.paths === "object" ? doc.paths : {};
    for (const [pathKey, item] of Object.entries(paths)) {
      if (!item || typeof item !== "object") continue;
      for (const method of ["get", "head", "post", "put", "patch", "delete"]) {
        if (!item[method] || typeof item[method] !== "object") continue;
        const op = item[method];
        const upper = method.toUpperCase();
        const opKey = typeof op.operationId === "string" && op.operationId.trim()
          ? op.operationId.trim()
          : `${upper} ${pathKey}`;
        const defaultEffect = upper === "GET" || upper === "HEAD" ? "read" : "write";
        ops.push({ opKey, method: upper, path: pathKey, defaultEffect });
      }
    }
    return ops;
  }

  function renderOperations() {
    if (discoveredOps.length === 0) {
      operationsListDiv.innerHTML = `<p class="hint">No operations discovered. For YAML, use <code>npm run compiler:generate</code> with a policy file that lists the operations you approve.</p>`;
      return;
    }
    operationsListDiv.innerHTML = discoveredOps
      .map((op, idx) => {
        const isMutating = !["GET", "HEAD"].includes(op.method);
        const isDelete = op.method === "DELETE";
        return `
          <div class="secret-item">
            <label>
              <input type="checkbox" class="op-include" data-idx="${idx}" />
              <code>${escapeHtml(op.method)} ${escapeHtml(op.path)}</code> (<code>${escapeHtml(op.opKey)}</code>)
            </label>
            <div class="operation-controls">
              <label for="op-effect-${idx}">Effect</label>
              <select id="op-effect-${idx}" class="op-effect" data-idx="${idx}">
                ${isMutating ? "" : `<option value="read" selected>read</option>`}
                <option value="write" ${isMutating ? "selected" : ""}>write</option>
              </select>
              <label>
                <input type="checkbox" class="op-write-approve" data-idx="${idx}" />
                Approve writes
              </label>
              ${
                isDelete
                  ? `<label class="destructive-approval">
                <input type="checkbox" class="op-destructive-approve" data-idx="${idx}" />
                Approve destructive DELETE
              </label>`
                  : ""
              }
            </div>
          </div>
        `;
      })
      .join("");
  }

  specFile.addEventListener("change", async () => {
    const file = specFile.files && specFile.files[0];
    if (!file) return;
    specText.value = await file.text();
  });

  inspectBtn.addEventListener("click", () => {
    const raw = specText.value.trim();
    if (!raw) {
      inspectStatus.textContent = "Paste or load a JSON specification first.";
      return;
    }
    if (raw.startsWith("{")) {
      try {
        const parsed = JSON.parse(raw);
        discoveredOps = extractOpsFromJsonSpec(parsed);
        inspectStatus.textContent = `Parsed JSON spec: discovered ${discoveredOps.length} candidate operation(s). Select only those you explicitly approve.`;
        renderOperations();
      } catch (err) {
        inspectStatus.textContent = "JSON parse error: " + (err instanceof Error ? err.message : String(err));
      }
    } else {
      discoveredOps = [];
      inspectStatus.textContent =
        "Browser inspection requires JSON. To compile YAML, use npm run compiler:generate with the specification and a policy file.";
      renderOperations();
    }
  });

  buildPolicyBtn.addEventListener("click", () => {
    policyError.hidden = true;
    try {
      const serviceId = serviceIdInput.value.trim();
      if (!SERVICE_ID_RE.test(serviceId)) {
        throw new Error("serviceId must match ^[a-z][a-z0-9_-]{1,31}$");
      }
      const baseOrigin = baseOriginInput.value.trim();
      const parsedOrigin = new URL(baseOrigin);
      const originHost = parsedOrigin.hostname.toLowerCase();
      if (
        parsedOrigin.protocol !== "https:" ||
        parsedOrigin.pathname !== "/" ||
        parsedOrigin.username ||
        parsedOrigin.password ||
        !originHost.includes(".") ||
        originHost.endsWith(".") ||
        originHost === "localhost" ||
        originHost.endsWith(".localhost") ||
        originHost.endsWith(".local") ||
        originHost.endsWith(".internal") ||
        originHost.startsWith("[") ||
        /^(\d{1,3}\.){3}\d{1,3}$/.test(originHost) ||
        /^(0x[0-9a-f]+|\d+)$/i.test(originHost)
      ) {
        throw new Error("baseOrigin must be a bare public https:// hostname (no IP literals, userinfo, or local hosts)");
      }
      const basePath = basePathInput.value.trim();
      const authType = authTypeSelect.value;
      let auth;
      if (authType === "none") {
        auth = { type: "none" };
      } else if (authType === "bearer") {
        const schemeName = document.getElementById("auth-scheme").value.trim();
        const secretRef = document.getElementById("auth-secret-ref").value.trim();
        if (!SECRET_REF_RE.test(secretRef)) {
          throw new Error("secretRef must match ^[A-Z][A-Z0-9_]{1,63}$ (never paste plaintext tokens)");
        }
        auth = { type: "bearer", schemeName, secretRef };
      } else if (authType === "apiKeyAuthorization") {
        const schemeName = document.getElementById("auth-scheme").value.trim();
        const secretRef = document.getElementById("auth-secret-ref").value.trim();
        if (!schemeName || !SECRET_REF_RE.test(secretRef)) {
          throw new Error("A schemeName and valid secretRef are required (never paste plaintext keys)");
        }
        auth = { type: "apiKeyAuthorization", schemeName, secretRef };
      } else if (authType === "apiKeyHeader") {
        const schemeName = document.getElementById("auth-scheme").value.trim();
        const headerName = document.getElementById("auth-header").value.trim();
        if (headerName.toLowerCase() === "authorization") {
          throw new Error("Select Raw Authorization API Key for an apiKey security scheme named Authorization");
        }
        const secretRef = document.getElementById("auth-secret-ref").value.trim();
        if (!SECRET_REF_RE.test(secretRef)) {
          throw new Error("secretRef must match ^[A-Z][A-Z0-9_]{1,63}$ (never paste plaintext keys)");
        }
        auth = { type: "apiKeyHeader", schemeName, headerName, secretRef };
      } else {
        const schemeName = document.getElementById("auth-scheme").value.trim();
        const issuer = document.getElementById("oauth-issuer").value.trim();
        const authorizationUrl = document.getElementById("oauth-auth-url").value.trim();
        const tokenUrl = document.getElementById("oauth-token-url").value.trim();
        const clientIdSecretRef = document.getElementById("oauth-cid-ref").value.trim();
        const clientSecretRef = document.getElementById("oauth-csec-ref").value.trim();
        const allowedScopes = document
          .getElementById("oauth-scopes")
          .value.trim()
          .split(/\s+/)
          .filter(Boolean);
        if (!SECRET_REF_RE.test(clientIdSecretRef)) {
          throw new Error("clientIdSecretRef must match ^[A-Z][A-Z0-9_]{1,63}$");
        }
        if (clientSecretRef && !SECRET_REF_RE.test(clientSecretRef)) {
          throw new Error("clientSecretRef must match ^[A-Z][A-Z0-9_]{1,63}$");
        }
        auth = {
          type: "oauth2AuthorizationCode",
          schemeName,
          issuer,
          authorizationUrl,
          tokenUrl,
          clientIdSecretRef,
          ...(clientSecretRef ? { clientSecretRef } : {}),
          allowedScopes,
          requireIssParam: true
        };
      }

      const operations = [];
      let hasApprovedDelete = false;
      const checkboxes = operationsListDiv.querySelectorAll(".op-include");
      checkboxes.forEach((cb) => {
        if (!cb.checked) return;
        const idx = Number(cb.dataset.idx);
        const op = discoveredOps[idx];
        const effectEl = operationsListDiv.querySelector(`.op-effect[data-idx="${idx}"]`);
        const approveEl = operationsListDiv.querySelector(`.op-write-approve[data-idx="${idx}"]`);
        const destructiveEl = operationsListDiv.querySelector(`.op-destructive-approve[data-idx="${idx}"]`);
        const effect = effectEl.value;
        const explicitWriteApproval = Boolean(approveEl.checked);
        const explicitDestructiveApproval = Boolean(destructiveEl && destructiveEl.checked);
        if (effect === "write" && (!allowWriteCheckbox.checked || !explicitWriteApproval)) {
          throw new Error(
            `Write operation '${op.opKey}' requires both global allowWrite and per-operation explicitWriteApproval`
          );
        }
        if (op.method === "DELETE" && !explicitDestructiveApproval) {
          throw new Error(
            `Destructive DELETE operation '${op.opKey}' requires explicitDestructiveApproval`
          );
        }
        if (op.method === "DELETE") hasApprovedDelete = true;
        operations.push({
          operationKey: op.opKey,
          effect,
          ...(effect === "write" ? { explicitWriteApproval: true } : {}),
          ...(op.method === "DELETE" ? { explicitDestructiveApproval: true } : {})
        });
      });

      const policy = {
        serviceId,
        baseOrigin: parsedOrigin.origin,
        ...(basePath ? { basePath } : {}),
        auth,
        allowWrite: allowWriteCheckbox.checked,
        ...(hasApprovedDelete ? { allowDestructive: true } : {}),
        respectBackoffHeaders: respectBackoffCheckbox.checked,
        operations
      };

      policyOutput.textContent = JSON.stringify(policy, null, 2);
      cliOutput.textContent = [
        "# 1. Save the JSON above as xeno.compiler.json and run the strict local compiler generator:",
        "npm run build",
        `npm run compiler:generate -- --spec ./openapi.json --policy ./xeno.compiler.json --out ./generated/${serviceId}`,
        "",
        "# 2. Review generated compiled-ir.json, node-entrypoint.mjs, worker-entrypoint.ts, and wrangler.compiled.jsonc.",
        "# 3. Provision host secret references (never commit plaintext secrets) and test locally before any deployment."
      ].join("\n");
    } catch (err) {
      policyError.textContent = err instanceof Error ? err.message : String(err);
      policyError.hidden = false;
    }
  });

  authTypeSelect.addEventListener("change", renderAuthFields);
  renderAuthFields();
})();
