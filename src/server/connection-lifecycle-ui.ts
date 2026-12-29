import type { PublicConnectionSummary } from "../core/control-plane-store.js";
import { ACADEMIC_PATH } from "./academic-settings.js";
import { graphDevicePanel } from "./graph-device-ui.js";
import { CONTRACT_EDITOR_PANEL, CONTRACT_EDITOR_SCRIPT } from "./connection-contract-ui.js";
import { escapeHtml as esc } from "../core/validation.js";
import { GRAPH_ACCESS_TOKEN_MAX_LENGTH } from "../services/microsoft/graph-access-token.js";

export function lifecycleActions(conn: PublicConnectionSummary): string {
  const graph = conn.authMode === "oauth2_graph_managed";
  const zotero = conn.authMode === "zotero_personal_read";
  if (!conn.toolCount) return "";
  if (conn.authMode === "zenodo_public") return "";
  if (conn.authMode === "academic_search") {
    return `<div class="actions"><a href="${ACADEMIC_PATH}/${esc(conn.connectionId)}">Academic Search settings</a></div>`;
  }
  if (conn.authMode === "oauth1_zotero" || conn.authMode === "oauth2_authorization_code") {
    return '<p class="lc-hint">This connection uses a separate provider setup for API specification changes.</p>';
  }
  const rotate = conn.status !== "disabled" && (graph || zotero || conn.verificationUrl);
  return `<div class="actions" data-connection="${esc(conn.connectionId)}" data-alias="${esc(conn.alias)}"
    data-mode="${esc(conn.authMode)}" data-generation="${conn.connectionGeneration}" data-version="${conn.credentialVersion}"
    data-graph-grant="${conn.graphGrant ?? "code"}" data-probe="${esc(conn.verificationUrl ?? "")}">
    ${rotate ? `<button type="button" class="${conn.status === "needs_reauth" ? "primary" : "secondary"}" data-action="reauthenticate">${conn.graphGrant === "manual" ? "Replace Access Token" : graph || zotero ? "Reconnect" : "Reauthenticate"}</button>` : ""}
    <button type="button" class="secondary" data-action="duplicate">Duplicate</button>
    <button type="button" class="secondary" data-action="export">Export configuration</button>
    ${!graph && !zotero ? '<button type="button" class="secondary" data-action="contract">Edit API specification</button>' : ""}
  </div>
  ${!rotate && !graph && !zotero && conn.authMode !== "none" && conn.status !== "disabled"
    ? '<p class="lc-hint">XENO can’t verify this account. Use Duplicate to set up a new key and grant access separately.</p>' : ""}`;
}

export function lifecyclePanel(graphOAuth: boolean, zoteroOAuth: boolean, graphDevice: boolean): string {
  return `
<details class="lc-import" id="lc-import">
  <summary>Import connection configuration</summary>
  <p>Choose a XENO v1 JSON export up to 512 KiB. Review the destination and operations before signing in.</p>
  <label>Configuration file <input type="file" accept=".json,application/json" id="lc-file"></label>
</details>
<dialog id="lc-panel" aria-labelledby="lc-title" data-graph="${graphOAuth}" data-device="${graphDevice}" data-zotero="${zoteroOAuth}">
  <header>
    <button type="button" class="secondary" id="lc-close">Close</button>
    <small class="lc-hint" id="lc-context"></small>
    <h2 id="lc-title" tabindex="-1" autofocus></h2>
    <strong id="lc-steps"></strong>
    <p id="lc-status" role="status" aria-live="polite"></p>
  </header>
  <div id="lc-content">
    ${CONTRACT_EDITOR_PANEL}
    <button type="button" id="lc-retry" class="primary" hidden>Review again</button>
    <div id="lc-export" hidden>
      <p>This file contains the API configuration only. It excludes credentials, account identity and MCP grants.</p>
      <p class="lc-hint">Review paths and schema values for other private data before sharing. Import requires a new connection.</p>
      <a class="lc-link" id="lc-download" download="xeno-connection-v1.json">Download JSON</a>
    </div>
    <div id="lc-fields" hidden>
      <div id="lc-review">
        <p><strong id="lc-service"></strong><br><span id="lc-auth-type" class="lc-hint"></span></p>
        <strong>Destination</strong> <code id="lc-destination"></code>
        <details open><summary id="lc-operation-count"></summary><ul id="lc-operations" tabindex="0"></ul></details>
        <details><summary>Inspect configuration</summary><pre id="lc-spec" tabindex="0"></pre></details>
        <p class="lc-hint">This review lasts five minutes. Credentials, account details and MCP grants stay with the original connection.</p>
        <label class="lc-check"><input type="checkbox" id="lc-confirm"> I approve the destination and listed operations.</label>
        <label class="lc-check" id="lc-writes"><input type="checkbox" id="lc-write"> Allow the listed writes.</label>
        <label class="lc-check" id="lc-deletes"><input type="checkbox" id="lc-delete"> Allow DELETE or custom operations that may permanently remove data.</label>
        <div class="actions"><button type="button" class="primary" id="lc-next">Continue</button></div>
      </div>
      <div id="lc-auth" hidden>
        <div id="lc-new">
        <label>New alias <input id="lc-alias" type="text" maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="work_account" aria-describedby="lc-format"></label>
        <p class="lc-hint" id="lc-format">Start with a letter. Use 2–32 lowercase letters, digits or single underscores.</p>
        <label id="lc-account">New account label <input id="lc-subject" type="text" maxlength="256" autocomplete="off" autocapitalize="none" spellcheck="false">
          <span class="lc-hint">For your reference only. This label cannot verify the account.</span></label>
        </div>
      <p id="lc-warning" class="warn"></p>
      <p id="lc-zotero-settings" hidden>OAuth is unconfigured for this provider. <a href="/admin/connections/provider-settings#settings-zotero">Set up OAuth</a></p>
      <label id="lc-password"><span id="lc-key-label"></span><input id="lc-key" type="password" maxlength="4096" autocomplete="new-password" spellcheck="false"></label>
      <div class="actions">
        <button class="secondary" type="button" id="lc-back">Back</button>
        <button class="primary" type="button" id="lc-submit"></button>
        <button class="primary" type="button" id="lc-oauth"></button>
        <button class="primary" type="button" id="lc-device">Sign in with a device code</button>
      </div>
      </div>
    </div>
  </div>
${graphDevice ? graphDevicePanel() : ""}
</dialog>
<script src="/admin/assets/connection-lifecycle.js" defer></script>`;
}

export const LIFECYCLE_SCRIPT = String.raw`
(() => {
  const el = name => document.getElementById('lc-' + name);
  const panel = el('panel');
  if (!panel) return;
  const devicePanel = panel.querySelector('[data-graph-device]');
  const deviceActive = () => devicePanel?.dataset.active === 'true';
  const cards = [...document.querySelectorAll('article.service')];
  const search = el('search');
  const statusFilter = el('filter');
  const filter = () => {
    const text = search.value.toLowerCase().trim();
    const state = statusFilter.value;
    let count = 0;
    for (const card of cards) {
      card.hidden = (state !== '' && card.dataset.status !== state) || !card.dataset.search.toLowerCase().includes(text);
      if (!card.hidden) count++;
    }
    el('count').textContent = count ? 'Showing ' + count + ' of ' + cards.length : 'No matches. Clear the search or change the status filter.';
  };
  if (search) {
    const isApple = /Mac|iPhone|iPad/.test(navigator.platform);
    const shortcut = document.querySelector('.search-shortcut');
    shortcut.textContent = isApple ? '⌘ K' : 'Ctrl K';
    shortcut.hidden = false;
    search.setAttribute('aria-keyshortcuts', 'Meta+K Control+K');
    search.addEventListener('input', filter);
    statusFilter.addEventListener('change', filter);
    document.addEventListener('keydown', event => {
      if (event.defaultPrevented || event.isComposing || panel.open) return;
      if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey &&
          event.key.toLowerCase() === 'k' &&
          !event.target.closest('input:not(#lc-search), textarea, select, [contenteditable]')) {
        event.preventDefault();
        search.focus();
        search.select();
      } else if (event.target === search && event.key === 'Escape' && search.value) {
        event.preventDefault();
        search.value = '';
        filter();
      }
    });
    for (const link of document.querySelectorAll('[data-activity-connection]')) {
      link.addEventListener('click', () => {
        const card = document.getElementById(link.hash.slice(1));
        if (card?.hidden) {
          search.value = statusFilter.value = '';
          filter();
        }
      });
    }
    filter();
  }
  for (const form of document.querySelectorAll('article.service form[action$="/delete"]')) {
    form.addEventListener('submit', event => {
      const name = form.closest('article').querySelector('h3').textContent;
      if (!confirm('Delete ' + name + '? Its credentials will be removed and MCP access will stop.')) event.preventDefault();
    });
  }
  ${CONTRACT_EDITOR_SCRIPT}
  let pending, retryReview, busy = false;
  const status = (message, error = false) => {
    el('status').textContent = message;
    el('status').classList.toggle('error', error);
  };
  const clear = () => {
    pending = retryReview = null; contract.clear();
    el('retry').hidden = true;
    for (const name of ['steps', 'service', 'auth-type', 'destination', 'operation-count', 'warning']) el(name).textContent = '';
    for (const name of ['key', 'alias', 'subject', 'file']) el(name).value = '';
    for (const name of ['confirm', 'write', 'delete']) el(name).checked = false;
    el('spec').textContent = ''; el('spec').parentElement.open = false;
    el('operations').replaceChildren(); el('operations').parentElement.open = true;
    el('fields').hidden = el('export').hidden = true;
    if (devicePanel) devicePanel.hidden = true;
    if (el('download').hasAttribute('href')) {
      URL.revokeObjectURL(el('download').href);
      el('download').removeAttribute('href');
    }
    status('');
  };
  const open = (title, context) => {
    clear();
    el('title').textContent = title;
    el('context').textContent = context;
    panel.showModal();
    el('content').scrollTop = 0;
  };
  const run = async task => {
    if (busy) return;
    busy = true; el('fields').inert = true; el('close').disabled = true; contract.setBusy(true);
    try { await task(); }
    catch (error) {
      if (error.authRequired) clear();
      if (error.restartReview && pending?.summary) {
        const { source, configuration } = pending;
        clear();
        retryReview = { source, configuration };
        el('retry').hidden = false;
        el('retry').focus();
      }
      status(error.feedback || 'Request interrupted. Check Connected Services before retrying.', true);
      if (error.authRequired) {
        const link = document.createElement('a');
        link.href = '/admin/login'; link.textContent = 'Sign in to XENO';
        el('status').append(' ', link);
        link.focus();
      }
    } finally {
      busy = false; el('fields').inert = false; el('close').disabled = false; contract.setBusy(false);
    }
  };
  const post = async (path, body) => {
    const response = await fetch('/admin/connections/' + path, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/json', 'X-Xeno-Control-Plane': '1' }, body: JSON.stringify(body)
    });
    if (response.status === 401) throw Object.assign(new Error(), {
      feedback: 'Your session expired. Sign in and restart this action.', authRequired: true
    });
    const data = await response.json();
    if (!response.ok) throw Object.assign(new Error(), {
      restartReview: data.error === 'invalid_review',
      feedback: data.error_description || 'Request rejected. Reload and start again.'
    });
    return data;
  };
  const contract = createContractEditor(el, run, post, status);
  const show = (key, provider, mode) => {
    const rotation = Boolean(pending.rotation);
    const manual = provider === 'graph' && (!rotation || pending.rotation.graphGrant === 'manual');
    const device = provider === 'graph' && panel.dataset.device === 'true' &&
      (!rotation || pending.rotation.graphGrant === 'device');
    const oauth = provider && panel.dataset[provider] === 'true' &&
      (!rotation || provider !== 'graph' || pending.rotation.graphGrant === 'code');
    key = key || manual;
    el('review').hidden = rotation;
    el('auth').hidden = !rotation;
    el('new').hidden = el('back').hidden = rotation;
    el('steps').textContent = rotation ? 'Verify the same account' : 'Step 1 of 2 · Review configuration';
    el('next').disabled = Boolean(provider && !oauth && !device && !key);
    el('password').hidden = !key;
    el('key-label').textContent = manual ? 'Access Token' :
      mode === 'bearer_secret' || mode === 'bearer' ? 'Fresh bearer token' : 'Fresh API key';
    el('key').maxLength = manual ? ${GRAPH_ACCESS_TOKEN_MAX_LENGTH} : 4096;
    el('oauth').hidden = !oauth;
    el('zotero-settings').hidden = provider !== 'zotero' || oauth;
    el('device').hidden = !device;
    el('oauth').textContent = provider === 'graph' ? 'Sign in with Microsoft' : 'Sign in with Zotero';
    el('submit').hidden = Boolean(provider && !key);
    el('submit').textContent = manual ? (rotation ? 'Verify and replace Access Token' : 'Connect with Access Token') :
      rotation ? 'Verify and replace credential' : 'Register new connection';
    el('fields').hidden = false;
    if (provider && !oauth && !device && !key) {
      status('Microsoft sign-in is unavailable. Ask the XENO operator to configure the app.', true);
    } else status('');
  };
  const review = (data, source) => {
    pending = { ...data, source };
    const s = data.summary;
    const aliases = new Set([...document.querySelectorAll('[data-alias]')].map(row => row.dataset.alias));
    const stem = s.service.toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 26).replace(/_+$/, '');
    let n = 2;
    while (aliases.has(stem + '_' + n)) n++;
    el('alias').value = stem + '_' + n;
    el('service').textContent = s.service;
    el('auth-type').textContent = s.authentication === 'apiKeyAuthorization' ? 'API key in the Authorization header' :
      s.authentication === 'bearer' ? 'Bearer token' : s.authentication === 'none' ? 'No authentication' : s.authentication;
    el('destination').textContent = s.destination;
    el('operation-count').textContent = s.operations.length + (s.operations.length === 1 ? ' operation' : ' operations');
    el('spec').textContent = JSON.stringify(JSON.parse(data.configuration), null, 2);
    for (const line of s.operations) {
      const li = document.createElement('li'); li.textContent = line; el('operations').append(li);
    }
    el('account').hidden = s.kind !== 'api';
    el('writes').hidden = !s.writes; el('deletes').hidden = !s.deletes;
    el('warning').textContent = 'New connection to ' + s.destination + '. MCP clients need new consent.' +
      (s.graph ? ' Use a fresh delegated Access Token or an available sign-in method.' :
        s.key ? ' Only enter a credential if you trust this destination.' : s.oauth ? ' Sign in to authorize this account.' : ' This API uses no credential.');
    show(s.key, s.graph ? 'graph' : s.oauth ? 'zotero' : null, s.authentication);
  };
  el('retry').addEventListener('click', () => run(async () => {
    if (!retryReview) return;
    const { source, configuration } = retryReview;
    clear();
    el('title').focus();
    el('content').scrollTop = 0;
    status('Checking configuration…');
    // Recheck the source for a duplicate, including its current portability and alias.
    review(source ? await post(source + '/duplicate', {}) : await post('config/review', { configuration }), source);
  }));
  for (const button of document.querySelectorAll('[data-connection] [data-action]')) {
    button.addEventListener('click', () => run(async () => {
      const row = button.parentElement.dataset;
      const action = button.dataset.action;
      open(button.textContent, row.alias);
      if (action === 'contract') return contract.open(row);
      if (action === 'reauthenticate') {
        pending = { rotation: row };
        el('warning').textContent = 'Use the original account. Reauthentication invalidates this connection’s MCP grants. To switch accounts, use Duplicate.' +
          (row.probe ? ' XENO will check both credentials at ' + row.probe + '.' : '');
        const graph = row.mode === 'oauth2_graph_managed';
        show(!graph, graph ? 'graph' : row.mode === 'zotero_personal_read' ? 'zotero' : null, row.mode);
        return;
      }
      status('Preparing configuration…');
      const data = await post(row.connection + '/' + action, {});
      if (action === 'duplicate') return review(data, row.connection);
      el('download').href = URL.createObjectURL(new Blob([data.configuration], { type: 'application/json' }));
      el('export').hidden = false;
      status('');
    }));
  }
  el('file').addEventListener('change', () => run(async () => {
    const file = el('file').files[0]; if (!file) return;
    open('Review imported connection', 'XENO configuration');
    if (file.size > 512 * 1024) return status('Configuration exceeds 512 KiB.', true);
    status('Checking configuration…');
    let configuration;
    try { configuration = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer()); }
    catch { return status('Choose a readable UTF-8 JSON export.', true); }
    review(await post('config/review', { configuration }));
  }));
  const invalid = (name, message) => {
    status(message, true);
    el(name).focus();
  };
  el('next').addEventListener('click', () => {
    if (!pending?.summary) return;
    const s = pending.summary;
    if (!el('confirm').checked || (s.writes && !el('write').checked) || (s.deletes && !el('delete').checked))
      return invalid(!el('confirm').checked ? 'confirm' : s.writes && !el('write').checked ? 'write' : 'delete',
        'Review the destination and check each required approval.');
    el('review').hidden = true; el('auth').hidden = false;
    el('steps').textContent = 'Step 2 of 2 · New connection';
    status(''); el('alias').focus(); el('content').scrollTop = 0;
  });
  el('back').addEventListener('click', () => {
    el('key').value = ''; el('auth').hidden = true; el('review').hidden = false;
    el('steps').textContent = 'Step 1 of 2 · Review configuration';
    status(''); el('title').focus(); el('content').scrollTop = 0;
  });
  const submit = (oauth, device = false) => {
    if (!pending || busy || el('auth').hidden) return;
    const { rotation, summary, review, configuration } = pending;
    const body = {};
    if (rotation) {
      body.expectedVersion = Number(rotation.version); body.expectedGeneration = Number(rotation.generation);
    } else {
      if (!el('confirm').checked) return invalid('confirm', 'Approve the destination and operations first.');
      if (summary.writes && !el('write').checked) return invalid('write', 'Approve the listed writes to continue.');
      if (summary.deletes && !el('delete').checked) return invalid('delete', 'Approve DELETE or custom operations separately.');
      const alias = el('alias').value.trim();
      if (!/^[a-z][a-z0-9_]{1,31}$/.test(alias) || alias.includes('__')) return invalid('alias', 'Enter a valid new alias.');
      if (summary.kind === 'api') {
        body.providerSubject = el('subject').value.trim();
        if (!body.providerSubject) return invalid('subject', 'Enter a new account label.');
      }
      Object.assign(body, { alias, configuration, review, confirm: true, approveWrites: summary.writes, approveDeletes: summary.deletes });
    }
    if (device) body.device = true;
    if (oauth) body.oauth = true;
    else if (!el('password').hidden) {
      if (!el('key').value) return invalid('key', 'Enter a fresh credential.');
      if (summary?.graph || rotation?.graphGrant === 'manual') body.accessToken = el('key').value;
      else body.credential = el('key').value;
    }
    el('key').value = '';
    run(async () => {
      status(oauth ? 'Starting sign-in…' : rotation ? 'Verifying account…' : 'Registering connection…');
      let result;
      try { result = await post(rotation ? rotation.connection + '/reauthenticate' : 'config/register', body); }
      finally { delete body.credential; delete body.accessToken; }
      clear();
      if (result.device && devicePanel) {
        devicePanel.dispatchEvent(new CustomEvent('xeno-device-start', { detail: result.device }));
      } else if (oauth) {
        const url = new URL(result.location);
        if (!['https://login.microsoftonline.com', 'https://www.zotero.org'].includes(url.origin)) throw new Error();
        location.assign(url.href);
      } else if (!rotation && result.appearanceUrl) {
        location.assign(result.appearanceUrl);
      } else {
        history.replaceState(null, '', '/admin#' + result.connection.connectionId);
        location.reload();
      }
    });
  };
  el('submit').addEventListener('click', () => submit(false));
  el('oauth').addEventListener('click', () => submit(true));
  el('device').addEventListener('click', () => submit(true, true));
  const dismiss = () => {
    if (deviceActive()) devicePanel.querySelector('[data-device-cancel]').click();
    else panel.close();
  };
  el('close').addEventListener('click', dismiss);
  panel.addEventListener('cancel', event => {
    if (busy || deviceActive()) {
      event.preventDefault();
      if (!busy) dismiss();
    }
  });
  panel.addEventListener('close', () => {
    const id = contract.refreshConnection();
    clear();
    if (id) {
      history.replaceState(null, '', '/admin#' + id);
      location.reload();
    }
  });
  window.addEventListener('pagehide', () => { if (!deviceActive()) { panel.close(); clear(); } });
})();
`;
