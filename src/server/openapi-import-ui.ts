/** Same-origin dashboard script, with all spec-derived values rendered as text. */
import { API_TEMPLATE_CATALOG, createApiTemplate } from "../compiler/templates.js";

const browserTemplates = API_TEMPLATE_CATALOG.filter(template => template.browserImport)
  .map(template => ({ ...template, spec: createApiTemplate(template.dialect, template.auth).spec }));

export const IMPORT_UI_SCRIPT = String.raw`
(() => {
  const get = id => document.getElementById('import-' + id);
  if (!get('spec')) return;
  const status = get('status');
  const categories = ['read', 'write', 'delete'];
  let snapshot = null;
  let preview = null;
  let groups = [];
  let rows = [];
  let busy = false;
  const templates = ${JSON.stringify(browserTemplates)};
  const message = value => { status.textContent = value; };
  const requestFailed = error => {
    message(error.message);
    if (error.authRequired) {
      const link = document.createElement('a');
      link.href = '/admin/login'; link.target = '_blank'; link.rel = 'noopener';
      link.textContent = 'Sign in to XENO'; status.append(' ', link);
    }
  };
  const category = row => row.op.destructive ? 'delete' : row.write.checked ? 'write' : 'read';
  const selected = () => rows.filter(row => row.include.checked);
  const approvalBlocker = () => {
    if (!preview) return 'Inspect the specification first.';
    if (snapshot !== get('spec').value) return 'The specification changed. Inspect it again before registering.';
    const chosen = selected();
    if (!chosen.length) return 'Select at least one operation.';
    if (chosen.length > 64) return 'Select no more than 64 operations.';
    if (!get('confirm').checked) return 'Approve the HTTPS destination.';
    if (chosen.some(row => category(row) === 'delete') && !get('delete-confirm').checked) return 'Explicitly approve the selected DELETE operations.';
    return '';
  };
  const update = () => {
    for (const name of categories) {
      const members = rows.filter(row => category(row) === name);
      const count = members.filter(row => row.include.checked).length;
      const box = get(name + '-all');
      box.disabled = members.length === 0;
      box.checked = members.length > 0 && count === members.length;
      box.indeterminate = count > 0 && count < members.length;
      get(name + '-count').textContent = count + ' of ' + members.length;
    }
    const count = selected().length;
    const hasDelete = selected().some(row => category(row) === 'delete');
    get('delete-confirmation').hidden = !hasDelete;
    if (!hasDelete) get('delete-confirm').checked = false;
    const blocker = approvalBlocker();
    get('selection-count').textContent = count + ' selected (maximum 64)' + (blocker ? ' — ' + blocker : '');
    get('register').disabled = busy || Boolean(blocker);
    get('register').title = busy ? 'A request is already in progress.' : blocker;
  };
  const clear = () => {
    snapshot = null; preview = null; groups = []; rows = [];
    get('managed-microsoft').hidden = true;
    get('review').hidden = true; get('advanced').open = false;
    get('credential').value = '';
    get('confirm').checked = get('delete-confirm').checked = false;
    get('operations').replaceChildren(); get('auth').replaceChildren(); update();
  };
  const post = async (path, body) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    const uncertain = path.endsWith('/inspect') ? '' : ' The connection may already exist. Check Connected Services before trying again.';
    let reference = '';
    const failure = text => Object.assign(new Error(text + reference), { importFailure: true });
    try {
      const response = await fetch(path, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal,
        headers: { 'Content-Type': 'application/json', 'X-Xeno-Control-Plane': '1' },
        body: JSON.stringify(body)
      });
      const requestId = response.headers.get('X-Xeno-Request-Id');
      if (requestId && /^imp_[A-Za-z0-9_-]{16}$/.test(requestId)) reference = ' Reference: ' + requestId + '.';
      if (response.status === 401) {
        throw Object.assign(failure('Sign in to XENO again, then return to this page to register. The administrator session is missing or has expired.'), { authRequired: true });
      }
      if (!(response.headers.get('content-type') || '').toLowerCase().includes('application/json')) {
        throw failure('The server returned a non-JSON response (HTTP ' + response.status + ').' + uncertain);
      }
      let data;
      try { data = await response.json(); }
      catch {
        if (controller.signal.aborted) throw new Error();
        throw failure('The server returned an unreadable JSON response (HTTP ' + response.status + ').' + uncertain);
      }
      if (!data || typeof data !== 'object' || Array.isArray(data)) throw failure('The server returned an unexpected response.' + uncertain);
      if (!response.ok) {
        const detail = typeof data.error_description === 'string' ? data.error_description.slice(0, 2048) : 'Request rejected (HTTP ' + response.status + ').';
        throw failure(detail + (response.status >= 500 ? uncertain : ''));
      }
      return data;
    } catch (error) {
      if (error?.importFailure) throw error;
      throw failure((controller.signal.aborted ? 'The request timed out after 30 seconds.' : 'The request could not reach the server or its response was interrupted.') + uncertain);
    } finally { clearTimeout(timer); }
  };
  const setBusy = value => {
    busy = value; get('inspect').disabled = value;
    get('spec').disabled = value; get('file').disabled = value;
    get('template-panel').inert = value;
    get('review').inert = value; update();
  };
  const option = (value, text) => {
    const item = document.createElement('option'); item.value = value; item.textContent = text; return item;
  };
  for (const dialect of new Set(templates.map(template => template.dialect))) {
    get('template-dialect').append(option(dialect, dialect.replace('openapi-', 'OpenAPI ').replace('swagger-', 'Swagger ')));
  }
  const setTemplateAuth = () => {
    const prior = get('template-auth').value;
    get('template-auth').replaceChildren();
    for (const template of templates.filter(item => item.dialect === get('template-dialect').value)) {
      get('template-auth').append(option(template.auth, template.label));
    }
    if ([...get('template-auth').options].some(item => item.value === prior)) get('template-auth').value = prior;
  };
  get('template-dialect').addEventListener('change', setTemplateAuth);
  setTemplateAuth();
  get('template-generate').addEventListener('click', () => {
    if (busy) return;
    const template = templates.find(item => item.dialect === get('template-dialect').value && item.auth === get('template-auth').value);
    const rawServer = get('template-server').value.trim();
    const path = get('template-path').value.trim();
    let server;
    try { server = new URL(rawServer); } catch { message('Enter a fixed HTTPS API server.'); return; }
    if (!template || server.protocol !== 'https:' || server.username || server.password || server.search || server.hash || /[{}]/.test(rawServer)) {
      message('Enter a fixed HTTPS API server without credentials, query or fragment.'); return;
    }
    if (!path.startsWith('/') || path.startsWith('//') || /[?#\s]/.test(path)) {
      message('Enter a GET operation path beginning with /.'); return;
    }
    const spec = JSON.parse(JSON.stringify(template.spec));
    if (spec.swagger) {
      spec.host = server.host; spec.basePath = server.pathname;
    } else {
      spec.servers = [{ url: server.origin + server.pathname }];
    }
    spec.paths = { [path]: spec.paths['/records'] };
    clear(); get('spec').value = JSON.stringify(spec, null, 2);
    message('Template generated. Verify the path and authentication header, add any required parameters, then inspect the specification.');
  });
  const labelCheckbox = (parent, text, checked = false) => {
    const label = document.createElement('label');
    const box = document.createElement('input'); box.type = 'checkbox'; box.checked = checked;
    label.append(box, ' ' + text); parent.append(label); return box;
  };
  const render = () => {
    rows = []; get('operations').replaceChildren(); get('credential').value = '';
    get('confirm').checked = get('delete-confirm').checked = false;
    get('advanced').open = false;
    const group = groups[Number(get('auth').value)];
    const credentialNeeded = group && group.type !== 'none';
    get('credential').hidden = get('credential-label').hidden = !credentialNeeded;
    for (const op of preview.operations) {
      const section = document.createElement('div'); section.style.margin = '0.8rem 0';
      const title = op.operationKey + (op.operationId ? ' (' + op.operationId + ')' : '');
      const matches = op.auth && JSON.stringify(op.auth) === JSON.stringify(group);
      if (!matches) {
        const p = document.createElement('p');
        p.textContent = title + ' — ' + (op.unsupportedReason || 'different authentication scheme');
        section.append(p);
      } else {
        const include = labelCheckbox(section, title);
        const write = labelCheckbox(section, 'Treat ' + op.operationKey + ' as write', op.effect === 'write');
        write.disabled = op.effect === 'write';
        const row = { op, include, write };
        const updateLabel = () => {
          const action = category(row) === 'read' ? 'Select read' : category(row) === 'delete' ? 'Select DELETE' : 'Approve write';
          include.parentElement.lastChild.textContent = ' ' + action + ': ' + title;
        };
        updateLabel();
        include.addEventListener('change', () => {
          if (op.destructive) get('delete-confirm').checked = false;
          update();
        });
        write.addEventListener('change', () => {
          // Reclassifying a read requires a new explicit selection as a write.
          include.checked = false; updateLabel(); update();
        });
        rows.push(row);
      }
      get('operations').append(section);
    }
    update();
  };
  for (const name of categories) {
    get(name + '-all').addEventListener('change', event => {
      if (name === 'delete') get('delete-confirm').checked = false;
      for (const row of rows) if (category(row) === name) row.include.checked = event.target.checked;
      update();
    });
  }
  get('confirm').addEventListener('change', update);
  get('delete-confirm').addEventListener('change', update);
  get('auth').addEventListener('change', render);
  get('spec').addEventListener('input', () => { clear(); message('Inspect the updated specification.'); });
  get('file').addEventListener('change', async () => {
    clear(); const file = get('file').files[0];
    if (!file) return;
    if (file.size > 512 * 1024) { message('Specification exceeds 512 KiB.'); return; }
    setBusy(true);
    try { get('spec').value = await file.text(); message('File loaded. Inspect the specification.'); }
    catch { message('Could not read the file.'); }
    finally { setBusy(false); get('file').value = ''; }
  });
  get('inspect').addEventListener('click', async () => {
    if (busy) { message('A request is already in progress. Please wait.'); return; }
    clear(); const spec = get('spec').value;
    if (new TextEncoder().encode(spec).length > 512 * 1024) { message('Specification exceeds 512 KiB.'); return; }
    setBusy(true); message('Inspecting specification…');
    try {
      preview = await post('/admin/connections/import/inspect', { spec }); snapshot = spec;
      get('managed-microsoft').hidden = !preview.operations.some((op) => op.unsupportedReason === 'microsoft_todo_managed_profile' || op.unsupportedReason === 'microsoft_onenote_managed_profile');
      get('destination').textContent = preview.sourceSpecVersion + ' · ' + preview.baseOrigin + preview.basePath;
      const unique = new Map();
      for (const op of preview.operations) if (op.auth) unique.set(JSON.stringify(op.auth), op.auth);
      groups = [...unique.values()];
      groups.forEach((auth, index) => {
        const option = document.createElement('option'); option.value = String(index);
        option.textContent = auth.type + (auth.schemeName ? ' (' + auth.schemeName + ')' : '') + (auth.headerName ? ' — ' + auth.headerName : '');
        get('auth').append(option);
      });
      get('review').hidden = false; render();
      message('Review authentication and approve operations. The compiler validates schemas and approvals on registration.');
    } catch (error) { requestFailed(error); }
    finally { setBusy(false); }
  });
  get('register').addEventListener('click', async () => {
    if (busy) { message('A request is already in progress. Please wait.'); return; }
    update();
    const blocker = approvalBlocker();
    if (blocker) { message(blocker); return; }
    const serviceId = get('service').value.trim();
    const alias = get('alias').value.trim();
    const providerSubject = get('subject').value;
    // Validate metadata before copying or clearing the password field. The server
    // remains authoritative; a local failure sends no request and keeps the key in the DOM only.
    const invalid = !/^[a-z][a-z0-9_-]{1,31}$/.test(serviceId)
      ? ['service', 'serviceId: Use 2–32 lowercase letters, digits, underscores or hyphens, starting with a letter.']
      : !/^[a-z][a-z0-9_]{1,31}$/.test(alias) || alias.includes('__')
      ? ['alias', 'alias: Use 2–32 lowercase letters, digits or underscores, starting with a letter, without double underscores.']
      : !providerSubject.trim() || providerSubject.length > 256 || /[\x00-\x1f\x7f]/.test(providerSubject)
      ? ['subject', 'providerSubject: Enter a nonempty account identifier of up to 256 characters without control characters.']
      : null;
    if (invalid) { message(invalid[1]); get(invalid[0]).focus(); return; }
    const needsCredential = groups[Number(get('auth').value)]?.type !== 'none';
    if (needsCredential && (!get('credential').value || get('credential').value.length > 4096)) {
      message('credential: Enter the opaque API key or bearer token in the separate credential field.'); get('credential').focus(); return;
    }
    const operations = selected().map(row => ({
      operationKey: row.op.operationKey, effect: row.write.checked ? 'write' : 'read',
      explicitWriteApproval: row.write.checked,
      explicitDestructiveApproval: row.op.destructive && get('delete-confirm').checked
    }));
    const body = {
      spec: snapshot, serviceId, alias,
      providerSubject, baseOrigin: preview.baseOrigin, basePath: preview.basePath,
      confirmDestination: get('confirm').checked, allowWrite: operations.some(op => op.effect === 'write'),
      allowDestructive: operations.some(op => op.explicitDestructiveApproval), operations
    };
    if (needsCredential) body.credential = get('credential').value;
    get('credential').value = '';
    setBusy(true); message('Registering connection…');
    try {
      const data = await post('/admin/connections/import', body);
      clear(); get('spec').value = ''; message('Connected ' + data.connection.alias + '.');
      location.assign(data.appearanceUrl || '/admin');
    } catch (error) { requestFailed(error); }
    finally { delete body.credential; setBusy(false); }
  });
})();
`;
