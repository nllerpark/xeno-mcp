/** API contract editor embedded in the existing owner dashboard dialog. */
export const CONTRACT_EDITOR_PANEL = `
<fieldset id="lc-contract" class="lc-contract" hidden>
  <legend class="sr-only">API specification</legend>
  <div id="lc-contract-editor" hidden>
    <p id="lc-contract-note"></p>
    <div id="lc-contract-inputs" hidden>
      <p>Paste or load an OpenAPI 3.0/3.1 or Swagger 2.0 JSON or YAML file up to 512 KiB. Include every operation you want to keep. Use the connection’s existing HTTPS destination and authentication, and leave credentials out of the file.</p>
      <label for="lc-contract-file">Specification file</label>
      <input id="lc-contract-file" type="file" accept=".json,.yaml,.yml,application/json,application/yaml,text/yaml">
      <label for="lc-contract-spec">Specification text</label>
      <textarea id="lc-contract-spec" rows="8" autocomplete="off" spellcheck="false"></textarea>
      <div class="actions"><button id="lc-contract-inspect" type="button" class="primary">Inspect changes</button></div>
    </div>
    <details id="lc-contract-history" hidden>
      <summary>Version history</summary>
      <ul id="lc-contract-versions"></ul>
    </details>
  </div>
  <div id="lc-contract-review" hidden>
    <h3 id="lc-contract-review-title" tabindex="-1"></h3>
    <p id="lc-contract-destination"></p>
    <div id="lc-contract-diff"></div>
    <p id="lc-contract-scopes"></p>
    <details id="lc-contract-config">
      <summary>Inspect reviewed configuration</summary>
      <pre id="lc-contract-config-text" class="lc-schema" tabindex="0"></pre>
    </details>
    <div id="lc-contract-permissions"></div>
    <p>Reviews expire in five minutes. Applying this version ends existing MCP access for this connection. Reconnect and authorize your MCP clients again.</p>
    <label class="lc-check"><input type="checkbox" id="lc-contract-confirm"> I approve the reviewed changes.</label>
    <label class="lc-check" id="lc-contract-writes"><input type="checkbox" id="lc-contract-write"> I approve the listed writes.</label>
    <label class="lc-check" id="lc-contract-deletes"><input type="checkbox" id="lc-contract-delete"> I separately approve the listed DELETE or custom operations, which may permanently remove data.</label>
    <div class="actions">
      <button type="button" class="secondary" id="lc-contract-back">Back</button>
      <button type="button" class="primary" id="lc-contract-apply" disabled>Apply changes</button>
    </div>
  </div>
</fieldset>
`;

export const CONTRACT_EDITOR_SCRIPT = String.raw`
function createContractEditor(el, run, post, status) {
  const get = name => el('contract-' + name);
  const region = el('contract');
  let row, current, review, snapshot, refreshId;
  const approvalNames = ['confirm', 'write', 'delete'];
  const fieldLabels = {
    method: 'Method', path: 'Path', toolName: 'Tool name', effect: 'Effect', batchEffect: 'Unified write contract', requiredScope: 'Scope',
    parameters: 'Parameters', body: 'Request body schema', response: 'Response schema',
    fixedDeleteJsonContentType: 'DELETE content type'
  };
  const schemaFields = new Set(['parameters', 'body', 'response', 'batchEffect', 'fixedDeleteJsonContentType']);
  const authentication = { none: 'No authentication', bearer: 'Bearer token',
    apiKeyAuthorization: 'Authorization API key', apiKeyHeader: 'Header API key' };

  function resetReview() {
    review = snapshot = null;
    get('review').hidden = true;
    for (const name of approvalNames) get(name).checked = false;
    for (const name of ['diff', 'permissions', 'config-text']) get(name).replaceChildren();
    get('config').open = false;
    get('apply').disabled = true;
  }

  function clear() {
    row = current = refreshId = null;
    resetReview();
    for (const name of ['spec', 'file']) get(name).value = '';
    get('versions').replaceChildren();
    get('history').open = false;
    region.hidden = get('editor').hidden = true;
  }

  function summary(op) {
    if (!op) return '—';
    const effect = op.method === 'DELETE' ? 'delete' : op.effect;
    return op.method + ' ' + op.path + ' · ' + op.toolName + ' · ' + effect + ' · ' + op.requiredScope + (op.batchEffect ? ' · Batch ' + JSON.stringify(op.batchEffect) : '');
  }

  function element(tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    return node;
  }

  function showOperationChanges(title, entries, oldOperations, newOperations) {
    if (!entries.length) return;
    const section = document.createElement('section');
    const list = document.createElement('ul');
    section.append(element('h3', title + ' (' + entries.length + ')'), list);
    for (const { operationId, before, after, changedFields } of entries) {
      const item = document.createElement('li');
      item.append(element('strong', operationId || before?.toolName || after?.toolName));
      if (before) item.append(element('p', (after ? 'Before  ' : '') + summary(before)));
      if (after) item.append(element('p', (before ? 'After  ' : '') + summary(after)));
      if (changedFields?.length) {
        item.append(element('p', 'Changed fields — ' + changedFields.map(field => fieldLabels[field] ?? field).join(', ')));
        const schemaChanges = changedFields.filter(field => schemaFields.has(field));
        if (schemaChanges.length) {
          const details = document.createElement('details');
          details.append(element('summary', 'Compare schema and request constraints'));
          for (const field of schemaChanges) {
            const key = field === 'fixedDeleteJsonContentType' ? 'jsonDelete' : field;
            const code = element('pre', JSON.stringify({
              before: oldOperations.get(before?.toolName)?.[key] ?? null,
              after: newOperations.get(after?.toolName)?.[key] ?? null
            }, null, 2));
            code.className = 'lc-schema';
            code.tabIndex = 0;
            details.append(element('p', fieldLabels[field]), code);
          }
          item.append(details);
        }
      }
      list.append(item);
    }
    get('diff').append(section);
  }

  function updateApply() {
    get('apply').disabled = region.disabled || !review || !get('confirm').checked ||
      (review.diff.requiresWrite && !get('write').checked) ||
      (review.diff.requiresDelete && !get('delete').checked);
  }

  function showReview(data, source) {
    const candidate = JSON.parse(data.configuration);
    const original = JSON.parse(current.configuration);
    const byTool = ops => new Map(ops.map(op => [op.toolName, op]));
    const oldOperations = byTool(original.operations);
    const newOperations = byTool(candidate.operations);
    const { diff, rollbackRevision } = data;
    review = data;
    snapshot = source;
    get('review-title').textContent = rollbackRevision == null ? 'Review API specification changes' : 'Review restoring version ' + rollbackRevision;
    get('destination').textContent = candidate.baseOrigin + candidate.basePath + ' · ' + authentication[candidate.auth.type] +
      (candidate.auth.headerName ? ' (' + candidate.auth.headerName + ')' : '');
    showOperationChanges('Added operations', diff.added, oldOperations, newOperations);
    showOperationChanges('Removed operations', diff.removed, oldOperations, newOperations);
    showOperationChanges('Changed operations', diff.modified, oldOperations, newOperations);
    if (!diff.added.length && !diff.removed.length && !diff.modified.length) {
      get('diff').append(element('p', 'The operation definitions are identical to the current version.'));
    }
    const scopes = [];
    if (diff.addedScopes.length) scopes.push('Added scopes — ' + diff.addedScopes.join(', '));
    if (diff.removedScopes.length) scopes.push('Removed scopes — ' + diff.removedScopes.join(', '));
    get('scopes').textContent = scopes.join('. ') || 'Operation scopes match the current version.';
    get('config-text').textContent = JSON.stringify(candidate, null, 2);
    for (const [required, label, operations] of [
      [diff.requiresWrite, 'Writes in this version', candidate.operations.filter(op => op.effect === 'write')],
      [diff.requiresDelete, 'Destructive operations in this version', candidate.operations.filter(op => op.method === 'DELETE' || op.batchEffect?.kind === 'custom')]
    ]) {
      if (!required) continue;
      const details = document.createElement('details');
      details.open = true;
      const list = document.createElement('ul');
      for (const op of operations) list.append(element('li', op.method + ' ' + candidate.basePath + op.path + ' · ' + op.toolName + (op.batchEffect ? ' · Batch ' + JSON.stringify(op.batchEffect) : '')));
      details.append(element('summary', label + ' (' + operations.length + ')'), list);
      get('permissions').append(details);
    }
    get('writes').hidden = !diff.requiresWrite;
    get('deletes').hidden = !diff.requiresDelete;
    get('apply').textContent = rollbackRevision == null ? 'Apply changes' : 'Restore as new version';
    get('editor').hidden = true;
    get('review').hidden = false;
    el('content').scrollTop = 0;
    el('steps').textContent = 'Review changes';
    updateApply();
  }

  function inspect(rollbackRevision) {
    return run(async () => {
      resetReview();
      const spec = get('spec').value;
      const rollback = rollbackRevision !== undefined;
      if (!rollback && !spec.trim()) return status('Paste a specification or choose a file.', true);
      if (!rollback && new TextEncoder().encode(spec).length > 512 * 1024) {
        return status('Specification exceeds 512 KiB.', true);
      }
      status(rollback ? 'Preparing restoration review…' : 'Inspecting specification…');
      const data = await post(row.connection + '/contract-review', rollback ? { rollbackRevision } : { spec });
      if (data.contractRevision !== current.contractRevision) {
        await open(row);
        return status('The current API version changed. Inspect changes again against the latest version.', true);
      }
      showReview(data, rollback ? null : spec);
      status('Compare changes and approve the permissions before applying.');
    }).then(() => {
      if (!get('review').hidden) get('review-title').focus();
    });
  }

  async function open(connection) {
    row = connection;
    status('Loading API specification…');
    current = await post(row.connection + '/contract', {});
    const { editable, contractRevision, history } = current;
    el('steps').textContent = 'Current version ' + contractRevision;
    get('note').textContent = editable ? 'Review a new specification for ' + row.alias + ', or restore an earlier version.' :
      'This specification can’t be edited here. The connection needs to be active and use a supported API configuration.';
    get('inputs').hidden = !editable;
    get('history').hidden = !history.length;
    get('versions').replaceChildren();
    for (const version of history) {
      const item = document.createElement('li');
      const description = 'Version ' + version.revision + (version.revision === contractRevision ? ' · Current' : '') +
        (version.rollbackOf == null ? '' : ' · Restored version ' + version.rollbackOf);
      item.append(element('p', description + ' · ' + new Date(version.changedAtMs).toLocaleString()));
      if (version.revision !== contractRevision && editable) {
        const button = element('button', 'Review restoring version ' + version.revision);
        button.type = 'button';
        button.className = 'secondary';
        button.dataset.revision = version.revision;
        button.addEventListener('click', () => inspect(version.revision));
        item.append(button);
      }
      get('versions').append(item);
    }
    region.hidden = get('editor').hidden = false;
    status('');
  }

  get('file').addEventListener('change', () => run(async () => {
    const file = get('file').files[0];
    if (!file) return;
    get('file').value = '';
    if (file.size > 512 * 1024) return status('Specification exceeds 512 KiB.', true);
    try {
      get('spec').value = await file.text();
      status('File loaded. Inspect changes to review it.');
    } catch {
      status('Could not read the file.', true);
    }
  }));
  get('spec').addEventListener('input', () => { resetReview(); status(''); });
  get('inspect').addEventListener('click', () => inspect());
  for (const name of approvalNames) get(name).addEventListener('change', updateApply);
  get('back').addEventListener('click', () => {
    resetReview();
    get('editor').hidden = false;
    el('steps').textContent = 'Current version ' + current.contractRevision;
    el('content').scrollTop = 0;
    status('');
    get('spec').focus();
  });
  get('apply').addEventListener('click', () => {
    if (get('apply').disabled) return;
    run(async () => {
      if (snapshot !== null && snapshot !== get('spec').value) {
        resetReview();
        get('editor').hidden = false;
        return status('The specification changed. Inspect changes again.', true);
      }
      const { configuration, rollbackRevision, review: token, contractRevision } = review;
      const body = {
        configuration, review: token, confirm: true,
        approveWrites: get('write').checked, approveDeletes: get('delete').checked,
        ...(rollbackRevision == null ? {} : { rollbackRevision })
      };
      resetReview();
      get('spec').value = '';
      refreshId = row.connection;
      el('steps').textContent = '';
      status(rollbackRevision == null ? 'Applying changes…' : 'Restoring earlier specification…');
      const { connection } = await post(row.connection + '/contract-apply', body);
      const revision = connection.contractRevision ?? contractRevision + 1;
      el('steps').textContent = 'Version ' + revision;
      status((rollbackRevision == null ? 'API specification updated.' : 'Earlier API specification restored.') +
        ' Reconnect and authorize your MCP clients again.');
    }).then(() => { if (refreshId) el('close').focus(); });
  });

  return {
    clear, open, refreshConnection: () => refreshId,
    setBusy: busy => { region.disabled = busy; region.inert = busy; updateApply(); }
  };
}
`;
