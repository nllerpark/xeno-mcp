/** Continue the Firefox dashboard flow after each real registration/reload. */
export function browserLifecycle(keys: string[], updatedSpecification: string, upload: boolean) {
  return `
    const row = alias => document.querySelector('[data-alias="' + alias + '"]');
    const act = async (alias, name) => {
      const button = row(alias).querySelector('[data-action="' + name + '"]');
      assert(button && button.getBoundingClientRect().height >= 44, name + ' touch target');
      button.click();
      await until(() => !lc('close').disabled);
      assert(lc('panel').open && lc('content').scrollWidth <= lc('content').clientWidth, name + ' responsive dialog');
    };
    const dismiss = async () => {
      const closed = new Promise(resolve => lc('panel').addEventListener('close', resolve, { once: true }));
      lc('close').click(); await closed;
    };
    if (row('browser_upload')) {
      const original = row('browser_upload').dataset;
      const copy = row('browser_duplicate');
      assert(original.version === '1', 'API changes preserve the credential version');
      if (!copy) {
        assert(original.generation === '1', 'source unchanged by duplication');
        await act('browser_upload', 'duplicate');
        assert(lc('operations').children.length === 14, 'review all operations');
        assert(!lc('write').checked && !lc('delete').checked, 'no copied approvals');
        lc('confirm').click(); lc('write').click(); lc('next').click();
        assert(lc('auth').hidden && !lc('review').hidden, 'DELETE needs separate approval');
        lc('delete').click(); lc('next').click();
        assert(!lc('key').value && !lc('subject').value, 'empty account and credential');
        lc('alias').value = 'browser_duplicate'; lc('subject').value = 'separate-account';
        lc('key').value = ${JSON.stringify(keys[0])}; lc('submit').click();
        return;
      }
      assert(copy.dataset.connection !== original.connection, 'new immutable connection ID');
      if (copy.dataset.version === '1') {
        await act('browser_duplicate', 'reauthenticate');
        assert(lc('review').hidden && lc('new').hidden && lc('back').hidden, 'cannot supply a new subject');
        assert(lc('warning').textContent.includes('https://api.clickup.com/api/v2/user'), 'provider check disclosed');
        lc('key').value = ${JSON.stringify(keys[2])}; lc('submit').click();
        await until(() => !lc('close').disabled);
        assert(lc('status').textContent.includes('Different account') && !lc('key').value, 'failed key discarded');
        lc('key').value = ${JSON.stringify(keys[1])}; lc('submit').click();
        return;
      }
      assert(copy.dataset.version === '2' && copy.dataset.generation === '2', 'successful verified rotation');
      assert(copy.closest('article').textContent.includes('separate-account'), 'account retained');
      const editor = name => lc('contract-' + name);
      if (original.generation === '1') {
        await act('browser_upload', 'contract');
        assert(lc('steps').textContent === 'Current version 1' && lc('auth').hidden, 'edits start at version 1 with no credential field');
        const spec = editor('spec');
        spec.value = '{ malformed';
        spec.dispatchEvent(new Event('input'));
        editor('inspect').click();
        await until(() => !lc('close').disabled);
        assert(lc('status').classList.contains('error') && editor('review').hidden, 'failed inspection is visible and discards review');

        const updated = ${JSON.stringify(updatedSpecification)};
        if (${upload}) {
          const files = new DataTransfer();
          files.items.add(new File([updated], 'updated.json', { type: 'application/json' }));
          editor('file').files = files.files;
          editor('file').dispatchEvent(new Event('change'));
          await until(() => !lc('close').disabled && spec.value === updated);
        } else {
          spec.focus();
          spec.value = updated;
          spec.dispatchEvent(new InputEvent('input', { inputType: 'insertFromPaste' }));
        }
        editor('inspect').click();
        await until(() => !lc('close').disabled);
        assert(!editor('review').hidden, 'edited specification is reviewed');
        const diff = editor('diff').textContent;
        assert(diff.includes('Added operations (1)') && diff.includes('Removed operations (1)') &&
          diff.includes('GET /api/v2/xeno-synthetic') && diff.includes('GetFolderlessLists'), 'added and removed operations identify their method and path');
        assert(diff.includes('GetTask') && diff.includes('Request body schema') && diff.includes('Response schema'), 'schema changes are explicit');
        assert([...editor('diff').querySelectorAll('pre')].some(node => node.textContent.includes('xeno_synthetic')), 'schema before and after can be inspected');
        assert(editor('scopes').textContent.includes('scopes') && editor('destination').textContent.includes('https://api.clickup.com/api'), 'destination and scope summary');
        assert(editor('apply').disabled && !editor('confirm').checked && !editor('write').checked && !editor('delete').checked, 'fresh approvals after inspection');
        editor('confirm').click(); editor('write').click();
        assert(editor('apply').disabled, 'permission to write does not approve DELETE');
        editor('delete').click();
        assert(!editor('apply').disabled, 'each approval can be given explicitly');
        editor('apply').click();
        assert(editor('apply').disabled && lc('close').disabled, 'submission is busy');
        editor('apply').dispatchEvent(new Event('click'));
        await until(() => !lc('close').disabled);
        assert(contractRequests === 1, 'only one edit request reaches the host');
        assert(lc('status').textContent.includes('API specification updated') &&
          lc('status').textContent.includes('Reconnect and authorize your MCP clients again'), 'edit confirms saved version and new consent: ' + lc('status').textContent);
        assert(editor('review').hidden && !spec.value, 'applied review and source are cleared');
        lc('close').click();
        return;
      }
      if (original.generation === '2') {
        await act('browser_upload', 'contract');
        assert(lc('steps').textContent === 'Current version 2' && !editor('history').hidden, 'new version is shown in history');
        editor('history').open = true;
        editor('versions').querySelector('[data-revision="1"]').click();
        await until(() => !lc('close').disabled);
        assert(!editor('review').hidden && editor('review-title').textContent.includes('restoring version 1'),
          'rollback first reviews original version: ' + lc('status').textContent);
        assert(editor('diff').textContent.includes('GetFolderlessLists') && editor('diff').textContent.includes('xeno-synthetic'), 'rollback shows the inverse diff');
        assert(editor('apply').disabled && !editor('confirm').checked && !editor('write').checked && !editor('delete').checked, 'rollback needs fresh approvals');
        editor('confirm').click(); editor('write').click(); editor('delete').click();
        editor('apply').click();
        await until(() => !lc('close').disabled);
        assert(contractRequests === 1 && lc('steps').textContent === 'Version 3' &&
          lc('status').textContent.includes('Earlier API specification restored') &&
          lc('status').textContent.includes('Reconnect and authorize your MCP clients again'), 'rollback creates a new version and asks for consent');
        lc('close').click();
        return;
      }
      assert(original.generation === '3' && row('browser_upload').closest('article').textContent.includes('browser-account'), 'same connection account after edit and rollback');
      await act('browser_upload', 'contract');
      assert(lc('steps').textContent === 'Current version 3' && editor('versions').textContent.includes('Restored version 1'), 'history records the restored version');
      await dismiss();
      await fetch('/test-lifecycle-complete', { method: 'POST' });
      return;
    }
  `;
}
