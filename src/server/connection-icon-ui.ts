import type { ServiceConnectionRecord } from "../core/control-plane-store.js";
import { CONNECTION_ICON_SIZE, type IconMetadata } from "../core/connection-icons.js";
import { escapeHtml as esc } from "../core/validation.js";
import { MS_GRAPH_ORIGIN } from "../examples/reference-examples.js";
import { isGraphAccessConnection } from "../services/microsoft/graph-access-token.js";
import { isGraphProfileId } from "../services/microsoft/graph-oauth.js";
import { ZOTERO_API_ORIGIN } from "../services/zotero/oauth1.js";
import { CONNECTION_ICON_SOURCE_SCRIPT } from "./connection-icon-source.js";

export type ProviderMark = "zotero" | "microsoft" | `generic-${0 | 1 | 2 | 3}`;
export interface ConnectionAppearance {
  mark: ProviderMark;
  icon?: IconMetadata;
}

export const CONNECTION_ICON_ASSET = "/admin/assets/connection-icon.js";
export const iconPath = (id: string) => `/admin/connections/${id}/icon`;
export const appearancePath = (id: string, setup = false) => `/admin/connections/${id}/appearance${setup ? "?setup=1" : ""}`;

export function connectionProviderMark(conn: ServiceConnectionRecord): ProviderMark {
  const ir = conn.compiledIr;
  if (conn.providerId === ir.serviceId) {
    if (conn.providerId === "zotero" && ir.baseOrigin === ZOTERO_API_ORIGIN && ir.auth.type === "apiKeyHeader" &&
        (conn.authMode === "zotero_personal_read" || conn.authMode === "oauth1_zotero")) return "zotero";
    if (isGraphProfileId(conn.providerId) && ir.baseOrigin === MS_GRAPH_ORIGIN && conn.authMode === "oauth2_graph_managed" &&
        (ir.graphGrant === "manual" ? isGraphAccessConnection(conn) : ir.auth.type === "oauth2AuthorizationCode" &&
          (ir.graphGrant === undefined || ir.graphGrant === "device"))) return "microsoft";
  }
  let index = 0;
  for (const char of typeof ir.baseOrigin === "string" ? ir.baseOrigin : "") index = (31 * index + char.charCodeAt(0)) & 3;
  return `generic-${index as 0 | 1 | 2 | 3}`;
}

export function renderProviderMark(mark: ProviderMark, connectionId?: string): string {
  const custom = connectionId ? `<img src="${esc(iconPath(connectionId))}" width="36" height="36" alt="" referrerpolicy="no-referrer" />` : "";
  const symbol = mark === "zotero" ? "Z" : mark === "microsoft" ? '<span class="microsoft-mark"><i></i><i></i><i></i><i></i></span>' : "↔";
  return `<span class="provider-icon mark-${mark}" aria-hidden="true">${symbol}${custom}</span>`;
}

export function renderIconSettings(conn: ServiceConnectionRecord, icon: IconMetadata, setup: boolean, status = ""): string {
  const id = esc(conn.connectionId);
  const back = `/admin#${id}`;
  return `<header class="page-heading"><h1>${setup ? "Connection added" : "Connection icon"}</h1>
<p><strong>${esc(conn.displayName)}</strong> <span class="muted">· ${esc(conn.alias)}</span></p></header>
<section class="card icon-settings" data-icon-editor data-endpoint="${iconPath(id)}" data-revision="${icon.revision}" aria-labelledby="icon-title">
<h2 id="icon-title">${setup ? "Choose a connection icon" : "Appearance"}</h2>
<p>${setup ? "You can add an image now or keep the default." : "Choose a local image to personalize this connection."}</p>
<div class="icon-previews"><div>${renderProviderMark(connectionProviderMark(conn), icon.hasIcon ? conn.connectionId : undefined)}<p>${icon.hasIcon ? "Custom icon" : "Default icon"}</p></div>
<div data-icon-preview hidden><canvas width="${CONNECTION_ICON_SIZE}" height="${CONNECTION_ICON_SIZE}" role="img" aria-label="New icon preview"></canvas><p>Preview</p></div></div>
<form>
<label for="connection-icon-file">${icon.hasIcon ? "Choose a replacement image" : "Choose an image"}</label>
<input id="connection-icon-file" type="file" accept="image/png,image/jpeg,image/webp" aria-describedby="icon-format" />
<p id="icon-format" class="muted">PNG, JPEG or static WebP, up to 5 MiB. XENO crops the center to a 96 × 96 icon.</p>
<div class="actions"><button type="submit" disabled>Save icon</button><button type="button" class="secondary" data-icon-cancel hidden>Cancel preview</button></div>
</form>
${icon.hasIcon ? '<button type="button" class="secondary" data-icon-delete>Restore default icon</button>' : ""}
<p role="status" aria-live="polite" data-icon-status>${esc(status)}</p><noscript><p>Enable JavaScript to preview and manage connection icons.</p></noscript>
<a href="${back}">${setup && !icon.hasIcon ? "Skip for now" : "Back to Connected Services"}</a>
</section><script src="${CONNECTION_ICON_ASSET}" defer></script>`;
}

export const CONNECTION_ICON_SCRIPT = String.raw`
(() => {
  const editor = document.querySelector('[data-icon-editor]');
  if (!editor) return;
  const form = editor.querySelector('form');
  const input = form.querySelector('input');
  const save = form.querySelector('button[type="submit"]');
  const cancel = editor.querySelector('[data-icon-cancel]');
  const remove = editor.querySelector('[data-icon-delete]');
  const preview = editor.querySelector('[data-icon-preview]');
  const canvas = preview.querySelector('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  const status = editor.querySelector('[data-icon-status]');
  let selection = 0;
  let pixels;
  let busy = false;
  ${CONNECTION_ICON_SOURCE_SCRIPT}
  function clear() {
    selection++;
    pixels = undefined;
    preview.hidden = cancel.hidden = save.disabled = true;
    context?.clearRect(0, 0, canvas.width, canvas.height);
  }
  input.addEventListener('change', async () => {
    if (busy) return;
    clear();
    const current = selection;
    const file = input.files[0];
    if (!file) { status.textContent = ''; return; }
    cancel.hidden = false;
    status.textContent = 'Preparing preview…';
    let image;
    try {
      const type = await sourceType(file);
      if (busy || current !== selection) return;
      if (!context || !type) throw new Error();
      image = await createImageBitmap(file.slice(0, file.size, type));
      if (busy || current !== selection) return;
      const { width, height } = image;
      if (!fits(width, height)) throw new Error();
      const side = Math.min(width, height);
      context.imageSmoothingEnabled = true;
      context.imageSmoothingQuality = 'high';
      context.drawImage(image, (width - side) / 2, (height - side) / 2, side, side, 0, 0, canvas.width, canvas.height);
      pixels = btoa(Array.from(context.getImageData(0, 0, canvas.width, canvas.height).data, byte => String.fromCharCode(byte)).join(''));
      preview.hidden = save.disabled = false;
      status.textContent = 'Preview ready. Save to use this image.';
    } catch {
      if (!busy && current === selection) {
        clear();
        input.value = '';
        status.textContent = 'Choose a readable PNG, JPEG or static WebP within the size limit.';
      }
    } finally { image?.close(); }
  });
  cancel.addEventListener('click', () => {
    if (busy) return;
    clear();
    input.value = '';
    status.textContent = 'Preview discarded.';
    input.focus();
  });
  const mutate = async (change) => {
    if (busy) return;
    busy = true;
    clear();
    input.value = '';
    input.disabled = save.disabled = cancel.disabled = true;
    if (remove) remove.disabled = true;
    status.textContent = change.action === 'delete' ? 'Restoring default icon…' : 'Saving icon…';
    let committed = false;
    try {
      const response = await fetch(editor.dataset.endpoint, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        signal: AbortSignal.timeout(12000),
        headers: { 'Content-Type': 'application/json', 'X-Xeno-Control-Plane': '1' },
        body: JSON.stringify({ ...change, revision: Number(editor.dataset.revision) })
      });
      if (response.ok) {
        committed = true;
        const url = new URL(location.href);
        url.search = change.action === 'delete' ? '?restored=1' : '?saved=1';
        location.replace(url.href);
        return;
      }
      if (response.status === 409) {
        status.textContent = 'The icon or connection changed. Reload this page before editing again.';
      } else {
        status.textContent = response.status === 401 || response.status === 403 || response.status === 423
          ? 'Sign in again to manage this icon.' : 'The icon could not be updated. Try again.';
      }
    } catch {
      status.textContent = committed ? 'The icon changed. Reload this page to see the result.'
        : 'The update could not be confirmed. Reload this page to check the current icon.';
      if (committed) return;
    }
    busy = false;
    input.disabled = cancel.disabled = false;
    if (remove) remove.disabled = false;
  };
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (!busy && pixels && !save.disabled) void mutate({ action: 'replace', width: canvas.width, height: canvas.height, pixels });
  });
  remove?.addEventListener('click', () => { void mutate({ action: 'delete' }); });
})();
`;
