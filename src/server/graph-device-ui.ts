import { escapeHtml as esc } from "../core/validation.js";
import { GRAPH_DEVICE_VERIFICATION_URL } from "../services/microsoft/graph-oauth.js";

export const GRAPH_DEVICE_ASSET = "/admin/assets/graph-device.js";

export function graphDevicePanel(flow?: {
  handle: string; userCode: string; expiresInMs: number; retryAfterMs: number;
}): string {
  const initial = flow ? ` data-flow="${esc(JSON.stringify(flow))}"` : " hidden";
  return `<section data-graph-device${initial} aria-labelledby="graph-device-heading">
<h2 id="graph-device-heading" tabindex="-1">Enter your Microsoft device code</h2>
<div data-device-instructions>
<p>Open Microsoft, enter the code shown here, and sign in to the account you want to connect. Enter this code only for a sign-in you started in XENO.</p>
<p><a href="${GRAPH_DEVICE_VERIFICATION_URL}" target="_blank" rel="noopener noreferrer">${GRAPH_DEVICE_VERIFICATION_URL}</a> (opens in a new tab)</p>
<p><strong>Your code</strong> <code data-device-code>${esc(flow?.userCode ?? "")}</code></p>
<button type="button" class="secondary" data-device-cancel>Cancel sign-in</button>
</div>
<p data-device-status role="status" aria-live="polite" aria-atomic="true">Waiting for Microsoft sign-in…</p>
<a data-device-return href="/admin" hidden>Return to dashboard</a>
<noscript><p>Enable JavaScript to check the result or cancel in XENO. This request expires automatically.</p></noscript>
</section><script src="${GRAPH_DEVICE_ASSET}" defer></script>`;
}

export const GRAPH_DEVICE_UI_SCRIPT = String.raw`
(() => {
  const panel = document.querySelector('[data-graph-device]');
  if (!panel) return;
  const el = name => panel.querySelector('[data-device-' + name + ']');
  let active;
  const send = (action, handle) => fetch('/admin/connections/microsoft/device/' + action, {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    signal: AbortSignal.timeout(action === 'cancel' ? 10000 : 40000),
    headers: { 'Content-Type': 'application/json', 'X-Xeno-Control-Plane': '1' },
    body: JSON.stringify({ handle })
  });
  const finish = (flow, message, appearanceUrl) => {
    if (active !== flow) return;
    clearTimeout(flow.timer);
    clearTimeout(flow.expiry);
    active = undefined;
    delete panel.dataset.active;
    el('code').textContent = '';
    el('instructions').hidden = true;
    el('status').textContent = message;
    const next = el('return');
    next.href = appearanceUrl || '/admin';
    next.textContent = appearanceUrl ? 'Continue to appearance' : 'Return to dashboard';
    next.hidden = false;
    next.focus();
  };
  const schedule = (flow, delay) => {
    const remaining = flow.deadline - performance.now();
    if (remaining <= 0) return finish(flow, 'This sign-in expired. Start again from XENO.');
    flow.timer = setTimeout(() => {
      if (performance.now() >= flow.deadline) finish(flow, 'This sign-in expired. Start again from XENO.');
      else void poll(flow);
    }, Math.min(delay, remaining));
  };
  const poll = async flow => {
    if (active !== flow || flow.canceling) return;
    try {
      const response = await send('poll', flow.handle);
      const result = await response.json();
      if (active !== flow || flow.canceling) return;
      if (response.ok && result.status === 'waiting' && Number.isSafeInteger(result.retryAfterMs) && result.retryAfterMs > 0) {
        schedule(flow, result.retryAfterMs);
        return;
      }
      const messages = {
        connected: 'Microsoft account connected.', declined: 'Microsoft sign-in was declined.',
        expired: 'This sign-in expired. Start again from XENO.',
        closed: 'This sign-in has ended. Check your dashboard before starting again.'
      };
      finish(flow, response.ok && Object.hasOwn(messages, result.status) ? messages[result.status]
        : result.error === 'provider_subject_mismatch' ? 'Microsoft signed in with a different account. Reconnect with the original account.'
        : result.error === 'stale_connection' ? 'This connection changed. Reload the dashboard and start again.'
        : response.status === 401 ? 'Your XENO session ended. Sign in and start again.'
        : 'Microsoft sign-in could not be completed. Check your dashboard before starting again.',
        response.ok && result.status === 'connected' ? result.appearanceUrl : undefined);
    } catch {
      if (!flow.canceling) finish(flow, 'Connection interrupted. Check your dashboard before starting again.');
    }
  };
  const start = data => {
    if (active) return;
    const flow = { handle: data.handle, deadline: performance.now() + data.expiresInMs, canceling: false };
    active = flow;
    panel.dataset.active = 'true';
    el('code').textContent = data.userCode;
    el('instructions').hidden = false;
    el('return').hidden = true;
    el('cancel').disabled = false;
    el('status').textContent = 'Waiting for Microsoft sign-in…';
    panel.hidden = false;
    panel.querySelector('h2').focus();
    flow.expiry = setTimeout(() => finish(flow, 'This sign-in expired. Check your dashboard before starting again.'), data.expiresInMs);
    schedule(flow, data.retryAfterMs);
  };
  panel.addEventListener('xeno-device-start', event => start(event.detail));
  el('cancel').addEventListener('click', async () => {
    const flow = active;
    if (!flow || flow.canceling) return;
    clearTimeout(flow.timer);
    flow.canceling = true;
    el('cancel').disabled = true;
    el('status').textContent = 'Canceling sign-in…';
    try {
      const response = await send('cancel', flow.handle);
      if (!response.ok) throw new Error();
      const result = await response.json();
      finish(flow, result.status === 'canceled' ? 'Microsoft sign-in canceled.'
        : 'This sign-in has ended. Check your dashboard for the result.');
    } catch {
      flow.canceling = false;
      el('cancel').disabled = false;
      el('status').textContent = 'Cancellation could not be confirmed. Try Cancel sign-in again.';
    }
  });
  if (panel.dataset.flow) {
    const data = JSON.parse(panel.dataset.flow);
    delete panel.dataset.flow;
    start(data);
  }
})();
`;
