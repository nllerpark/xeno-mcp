import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { CONNECTION_ICON_SIZE } from "../src/core/connection-icons.js";
import { fixtureHost, origin, testDeviceCode } from "./fixtures/integrations/host.js";

const firefox = process.env.XENO_TEST_FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox";
const providers = "/admin/connections/providers";
const start = "/admin/connections/microsoft/device/start";
const poll = "/admin/connections/microsoft/device/poll";

const browserDriver = `(async () => {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const wait = async condition => {
    for (let i = 0; i < 240; i++) {
      if (condition()) return;
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    throw new Error('Waiting for browser state timed out');
  };
  try {
    const editor = document.querySelector('[data-icon-editor]');
    if (editor) {
      const status = editor.querySelector('[role=status]');
      const query = new URLSearchParams(location.search);
      assert(document.documentElement.scrollWidth <= innerWidth, 'icon settings fit mobile width');
      if (query.has('restored')) {
        assert(status.textContent === 'Default icon restored.', 'restore is confirmed');
        assert(editor.querySelector('.mark-microsoft') && !editor.querySelector('.provider-icon img'), 'managed fallback restored');
        await fetch('/test-done', { method: 'POST' });
        return;
      }
      if (query.has('saved')) {
        assert(status.textContent === 'Icon saved.', 'save is confirmed');
        const img = editor.querySelector('.provider-icon img');
        await wait(() => img?.complete && img.naturalWidth === ${CONNECTION_ICON_SIZE});
        editor.querySelector('[data-icon-delete]').click();
        return;
      }
      assert(document.querySelector('h1').textContent === 'Connection added', 'first setup opens appearance');
      const source = document.createElement('canvas');
      source.width = 70;
      source.height = 50;
      source.getContext('2d').fillRect(0, 0, 70, 50);
      const file = new File([await new Promise(resolve => source.toBlob(resolve, 'image/png'))], 'example.png', { type: 'image/png' });
      const input = editor.querySelector('input[type=file]');
      const select = () => {
        const transfer = new DataTransfer();
        transfer.items.add(file);
        input.files = transfer.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
      };
      select();
      const preview = editor.querySelector('[data-icon-preview]');
      await wait(() => !preview.hidden);
      editor.querySelector('[data-icon-cancel]').click();
      assert(preview.hidden && document.activeElement === input, 'cancel discards the preview and restores keyboard focus');
      assert((await fetch(editor.dataset.endpoint)).status === 404, 'cancel keeps the default');
      select();
      await wait(() => !preview.hidden);
      editor.querySelector('button[type=submit]').click();
      return;
    }
    const action = sessionStorage.getItem('device-test');
    if (location.pathname.endsWith('/providers')) {
      const button = [...document.querySelectorAll('button')].find(el => el.textContent === 'Connect Microsoft To Do with a device code');
      assert(button && button.getBoundingClientRect().height >= 44, 'device sign-in has a touch target');
      assert(document.querySelector('form[action$="/microsoft/start"]'), 'callback option is available');
      sessionStorage.setItem('device-test', action === 'canceled' ? 'confirm' : 'cancel');
      button.click();
      return;
    }
    const panel = document.querySelector('[data-graph-device]');
    assert(panel && document.documentElement.scrollWidth <= innerWidth, 'device screen fits mobile width');
    assert(panel.querySelector('a').href === 'https://microsoft.com/devicelogin', 'verification link is pinned');
    const status = panel.querySelector('[role=status]');
    assert(status.getAttribute('aria-live') === 'polite', 'accessible status');
    assert(panel.querySelector('[data-device-code]').textContent === 'ABCD-EF12', 'only the user code appears');
    assert(document.activeElement === panel.querySelector('h2'), 'focus is on instructions');
    if (action === 'cancel') {
      panel.querySelector('[data-device-cancel]').click();
      await wait(() => status.textContent.includes('canceled'));
      assert(!panel.querySelector('[data-device-code]').textContent, 'canceled code was cleared');
      sessionStorage.setItem('device-test', 'canceled');
      location.assign(${JSON.stringify(providers)});
      return;
    }
    await wait(() => status.textContent === 'Microsoft account connected.');
    assert(!panel.querySelector('[data-device-code]').textContent, 'used code was cleared');
    assert(document.activeElement.matches('[data-device-return]'), 'completion focuses the return link');
    const next = panel.querySelector('[data-device-return]');
    assert(next.textContent === 'Continue to appearance', 'completion offers the setup step');
    next.click();
  } catch (error) {
    await fetch('/test-failed', { method: 'POST', body: error.message });
  }
})();`;

it.skipIf(!existsSync(firefox))("runs device sign-in, icon preview, cancellation, save and restore in mobile-width Firefox", async () => {
  const db = new NodeSqliteDriver(":memory:");
  const profile = mkdtempSync(join(tmpdir(), "xeno-device-firefox-"));
  const app = fixtureHost(db);
  const configure = async (input: Record<string, unknown>) =>
    (await app(new Request(origin + "/__test", { method: "POST", body: JSON.stringify(input) }))).json();
  const { session } = await configure({ deviceAuthority: "common", interval: 1, mode: "device-pending" });
  let finish!: (result: string) => void;
  const completed = new Promise<string>(resolve => { finish = resolve; });
  let formCookie = "";
  let pollCount = 0;
  const server = createServer(async (req, res) => {
    try {
      const parts: Buffer[] = [];
      for await (const part of req) parts.push(part);
      const body = Buffer.concat(parts);
      if (req.url === "/test-driver.js") {
        res.writeHead(200, { "Content-Type": "application/javascript" }).end(browserDriver);
        return;
      }
      if (req.url === "/test-done" || req.url === "/test-failed") {
        res.writeHead(200).end();
        finish(req.url === "/test-done" ? "done" : body.toString());
        return;
      }
      const headers = new Headers();
      for (const [name, value] of Object.entries(req.headers)) if (typeof value === "string") headers.set(name, value);
      headers.set("Cookie", [session, formCookie].filter(Boolean).join("; "));
      if (headers.has("Origin")) headers.set("Origin", origin);
      if (headers.has("Referer")) headers.set("Referer", origin + providers);
      if (req.url === poll) await configure({ time: 1000, mode: pollCount++ ? "" : "device-pending" });
      const response = await app(new Request(origin + req.url, {
        method: req.method, headers, ...(req.method === "POST" ? { body } : {})
      }));
      const responseHeaders = new Headers(response.headers);
      if (response.headers.get("content-type") === "image/png") {
        res.writeHead(response.status, Object.fromEntries(responseHeaders)).end(Buffer.from(await response.arrayBuffer()));
        return;
      }
      let output = await response.text();
      if (req.url === providers || req.url === start || req.url?.includes("/appearance?")) {
        if (response.status !== 200 || output.includes(testDeviceCode) || output.includes("untrusted.example")) {
          throw new Error("Device HTML response rejected or disclosed private provider data");
        }
        output = output.replace("</body>", '<script src="/test-driver.js" defer></script></body>');
        if (req.url === providers) {
          formCookie = (response.headers.get("Set-Cookie") ?? "").split(";")[0]!;
          // This fixture injects its own driver into a deliberately script-free production page.
          // Permit only same-origin fixture scripts/reporting without changing production CSP.
          responseHeaders.set("Content-Security-Policy",
            (responseHeaders.get("Content-Security-Policy") ?? "") + "; script-src 'self'; connect-src 'self'");
        }
      }
      res.writeHead(response.status, Object.fromEntries(responseHeaders)).end(output);
    } catch (error) {
      res.writeHead(500).end();
      finish(error instanceof Error ? error.message : "browser fixture failed");
    }
  });
  let child: ReturnType<typeof spawn> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    child = spawn(firefox, ["--headless", "--no-remote", "--width", "390", "--height", "844",
      "--profile", profile, `http://127.0.0.1:${(server.address() as AddressInfo).port}${providers}`], { stdio: "ignore" });
    child.once("error", error => finish(error.message));
    child.once("exit", code => finish("Firefox exited with " + code));
    timer = setTimeout(() => finish("Firefox device flow timed out"), 18_000);
    expect(await completed).toBe("done");
    expect(pollCount).toBe(2);
    const rows = db.all<{ alias: string }>("SELECT alias FROM service_connections", []);
    expect(rows).toEqual([{ alias: "ms_todo" }]);
  } finally {
    clearTimeout(timer);
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = new Promise(resolve => child!.once("exit", resolve));
      child.kill("SIGKILL");
      await exited;
    }
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
    db.close();
    rmSync(profile, { recursive: true, force: true });
  }
}, 25_000);
