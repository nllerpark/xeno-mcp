import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";
import { expect, it } from "vitest";

const firefox = process.env.XENO_TEST_FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox";
const scenes = [
  ["domain-setup", 880, 700, "Where will XENO run?"],
  ["domain-preview", 900, 860, "Review your addresses"],
  ["provider-settings", 1240, 1100, "Save credentials"],
  ["client-access", 1200, 680, "XENO client access"]
] as const;

it("publishes inert, credential-free domain and OAuth examples", () => {
  const guide = readFileSync("docs/PROVIDER_SETUP_GUIDE.md", "utf8");
  for (const [name, width, height, heading] of scenes) {
    const png = "images/provider-setup/" + name + ".png";
    expect(guide).toContain("](" + png + ")");
    const reference = readFileSync("docs/" + png);
    expect([reference.readUInt32BE(16), reference.readUInt32BE(20)]).toEqual([width, height]);
    const markup = readFileSync("docs/images/provider-setup/previews/" + name + ".html", "utf8");
    expect(markup).toContain(heading);
    expect(markup).toContain("<body inert>");
    expect(markup).toContain("form-action 'none'");
    expect(markup).not.toMatch(/<script\b|type="password"[^>]*value=|ClickUp|Zenodo|xeno_(rec|reset|ac|at)_|[\w.+-]+@[\w.-]+\.[a-z]{2,}/i);
    const hosts = Array.from(markup.matchAll(/https?:\/\/([^/\s"'&<>]+)/g), m => m[1]);
    expect(hosts.every(h => h === "example.invalid" || h === "microsoft.com")).toBe(true);
  }
});

// Use the checked-in, inert HTML so this browser check also works before build.
it.skipIf(!existsSync(firefox))("renders distinct local Firefox screenshots at the guide viewports", () => {
  const profile = mkdtempSync(join(tmpdir(), "xeno-guide-browser-"));
  const sizes = new Set<number>();
  try {
    writeFileSync(join(profile, "user.js"), [
      'user_pref("layout.css.devPixelsPerPx", "1.0");',
      'user_pref("layout.css.prefers-color-scheme.content-override", 1);',
      'user_pref("network.captive-portal-service.enabled", false);',
      'user_pref("app.update.auto", false);',
      'user_pref("signon.rememberSignons", false);'
    ].join("\n"));
    for (const [name, width, height] of scenes) {
      const input = pathToFileURL("docs/images/provider-setup/previews/" + name + ".html").href;
      const output = join(profile, name + ".png");
      execFileSync(firefox, ["--headless", "--no-remote", "--profile", profile,
        "--screenshot", output, "--window-size", width + "," + height, input],
        { timeout: 15_000, stdio: "pipe", env: { ...process.env, MOZ_CRASHREPORTER_DISABLE: "1", MOZ_HEADLESS: "1" } });
      const pixels = readFileSync(output);
      expect(pixels.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
      expect([pixels.readUInt32BE(16), pixels.readUInt32BE(20)]).toEqual([width, height]);
      expect(pixels.length).toBeGreaterThan(15_000);
      sizes.add(pixels.length);
    }
    expect(sizes.size).toBe(scenes.length);
  } finally {
    rmSync(profile, { recursive: true, force: true });
  }
}, 65_000);
