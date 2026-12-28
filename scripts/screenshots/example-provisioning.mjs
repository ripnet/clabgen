// The provisioning example's stills and config forms
// (docs/examples/provisioning.md), from a running examples/provisioning lab
// after r1 has provisioned itself (start-ztp.sh) and answers the ping; with
// server-https.yml applied instead, the HTTPS stills:
//   node example-provisioning.mjs UI_URL OUT_DIR WORK_DIR light|dark
// OUT_DIR gets the PNGs. example.sh runs the UI and calls this for both schemes.
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";

const require = createRequire(new URL("../../web/package.json", import.meta.url));
const { chromium } = require("playwright");

const [ui, out, work, scheme] = process.argv.slice(2);
mkdirSync(work, { recursive: true });
const suffix = scheme === "dark" ? "-dark" : "";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const server = (...args) => execFileSync("docker", ["exec", "clab-provisioning-server", "clabgenctl", ...args], { encoding: "utf8" });

// r1 runs its provisioned config: the ping is answered.
if (!/rx=[1-9]/.test(server("protocols"))) throw new Error("r1 doesn't answer the ping yet:\n" + server("protocols"));

const browser = process.env.PLAYWRIGHT_CHROMIUM
  ? await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
  : await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, colorScheme: scheme });

async function go(hash, settle = 3000) {
  await page.goto(ui + hash);
  await page.waitForLoadState("networkidle").catch(() => {});
  await sleep(settle);
}
async function still(name, hash, size = { width: 1440, height: 900 }) {
  await page.setViewportSize(size);
  await go(hash);
  await page.screenshot({ path: `${out}/provisioning-${name}${suffix}.png` });
}

// Over HTTPS (server-https.yml applied: it has an NTP server): the file
// server with its CA and the NTP server, then done.
if (server("protocols").includes("ntp-server")) {
  await still("https-files", "#/a/clab-provisioning-server/p/files", { width: 1440, height: 1500 });
  // The ZTP card alone, for the file server's docs.
  await page.locator(".ztp").first().screenshot({ path: `${out}/provisioning-ztp${suffix}.png` });
  await still("ntp", "#/a/clab-provisioning-server/p/ntp");
  await browser.close();
  process.exit(0);
}

// Pages: the lease (r1's serial, vendor and user class), the file server
// (clients, files, transfers), the ping (lost until r1 rebooted into its config).
await still("lease", "#/a/clab-provisioning-server/p/dhcp4");
await still("files", "#/a/clab-provisioning-server/p/files", { width: 1440, height: 1500 });
await still("ping", "#/a/clab-provisioning-server/p/ping-r1");

// Config forms, cropped to the dialog, for the UI/YAML tabs.
await page.setViewportSize({ width: 1440, height: 1500 });
const form = async (name) => {
  await page.addStyleTag({ content: ".modal-back { background: var(--bg) !important; }" });
  await sleep(1000);
  await page.locator(".modal").screenshot({ path: `${out}/provisioning-form-${name}${suffix}.png` });
};
// The DHCP pool, with the boot file.
await go("#/a/clab-provisioning-server/p/dhcp4", 1500);
await page.getByRole("button", { name: "Edit config" }).click();
let modal = page.locator(".modal");
await modal.locator(".section-nav").getByRole("button", { name: /pools/ }).click();
await modal.locator(".obj-item-summary").first().click();
await modal.getByRole("button", { name: /show all options/ }).click();
await form("dhcp");
// The provisioning file.
await go("#/a/clab-provisioning-server/p/files", 1500);
await page.getByRole("button", { name: "Edit config" }).click();
modal = page.locator(".modal");
await modal.locator(".section-nav").getByRole("button", { name: /files/ }).click();
await modal.locator(".obj-item-summary").first().click();
await form("files");

await browser.close();
