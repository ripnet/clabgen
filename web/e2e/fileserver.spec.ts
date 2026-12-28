import { expect, test } from "@playwright/test";
import { mockAgent, type Protocol } from "./mock";

const sha = "d8b2af1c85cdb4588e978aed5875e12cbfd20f68009823cf914b40cf41d8e4ce";

const files = (): Protocol => ({
  name: "files",
  type: "file-server",
  device: "srv",
  state: "running",
  config: {
    dir: "/clab/ztp",
    files: [{ path: "/ztp/provision.txt", template: true, content: 'download {\n    config "cf3:/ztp.cfg" {\n        primary-url "http://{server}/configs/{client_id}.cfg"\n    }\n}\n' }],
  },
  status: {
    listening: ["http 80", "ftp 21"],
    clients: [{ client: "192.0.2.100", client_id: "SRSIM", requests: 4, sent: 3, failed: 1, bytes: 66000, last: new Date().toISOString(), last_path: "/configs/SRSIM.cfg", last_result: "ok" }],
    files: [
      { path: "/ztp/provision.txt", source: "inline", size: 120, sized: false, template: true },
      { path: "/images/both.tim", source: "dir", size: 65536, sized: true, sha256: sha, md5: "ea2e4a9d8add947abc90705d59d34a74", faults: "first 1 not-found" },
    ],
    transfers: [
      { time: new Date().toISOString(), protocol: "http", client: "192.0.2.100", client_id: "SRSIM", path: "/configs/SRSIM.cfg", result: "ok", code: 200, bytes: 71, size: 71, duration_ms: 2 },
      { time: new Date().toISOString(), protocol: "http", method: "HEAD", client: "192.0.2.100", client_id: "SRSIM", path: "/configs/SRSIM.cfg", result: "ok", code: 200, bytes: 0, size: 71, duration_ms: 1 },
      { time: new Date().toISOString(), protocol: "ftp", client: "192.0.2.100", client_id: "SRSIM", path: "/images/both.tim", result: "not-found", code: 550, bytes: 0, size: 65536, duration_ms: 1, fault: "not-found" },
    ],
    counters: { http_requests: 3, ftp_requests: 1, sent: 3, failed: 1 },
  },
});

test("file server: clients by serial, files with checksums, transfers with faults", async ({ page }) => {
  const dhcp: Protocol = {
    name: "dhcp4",
    type: "dhcp-server",
    device: "srv",
    state: "running",
    config: {},
    status: {
      pools: [{ subnet: "192.0.2.0/24", range: "192.0.2.100-192.0.2.200", size: "101", bound: 1, offered: 0 }],
      leases: [
        {
          address: "192.0.2.100",
          state: "bound",
          mac: "1c:ff:01:00:00:00",
          client_id: "00535253494d",
          identity: "SRSIM",
          vendor_class: "NOKIA:7750 SR-1",
          user_class: "7750 SR-1;TiMOS-B-26.10.R1;ZTP",
          requested: "1 3 6 66 67",
          expires_in_s: 4294967295,
        },
      ],
      counters: {},
    },
  };
  await mockAgent(page, files(), () => undefined, { more: [dhcp] });

  await page.goto("./#/a/a1/protocols");
  await expect(page.locator("tr", { hasText: "files" }).first()).toContainText("http 80 · ftp 21 · 1 client · last SRSIM (192.0.2.100) /configs/SRSIM.cfg ok");

  await page.goto("./#/a/a1/p/files");
  await expect(page.getByRole("row", { name: /SRSIM \(192\.0\.2\.100\)/ }).first()).toContainText("64.5 KiB");
  const img = page.getByRole("row", { name: /both\.tim/ }).first();
  await expect(img).toContainText("d8b2af1c85cd…");
  await expect(img).toContainText("first 1 not-found");
  await expect(page.getByRole("row", { name: /ftp \/images\/both\.tim/ })).toContainText("not-found (550)");
  // A template's size is each client's; a HEAD is a size asked for, not a file sent.
  await expect(page.getByRole("row", { name: /provision\.txt/ }).first()).toContainText("per client");
  await expect(page.getByRole("row", { name: /HEAD \/configs/ })).toContainText("size 71 B");

  // The DHCP lease names the router by its serial and says it's in ZTP.
  await page.goto("./#/a/a1/p/dhcp4");
  const lease = page.getByRole("row", { name: /192\.0\.2\.100/ }).last();
  await expect(lease).toContainText("SRSIM");
  await expect(lease).toContainText("NOKIA:7750 SR-1");
  await expect(lease).toContainText(";ZTP");
  await expect(lease).toContainText("never");
});

test("file server: a file's content is edited in a text area", async ({ page }) => {
  await mockAgent(page, files(), () => undefined);
  await page.goto("./#/a/a1/p/files");
  await page.getByRole("button", { name: "Edit config" }).click();
  const modal = page.locator(".modal");
  await modal.getByRole("button", { name: /files/ }).first().click();
  // The item's line names the file, not its content; opening it shows the text.
  const item = modal.getByRole("button", { name: /▸ \/ztp\/provision\.txt/ });
  await expect(item).not.toContainText("download");
  await item.click();
  const area = modal.locator("textarea.textarea").first();
  await expect(area).toBeVisible();
  await expect(area).toHaveValue(/primary-url "http:\/\/\{server\}\/configs\/\{client_id\}\.cfg"/);
});
