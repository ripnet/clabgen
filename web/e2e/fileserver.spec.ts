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
    listening: ["http 80", "https 443", "ftp 21", "tftp 69"],
    tls: {
      subject: "CN=clabgen file server CA (files),O=clabgen",
      sha256: "ad6fb04b79c8e93311a4554b1a5005662a1f11b87304fa454a22af75189db523",
      not_after: "2099-12-31",
      pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
      file: "/ca.pem",
      crl_file: "/ca.crl",
    },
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
  await expect(page.locator("tr", { hasText: "files" }).first()).toContainText("http 80 · https 443 · ftp 21 · tftp 69 · 1 client · last SRSIM (192.0.2.100) /configs/SRSIM.cfg ok");

  await page.goto("./#/a/a1/p/files");
  await expect(page.getByRole("row", { name: /SRSIM \(192\.0\.2\.100\)/ }).first()).toContainText("64.5 KiB");
  const img = page.getByRole("row", { name: /both\.tim/ }).first();
  await expect(img).toContainText("d8b2af1c85cd…");
  await expect(img).toContainText("first 1 not-found");
  await expect(page.getByRole("row", { name: /ftp \/images\/both\.tim/ })).toContainText("not-found (550)");
  // HTTPS: the CA to trust, where it's served, its PEM to copy.
  await expect(page.locator(".kv-row", { hasText: "CA" }).first()).toContainText("clabgen file server CA (files)");
  await expect(page.locator(".kv-row", { hasText: "trust it" })).toContainText("served at /ca.pem, its CRL at /ca.crl");
  await expect(page.getByRole("button", { name: "copy PEM" })).toBeVisible();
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

test("NTP server: the time it gives, its faults, who asked", async ({ page }) => {
  const ntp: Protocol = {
    name: "ntp",
    type: "ntp-server",
    device: "srv",
    state: "running",
    config: { offset_ms: -3600000 },
    status: {
      time: "2026-12-28T10:00:00Z",
      stratum: 1,
      offset_ms: -3600000,
      clients: [{ client: "10.127.0.100", requests: 5, answered: 4, version: 4, last: new Date().toISOString() }],
      counters: { rx_request: 5, tx_reply: 4 },
    },
  };
  await mockAgent(page, ntp, () => undefined);
  await page.goto("./#/a/a1/protocols");
  await expect(page.locator("tr", { hasText: "ntp-server" }).first()).toContainText("stratum 1 · 1.0 h behind · 1 client");
  await page.goto("./#/a/a1/p/ntp");
  await expect(page.locator(".kv-row", { hasText: "time given" })).toContainText("2026-12-28 10:00:00 UTC");
  await expect(page.locator(".kv-row", { hasText: "faults" })).toContainText("1.0 h behind");
  const row = page.getByRole("row", { name: /10\.127\.0\.100/ });
  await expect(row).toContainText("NTPv4");
  await expect(row.locator("td").nth(2)).toHaveText("4");
});

test("file server: each router's zero touch provisioning, step by step", async ({ page }) => {
  const t0 = new Date(Date.now() - 300000);
  const at = (s: number) => new Date(t0.getTime() + s * 1000).toISOString();
  const p = files();
  p.status = {
    ...(p.status as object),
    ztp: [
      {
        client_id: "NS1001",
        client: "192.0.2.100",
        vendor_class: "NOKIA:7250 IXR-s",
        state: "done",
        attempt: 2,
        previous: "failed at config cf3:/ztp.cfg: tls: the client refused the certificate",
        completed: 1,
        started: at(0),
        done: at(250),
        duration_s: 250,
        lease_state: "released",
        note: "has every file, and released its lease: rebooting into its config",
        steps: [
          { step: "lease", state: "ok", path: "192.0.2.100", time: at(0) },
          { step: "provisioning", state: "ok", path: "/ztp/provision.txt", protocol: "http", time: at(200) },
          { step: "cert", dest: "cf3:/ca.pem", state: "ok", path: "/ca.pem", protocol: "http", time: at(201) },
          { step: "config", dest: "cf3:/ztp.cfg", state: "ok", path: "/configs/NS1001.cfg", protocol: "https", time: at(250) },
          { step: "image", dest: "cf3:/both.tim", state: "elsewhere", path: "http://198.51.100.9/both.tim" },
        ],
      },
      {
        client_id: "NS1002",
        client: "192.0.2.101",
        state: "failed",
        attempt: 1,
        started: at(10),
        note: "failed at config cf3:/ztp.cfg: not-found: SR OS starts ZTP over a minute or so later",
        steps: [
          { step: "lease", state: "ok", time: at(10) },
          { step: "provisioning", state: "ok", path: "/ztp/provision.txt", protocol: "http", time: at(20) },
          { step: "config", dest: "cf3:/ztp.cfg", state: "failed", result: "not-found", path: "/configs/NS1002.cfg", protocol: "http", time: at(21) },
        ],
      },
    ],
  };
  await mockAgent(page, p, () => undefined);
  await page.goto("./#/a/a1/protocols");
  await expect(page.locator("tr", { hasText: "file-server" }).first()).toContainText("ZTP 1 done · 1 failed");
  await page.goto("./#/a/a1/p/files");
  const done = page.locator(".ztp", { hasText: "NS1001" });
  await expect(done).toContainText("provisioned in 4 min 10 s");
  await expect(done).toContainText("attempt 2");
  await expect(done.locator(".ztp-step-ok")).toHaveCount(4);
  await expect(done.locator(".ztp-step", { hasText: "config" })).toContainText("+4 min 10 s");
  await expect(done.locator(".ztp-step-elsewhere")).toContainText("from another server");
  await expect(done).toContainText("attempt 1: failed at config cf3:/ztp.cfg: tls: the client refused the certificate");
  const failed = page.locator(".ztp", { hasText: "NS1002" });
  await expect(failed.locator(".pill-bad")).toHaveText("failed");
  await expect(failed.locator(".ztp-step-failed")).toContainText("not-found");
});
