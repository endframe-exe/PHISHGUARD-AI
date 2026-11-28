import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const gmailScanner = require("../gmail_scanner.js");

function makeElement(tag, { attrs = {}, text = "", children = [], closestMap = {} } = {}) {
  const el = {
    tagName: tag.toUpperCase(),
    attributes: { ...attrs },
    textContent: text,
    innerText: text,
    children: [...children],
    parentElement: null,
    firstChild: null,
    hidden: false,
    disabled: false,
    className: "",
    style: {},
    listeners: {},
    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(this.attributes, name)
        ? this.attributes[name]
        : null;
    },
    setAttribute(name, val) {
      this.attributes[name] = String(val);
    },
    appendChild(child) {
      child.parentElement = this;
      this.children.push(child);
      if (!this.firstChild) this.firstChild = child;
      return child;
    },
    insertBefore(newNode, refNode) {
      newNode.parentElement = this;
      if (!refNode) {
        this.children.push(newNode);
      } else {
        this.children.unshift(newNode);
      }
      this.firstChild = this.children[0] || null;
      return newNode;
    },
    addEventListener(ev, fn) {
      this.listeners[ev] = this.listeners[ev] || [];
      this.listeners[ev].push(fn);
    },
    closest(sel) {
      return closestMap[sel] || null;
    },
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    },
    querySelectorAll(sel) {
      const out = [];
      const visit = (node) => {
        for (const c of node.children || []) {
          if (matchesSelector(c, sel)) out.push(c);
          visit(c);
        }
      };
      visit(this);
      return out;
    },
  };
  for (const c of el.children) {
    c.parentElement = el;
  }
  el.firstChild = el.children[0] || null;
  return el;
}

function matchesSelector(el, sel) {
  if (sel === 'div[role="main"]') return el.tagName === "DIV" && el.getAttribute("role") === "main";
  if (sel === ".a3s.aiL") return (el.className || "").includes("a3s") && (el.className || "").includes("aiL");
  if (sel === ".a3s") return (el.className || "").includes("a3s");
  if (sel === "h2.hP") return el.tagName === "H2" && (el.className || "").includes("hP");
  if (sel === ".gD") return (el.className || "").includes("gD");
  if (sel === "a[href]") return el.tagName === "A" && el.getAttribute("href") !== null;
  if (sel.startsWith("[data-phishguard-gmail-container")) {
    return el.getAttribute("data-phishguard-gmail-container") === "true";
  }
  return false;
}

function makeFakeDocument({ senderEmail = "alert@bank.com", senderName = "Bank", subject = "Alert", body = "Hello", links = [] } = {}) {
  const gsContainer = makeElement("div");
  gsContainer.className = "gs";

  const anchorEls = links.map((href) => makeElement("a", { attrs: { href }, text: href }));
  const bodyEl = makeElement("div", { text: body, children: anchorEls, closestMap: { ".gs": gsContainer } });
  bodyEl.className = "a3s aiL";

  const subjectEl = makeElement("h2", { text: subject });
  subjectEl.className = "hP";

  const senderEl = makeElement("span", { attrs: { email: senderEmail }, text: senderName });
  senderEl.className = "gD";

  gsContainer.appendChild(senderEl);
  gsContainer.appendChild(bodyEl);

  const mainEl = makeElement("div", { attrs: { role: "main" }, children: [subjectEl, gsContainer] });
  const root = makeElement("div", { children: [mainEl] });
  root.createElement = (tag) => makeElement(tag);
  root.createTextNode = (txt) => ({ nodeType: 3, textContent: txt });
  return { root, gsContainer };
}

test("extractGmailEmailData extracts sender, subject, body, and unwraps google redirect URLs", () => {
  const { root } = makeFakeDocument({
    senderEmail: "support@sbi-verify.xyz",
    senderName: "SBI Support",
    subject: "URGENT KYC",
    body: "Verify now at https://sbi-yono-kyc-update.xyz/login",
    links: [
      "https://www.google.com/url?q=https%3A%2F%2Fsbi-yono-kyc-update.xyz%2Flogin",
      "https://example.org/info",
    ],
  });

  const data = gmailScanner.extractGmailEmailData(root);
  assert.equal(data.sender, "SBI Support <support@sbi-verify.xyz>");
  assert.equal(data.subject, "URGENT KYC");
  assert.deepEqual(data.urls, [
    "https://sbi-yono-kyc-update.xyz/login",
    "https://example.org/info",
  ]);
});

test("injectGmailScanControls prevents duplicate buttons and handles navigation to new email", () => {
  const { root: doc1, gsContainer: gs1 } = makeFakeDocument({ subject: "Email 1", body: "First body" });
  assert.equal(gmailScanner.injectGmailScanControls(doc1), true);
  assert.equal(gmailScanner.injectGmailScanControls(doc1), false);
  assert.equal(gs1.querySelectorAll('[data-phishguard-gmail-container="true"]').length, 1);

  const { root: doc2, gsContainer: gs2 } = makeFakeDocument({ subject: "Email 2", body: "Second body" });
  assert.equal(gmailScanner.injectGmailScanControls(doc2), true);
  assert.equal(gs2.querySelectorAll('[data-phishguard-gmail-container="true"]').length, 1);
});

test("handleScanClick prevents duplicate in-flight scans and handles backend unavailable", async () => {
  const { root } = makeFakeDocument({ body: "Urgent OTP verify at https://evil.xyz" });
  let sendCount = 0;
  globalThis.document = root;
  globalThis.chrome = {
    runtime: {
      id: "test-extension-id",
      sendMessage: async () => {
        sendCount += 1;
        return { ok: false, error: "Backend offline" };
      },
    },
  };

  const btn = makeElement("button");
  const panel = makeElement("div");
  await Promise.all([
    gmailScanner.handleScanClick(btn, panel, root),
    gmailScanner.handleScanClick(btn, panel, root),
  ]);
  assert.equal(sendCount, 1);
  assert.equal(panel.hidden, false);
  assert.match(panel.children[0].textContent, /Backend offline/);
});

test("handleScanClick handles invalidated extension context safely", async () => {
  const { root } = makeFakeDocument({ body: "Hello team" });
  globalThis.document = root;
  globalThis.chrome = { runtime: {} };

  const btn = makeElement("button");
  const panel = makeElement("div");
  await gmailScanner.handleScanClick(btn, panel, root);
  assert.equal(panel.hidden, false);
  assert.match(panel.children[0].textContent, /refresh this Gmail tab/i);
});
