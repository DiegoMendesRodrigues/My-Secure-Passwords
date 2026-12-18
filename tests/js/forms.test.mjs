import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";

const require = createRequire(new URL("../../src/my_secure_passwords_firefox/package.json", import.meta.url));
const { JSDOM } = require("jsdom");

function page(html) {
  const dom = new JSDOM(`<!DOCTYPE html><body>${html}</body>`, { url: "https://www.example.com/" });
  const { window } = dom;
  // jsdom has no layout: a field has a size unless the test says it does not.
  window.HTMLElement.prototype.getBoundingClientRect = function () {
    return this.dataset.size === "0" ? { width: 0, height: 0 } : { width: 120, height: 20 };
  };
  globalThis.Node = window.Node;
  return window.document;
}

await import("../../src/my_secure_passwords_firefox/content/forms.js");
const forms = globalThis.mspForms;

test("a login form is found and filled, with events a framework sees", () => {
  const doc = page(`<form><input id=u name=email><input id=p type=password></form>`);
  const events = [];
  for (const id of ["u", "p"]) {
    doc.getElementById(id).addEventListener("input", () => events.push(id));
  }
  assert.deepEqual(forms.detect(doc), { login: true, userOnly: false });
  const result = forms.fill(doc, "ana", "s3cret");
  assert.deepEqual(result, { filled: true, username: true, password: true });
  assert.equal(doc.getElementById("u").value, "ana");
  assert.equal(doc.getElementById("p").value, "s3cret");
  assert.deepEqual(events, ["u", "p"]);
});

test("the best user name field wins, not just the nearest", () => {
  const doc = page(`<form>
    <input id=a autocomplete="username"><input id=b name=captcha><input id=p type=password></form>`);
  assert.equal(forms.findLogin(doc).username.id, "a");
});

test("hidden fields are never filled", () => {
  const doc = page(`<form>
    <input id=u1 name=user style="display:none"><input id=u2 name=user data-size=0>
    <input id=p1 type=password hidden><input id=p2 type=password style="opacity:0">
    <input id=p3 type=password data-size=0></form>`);
  assert.equal(forms.findLogin(doc), null);
  assert.deepEqual(forms.fill(doc, "a", "b"), { filled: false });
  assert.equal(doc.getElementById("p1").value, "");
});

test("a field inside a hidden parent is hidden", () => {
  const doc = page(`<div style="visibility:hidden"><form><input name=user><input type=password></form></div>`);
  assert.equal(forms.findLogin(doc), null);
});

test("forms that create or change a password are left alone", () => {
  const sign_up = page(`<form><input name=email><input type=password><input type=password></form>`);
  assert.equal(forms.findLogin(sign_up), null);
  const change = page(`<form><input type=password autocomplete="new-password"></form>`);
  assert.equal(forms.findLogin(change), null);
});

test("a login next to a sign up form is found", () => {
  const doc = page(`<form id=a><input name=email><input type=password><input type=password></form>
    <form id=b><input id=u name=login><input id=p type=password></form>`);
  assert.equal(forms.findLogin(doc).password.id, "p");
});

test("the first step of a two step login fills only the user name", () => {
  const doc = page(`<form><input id=u type=email name=email></form>`);
  assert.deepEqual(forms.detect(doc), { login: false, userOnly: true });
  assert.deepEqual(forms.fill(doc, "ana@example.com", "never-used"), {
    filled: true,
    username: true,
    password: false,
  });
  assert.equal(doc.getElementById("u").value, "ana@example.com");
});

test("a page with no login does nothing", () => {
  const doc = page(`<form><input name=q><input name=city></form><p>hello</p>`);
  assert.deepEqual(forms.detect(doc), { login: false, userOnly: false });
  assert.deepEqual(forms.fill(doc, "a", "b"), { filled: false });
});

test("disabled and read only fields are skipped", () => {
  const doc = page(`<form><input name=user><input type=password disabled></form>`);
  assert.equal(forms.findLogin(doc), null);
});

test("a login without a form element is found", () => {
  const doc = page(`<div><input id=u name=username><input id=p type=password></div>`);
  const found = forms.findLogin(doc);
  assert.equal(found.username.id, "u");
  assert.equal(found.password.id, "p");
});
