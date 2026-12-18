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
  assert.deepEqual(forms.detect(doc), { login: true, userOnly: false, password: true });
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
  assert.deepEqual(forms.detect(doc), { login: false, userOnly: true, password: false });
  assert.deepEqual(forms.fill(doc, "ana@example.com", "never-used"), {
    filled: true,
    username: true,
    password: false,
  });
  assert.equal(doc.getElementById("u").value, "ana@example.com");
});

test("a page with no login does nothing", () => {
  const doc = page(`<form><input name=q><input name=city></form><p>hello</p>`);
  assert.deepEqual(forms.detect(doc), { login: false, userOnly: false, password: false });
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

// What the user sends, and new passwords

test("a sent login gives the user name and the password", () => {
  const doc = page(`<form id=f><input name=email value="ana@example.com"><input type=password value="s3cret"></form>`);
  assert.deepEqual(forms.collect(doc.getElementById("f")), {
    username: "ana@example.com",
    password: "s3cret",
    isNew: false,
  });
});

test("a sign up form gives the password typed twice", () => {
  const doc = page(`<form id=f><input name=user value="bob"><input type=password value="abc"><input type=password value="abc"></form>`);
  const got = forms.collect(doc.getElementById("f"));
  assert.equal(got.password, "abc");
  assert.equal(got.isNew, true);
});

test("a change form gives the new password, not the current one", () => {
  const doc = page(`<form id=f><input type=password value="old"><input type=password value="new1"><input type=password value="new1"></form>`);
  const got = forms.collect(doc.getElementById("f"));
  assert.equal(got.password, "new1");
  assert.equal(got.username, "");
});

test("different passwords in two fields, or none, give nothing", () => {
  const two = page(`<form id=f><input type=password value="a"><input type=password value="b"></form>`);
  assert.equal(forms.collect(two.getElementById("f")), null);
  const empty = page(`<form id=f><input name=user value="x"><input type=password></form>`);
  assert.equal(forms.collect(empty.getElementById("f")), null);
});

test("hidden password fields are not collected", () => {
  const doc = page(`<form id=f><input name=user value="x"><input type=password value="trap" style="display:none"></form>`);
  assert.equal(forms.collect(doc.getElementById("f")), null);
});

test("a new password goes into the fields that ask for one", () => {
  const doc = page(`<form><input name=user><input id=a type=password><input id=b type=password></form>`);
  assert.deepEqual(forms.fillNew(doc, "N3w!"), { filled: true, count: 2 });
  assert.equal(doc.getElementById("a").value, "N3w!");
  assert.equal(doc.getElementById("b").value, "N3w!");
});

test("in a change form the current password is left alone", () => {
  const doc = page(`<form><input id=o type=password><input id=a type=password><input id=b type=password></form>`);
  forms.fillNew(doc, "N3w!");
  assert.equal(doc.getElementById("o").value, "");
  assert.equal(doc.getElementById("a").value, "N3w!");
  const marked = page(`<form><input id=o type=password autocomplete="current-password"><input id=n type=password autocomplete="new-password"></form>`);
  assert.deepEqual(forms.fillNew(marked, "x"), { filled: true, count: 1 });
  assert.equal(marked.getElementById("o").value, "");
});

test("a login form is not given a new password", () => {
  const doc = page(`<form><input name=user><input id=p type=password></form>`);
  assert.deepEqual(forms.fillNew(doc, "N3w!"), { filled: false });
  assert.equal(doc.getElementById("p").value, "");
});
