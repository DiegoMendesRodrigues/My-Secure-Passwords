// Find the login fields of a page and fill them. Classic script (a content
// script cannot be a module); it also loads in Node for the tests, where
// every function takes the document it works on.

(function () {
  const TEXT_TYPES = new Set(["", "text", "email", "tel", "search"]);
  const USER_HINT = /user|login|e-?mail|account|conta|usuario|usuário|cpf|identif|member|nick|log-?in/i;

  function isVisible(element) {
    const view = element.ownerDocument.defaultView;
    for (let node = element; node && node.nodeType === 1; node = node.parentElement) {
      if (node.hidden) return false;
      const style = view.getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") return false;
      if (style.opacity !== "" && Number(style.opacity) === 0) return false;
    }
    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function usable(element) {
    return !element.disabled && !element.readOnly && isVisible(element);
  }

  function autocompleteOf(element) {
    return (element.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
  }

  function scopeOf(element) {
    return element.form || element.ownerDocument;
  }

  function userScore(input) {
    const tokens = autocompleteOf(input);
    if (tokens.includes("username") || tokens.includes("email")) return 3;
    const hint = [input.name, input.id, input.getAttribute("aria-label"), input.placeholder].join(" ");
    if (input.type === "email" || USER_HINT.test(hint)) return 2;
    return 1;
  }

  // The user name field that goes with a password field: the best-scoring
  // text field before it in the same form, nearest first.
  function userFieldFor(password) {
    const scope = scopeOf(password);
    const candidates = [...scope.querySelectorAll("input")].filter(
      (input) => TEXT_TYPES.has(input.type) && usable(input),
    );
    const before = candidates.filter(
      (input) => input.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING,
    );
    let best = null;
    let bestScore = 0;
    for (const input of before.reverse()) {
      const score = userScore(input);
      if (score > bestScore) {
        best = input;
        bestScore = score;
      }
    }
    return best;
  }

  // The login form of the page: a password field to type the current
  // password in, with its user name field. A form that only creates or
  // changes a password (autocomplete="new-password", or two password
  // fields) is left alone.
  function findLogin(doc) {
    const fields = [...doc.querySelectorAll('input[type="password"]')].filter(usable);
    const current = fields.filter((field) => !autocompleteOf(field).includes("new-password"));
    for (const field of current) {
      const siblings = fields.filter((other) => other !== field && scopeOf(other) === scopeOf(field));
      if (siblings.length >= 1) continue; // two password fields: a new password
      return { password: field, username: userFieldFor(field) };
    }
    return null;
  }

  // The first step of a login in two steps: a user name field alone.
  function findUserOnly(doc) {
    if (findLogin(doc)) return null;
    const candidates = [...doc.querySelectorAll("input")].filter(
      (input) => TEXT_TYPES.has(input.type) && usable(input) && userScore(input) >= 2,
    );
    return candidates.length === 1 ? { password: null, username: candidates[0] } : null;
  }

  function detect(doc) {
    const login = findLogin(doc);
    const password = hasPasswordField(doc);
    if (login) return { login: true, userOnly: false, password };
    return { login: false, userOnly: Boolean(findUserOnly(doc)), password };
  }

  // Set a value the way a person typing would, so frameworks notice it.
  function setValue(input, value) {
    const view = input.ownerDocument.defaultView;
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value").set;
    setter.call(input, value);
    input.dispatchEvent(new view.Event("input", { bubbles: true }));
    input.dispatchEvent(new view.Event("change", { bubbles: true }));
  }

  // Fill the fields; returns what was filled.
  function fill(doc, username, password) {
    const target = findLogin(doc) || findUserOnly(doc);
    if (!target) return { filled: false };
    const result = { filled: true, username: false, password: false };
    if (target.username && typeof username === "string") {
      setValue(target.username, username);
      result.username = true;
    }
    if (target.password && typeof password === "string") {
      setValue(target.password, password);
      result.password = true;
    }
    return result;
  }

  function passwordFields(doc) {
    return [...doc.querySelectorAll('input[type="password"]')].filter(usable);
  }

  // What the user just typed in a form that is being sent: the password
  // (for a form with several password fields, the one typed twice) and the
  // user name next to it. Null when there is nothing worth offering.
  function collect(scope) {
    const fields = [...scope.querySelectorAll('input[type="password"]')].filter(
      (field) => usable(field) && field.value,
    );
    if (fields.length === 0) return null;
    let password = fields[0].value;
    if (fields.length > 1) {
      const counts = new Map();
      for (const field of fields) counts.set(field.value, (counts.get(field.value) || 0) + 1);
      const repeated = [...counts].filter(([, count]) => count >= 2).sort((a, b) => b[1] - a[1]);
      if (repeated.length === 0) return null;
      password = repeated[0][0];
    }
    const user = userFieldFor(fields[0]);
    return {
      username: user ? user.value : "",
      password,
      isNew: fields.length > 1 || autocompleteOf(fields[0]).includes("new-password"),
    };
  }

  // Put a new password in the fields that ask for one: the fields marked
  // new-password, or the last two of a form with several password fields
  // (the first one being the current password).
  function fillNew(doc, password) {
    const groups = new Map();
    for (const field of passwordFields(doc)) {
      const scope = scopeOf(field);
      groups.set(scope, [...(groups.get(scope) || []), field]);
    }
    for (const fields of groups.values()) {
      const marked = fields.filter((field) => autocompleteOf(field).includes("new-password"));
      const others = fields.filter((field) => !autocompleteOf(field).includes("current-password"));
      let targets = marked;
      if (targets.length === 0 && others.length >= 2) {
        targets = others.length >= 3 ? others.slice(1) : others;
      }
      if (targets.length === 0) continue;
      for (const field of targets) setValue(field, password);
      return { filled: true, count: targets.length };
    }
    return { filled: false };
  }

  function hasPasswordField(doc) {
    return passwordFields(doc).length > 0;
  }

  globalThis.mspForms = { detect, fill, findLogin, findUserOnly, collect, fillNew, hasPasswordField };
})();
