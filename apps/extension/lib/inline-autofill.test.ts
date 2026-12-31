// @vitest-environment node
import { describe, expect, test } from "vitest";

describe("inline-autofill module compiles cleanly", () => {
  test("exports detection, hint extraction, and fill functions", async () => {
    const mod = await import("./inline-autofill.js");
    expect(typeof mod.isEligibleLoginInput).toBe("function");
    expect(typeof mod.findEligibleLoginInputs).toBe("function");
    expect(typeof mod.fillInlineLoginFields).toBe("function");
    expect(typeof mod.isSafeLoginForm).toBe("function");
    expect(typeof mod.isRegistrationPasswordInput).toBe("function");
    expect(typeof mod.findRegistrationPasswordTargets).toBe("function");
    expect(typeof mod.fillRegistrationPassword).toBe("function");
    expect(typeof mod.isStepIdentifierInput).toBe("function");
    expect(typeof mod.findStepIdentifierValue).toBe("function");
    expect(typeof mod.isPasswordInput).toBe("function");
    expect(typeof mod.isOtpInput).toBe("function");
    expect(typeof mod.rememberPasswordInput).toBe("function");
    expect(typeof mod.recordPasswordMutations).toBe("function");
    expect(typeof mod.extractClickedAccountHint).toBe("function");
    expect(typeof mod.extractAccountHints).toBe("function");
    expect(mod.normalizeAccountHint("user\n@example.test")).toBeNull();
    expect(mod.normalizeAccountHint("  user@example.test \n")).toBe(
      "user@example.test",
    );
    expect(mod.normalizeAccountHint("   ")).toBeNull();
  });

  test("isSafeLoginForm rejects explicit GET forms and formmethod=GET while allowing implicit-method SPA forms", async () => {
    const { isSafeLoginForm } = await import("./inline-autofill.js");
    const prevForm = (globalThis as Record<string, unknown>).HTMLFormElement;
    class StubForm {
      constructor(
        private attrs: Record<string, string>,
        private _action = "https://app.example/login",
      ) {}
      get action() {
        return this._action;
      }
      getAttribute(name: string) {
        return this.attrs[name.toLowerCase()] ?? null;
      }
    }
    (globalThis as Record<string, unknown>).HTMLFormElement = StubForm;
    try {
      const makeDoc = (buttons: unknown[] = []) =>
        ({ querySelectorAll: () => buttons }) as unknown as Document;

      const getForm = new StubForm({ method: "GET" });
      expect(
        isSafeLoginForm(
          { form: getForm } as unknown as HTMLInputElement,
          "https://app.example",
          "https://app.example/login",
          makeDoc(),
        ),
      ).toBe(false);

      const spaForm = new StubForm({});
      expect(
        isSafeLoginForm(
          { form: spaForm } as unknown as HTMLInputElement,
          "https://app.example",
          "https://app.example/login",
          makeDoc(),
        ),
      ).toBe(true);

      const getButton = {
        form: spaForm,
        type: "submit",
        hasAttribute: () => false,
        getAttribute: (n: string) => (n === "formmethod" ? "get" : null),
      };
      expect(
        isSafeLoginForm(
          { form: spaForm } as unknown as HTMLInputElement,
          "https://app.example",
          "https://app.example/login",
          makeDoc([getButton]),
        ),
      ).toBe(false);
    } finally {
      if (prevForm === undefined) {
        delete (globalThis as Record<string, unknown>).HTMLFormElement;
      } else {
        (globalThis as Record<string, unknown>).HTMLFormElement = prevForm;
      }
    }
  });

  test("isSafeLoginForm allows React 19 server-action sentinels while blocking arbitrary javascript: actions", async () => {
    const { isSafeLoginForm, isNoopJsFormAction } = await import(
      "./inline-autofill.js"
    );
    const prevForm = (globalThis as Record<string, unknown>).HTMLFormElement;
    class StubForm {
      constructor(
        private _action: string,
        private attrs: Record<string, string> = {},
      ) {}
      get action() {
        return this._action;
      }
      getAttribute(name: string) {
        return this.attrs[name.toLowerCase()] ?? null;
      }
    }
    (globalThis as Record<string, unknown>).HTMLFormElement = StubForm;
    try {
      const makeDoc = (buttons: unknown[] = []) =>
        ({ querySelectorAll: () => buttons }) as unknown as Document;

      const allowedActions = [
        "javascript:",
        "javascript:void(0)",
        "javascript:void 0;",
        "javascript:false",
        "javascript:return false;",
        "javascript:throw new Error('React form unexpectedly submitted.')",
        'javascript:throw new Error("React form unexpectedly submitted.")',
        "javascript:throw%20new%20Error(%27React%20form%20unexpectedly%20submitted.%27)",
        "javascript:throw new Error('A React form was unexpectedly submitted. If you called form.submit() manually, consider using form.requestSubmit() instead. If you\\'re trying to use event.stopPropagation() in a submit event handler, consider also calling event.preventDefault().')",
        'javascript:throw new Error("A React form was unexpectedly submitted. If you\'re trying to use event.stopPropagation().")',
      ];
      for (const action of allowedActions) {
        expect(isNoopJsFormAction(action)).toBe(true);
        const form = new StubForm(action);
        expect(
          isSafeLoginForm(
            { form } as unknown as HTMLInputElement,
            "https://id.paddle.com",
            "https://id.paddle.com/?client_id=client_01",
            makeDoc(),
          ),
        ).toBe(true);
      }

      const reactSubmitButton = {
        form: new StubForm("https://id.paddle.com/login"),
        type: "submit",
        formAction:
          "javascript:throw new Error('React form unexpectedly submitted.')",
        hasAttribute: (n: string) => n === "formaction",
        getAttribute: () => null,
      };
      expect(
        isSafeLoginForm(
          { form: reactSubmitButton.form } as unknown as HTMLInputElement,
          "https://id.paddle.com",
          "https://id.paddle.com/",
          makeDoc([reactSubmitButton]),
        ),
      ).toBe(true);

      const rejectedActions = [
        "javascript:alert(1)",
        "javascript:fetch('https://evil.example')",
        "javascript:throw new Error('React form unexpectedly submitted.');alert(1)",
        "javascript:throw new Error('React form unexpectedly submitted.' + document.cookie)",
        "javascript:throw new Error('A React form was unexpectedly submitted.');fetch('//evil.example')",
        "javascript:throw%20new%20Error(%27React%20form%20unexpectedly%20submitted.%27)%3Balert(1)",
        "javascript:throw new Error('Unrelated message')",
        "javascript:throw new Error('A React form was unexpectedly submitted.\n');",
        "javascript:alert(1)%E0%A4%A",
        "https://evil.example/submit",
        "http://id.paddle.com/login",
      ];
      for (const action of rejectedActions) {
        const form = new StubForm(action);
        expect(
          isSafeLoginForm(
            { form } as unknown as HTMLInputElement,
            "https://id.paddle.com",
            "https://id.paddle.com/",
            makeDoc(),
          ),
        ).toBe(false);
      }

      // GET method must remain rejected even with a React sentinel action.
      const getReactForm = new StubForm(
        "javascript:throw new Error('React form unexpectedly submitted.')",
        { method: "get" },
      );
      expect(
        isSafeLoginForm(
          { form: getReactForm } as unknown as HTMLInputElement,
          "https://id.paddle.com",
          "https://id.paddle.com/",
          makeDoc(),
        ),
      ).toBe(false);
    } finally {
      if (prevForm === undefined) {
        delete (globalThis as Record<string, unknown>).HTMLFormElement;
      } else {
        (globalThis as Record<string, unknown>).HTMLFormElement = prevForm;
      }
    }
  });

  test("recordPasswordMutations ignores non-form attribute/childList noise and triggers on input/container mutations", async () => {
    const { recordPasswordMutations } = await import("./inline-autofill.js");
    const prevEl = (globalThis as Record<string, unknown>).Element;
    const prevInput = (globalThis as Record<string, unknown>).HTMLInputElement;
    class StubElement {
      constructor(private hasInput = false) {}
      querySelector(sel: string) {
        return this.hasInput && sel.includes("input") ? {} : null;
      }
      querySelectorAll() {
        return [];
      }
    }
    class StubInput extends StubElement {
      type = "password";
    }
    (globalThis as Record<string, unknown>).Element = StubElement;
    (globalThis as Record<string, unknown>).HTMLInputElement = StubInput;
    try {
      const spinnerDiv = new StubElement(false);
      const modalWithInput = new StubElement(true);
      const inputEl = new StubInput(false);

      expect(
        recordPasswordMutations([
          {
            type: "attributes",
            attributeName: "style",
            target: spinnerDiv,
            addedNodes: [],
            removedNodes: [],
          } as unknown as MutationRecord,
        ]),
      ).toBe(false);

      expect(
        recordPasswordMutations([
          {
            type: "childList",
            target: spinnerDiv,
            addedNodes: [spinnerDiv],
            removedNodes: [],
          } as unknown as MutationRecord,
        ]),
      ).toBe(false);

      expect(
        recordPasswordMutations([
          {
            type: "attributes",
            attributeName: "class",
            target: modalWithInput,
            addedNodes: [],
            removedNodes: [],
          } as unknown as MutationRecord,
        ]),
      ).toBe(true);

      expect(
        recordPasswordMutations([
          {
            type: "childList",
            target: spinnerDiv,
            addedNodes: [inputEl],
            removedNodes: [],
          } as unknown as MutationRecord,
        ]),
      ).toBe(true);
    } finally {
      if (prevEl === undefined) delete (globalThis as Record<string, unknown>).Element;
      else (globalThis as Record<string, unknown>).Element = prevEl;
      if (prevInput === undefined) delete (globalThis as Record<string, unknown>).HTMLInputElement;
      else (globalThis as Record<string, unknown>).HTMLInputElement = prevInput;
    }
  });

  test("fillInlineLoginFields and canFillInlineLoginField replace already-filled passwords and credentials", async () => {
    const {
      canFillInlineLoginField,
      fillInlineLoginFields,
      rememberPasswordInput,
    } = await import("./inline-autofill.js");
    const globals = globalThis as Record<string, unknown>;
    const prevEl = globals.Element;
    const prevInput = globals.HTMLInputElement;
    const prevForm = globals.HTMLFormElement;
    const prevDoc = globals.document;
    const prevEvent = globals.Event;

    class StubEvent {
      constructor(public type: string) {}
    }
    class StubElement {
      matches() {
        return false;
      }
      closest() {
        return null;
      }
      querySelector() {
        return null;
      }
      querySelectorAll() {
        return [];
      }
    }
    class StubForm extends StubElement {
      _elements: StubInput[] = [];
      get elements() {
        return this._elements;
      }
      get action() {
        return "https://signin.example/login";
      }
      getAttribute() {
        return null;
      }
    }
    class StubInput extends StubElement {
      private _value = "";
      isConnected = true;
      readOnly = false;
      disabled = false;
      autocomplete = "";
      id = "";
      name = "";
      placeholder = "";
      labels = [];
      events: string[] = [];
      constructor(
        public type: string,
        public form: StubForm,
        id = "",
      ) {
        super();
        this.id = id;
        this.name = id;
        form._elements.push(this);
      }
      get value() {
        return this._value;
      }
      set value(next: string) {
        this._value = next;
      }
      getAttribute() {
        return null;
      }
      checkVisibility() {
        return true;
      }
      getBoundingClientRect() {
        return { width: 240, height: 36 };
      }
      dispatchEvent(event: StubEvent) {
        this.events.push(event.type);
        return true;
      }
    }

    globals.Element = StubElement;
    globals.HTMLInputElement = StubInput;
    globals.HTMLFormElement = StubForm;
    globals.Event = StubEvent;
    const stubDoc = {
      baseURI: "https://signin.example/login",
      body: new StubElement(),
      documentElement: new StubElement(),
      querySelectorAll: () => [],
    } as unknown as Document;
    globals.document = stubDoc;

    try {
      // 3-field form (like AWS IAM sign-in) with Show Password toggled (type="text")
      const iamForm = new StubForm();
      const accountInput = new StubInput("text", iamForm, "account");
      const userInput = new StubInput("text", iamForm, "username");
      const pwInput = new StubInput("password", iamForm, "password");
      rememberPasswordInput(pwInput as unknown as HTMLInputElement);
      pwInput.type = "text";
      accountInput.value = "123456789012";
      userInput.value = "alice";
      pwInput.value = "FirstPass#1";

      expect(
        canFillInlineLoginField(
          pwInput as unknown as HTMLInputElement,
          "password",
        ),
      ).toBe(true);

      const filledIam = fillInlineLoginFields(
        pwInput as unknown as HTMLInputElement,
        {
          username: "bob@example.com",
          email: "bob@example.com",
          password: "SecondPass#2",
        },
        "https://signin.example",
        stubDoc,
      );
      expect(filledIam).toEqual([pwInput]);
      expect(pwInput.value).toBe("SecondPass#2");

      // 2-field form: switching from password field updates both username and password
      const stdForm = new StubForm();
      const emailInput = new StubInput("email", stdForm, "email");
      const stdPw = new StubInput("password", stdForm, "password");
      emailInput.value = "first@example.test";
      stdPw.value = "FirstPass#1";

      const filledFromPw = fillInlineLoginFields(
        stdPw as unknown as HTMLInputElement,
        {
          username: "second@example.test",
          email: "second@example.test",
          password: "SecondPass#2",
        },
        "https://signin.example",
        stubDoc,
      );
      expect(filledFromPw).toEqual([emailInput, stdPw]);
      expect(emailInput.value).toBe("second@example.test");
      expect(stdPw.value).toBe("SecondPass#2");

      // 2-field form: switching from identifier field updates peer password even when username matches
      const filledSameUser = fillInlineLoginFields(
        emailInput as unknown as HTMLInputElement,
        {
          username: "second@example.test",
          email: "second@example.test",
          password: "ThirdPass#3",
        },
        "https://signin.example",
        stubDoc,
      );
      expect(filledSameUser).toEqual([emailInput, stdPw]);
      expect(emailInput.value).toBe("second@example.test");
      expect(stdPw.value).toBe("ThirdPass#3");
    } finally {
      if (prevEl === undefined) delete globals.Element;
      else globals.Element = prevEl;
      if (prevInput === undefined) delete globals.HTMLInputElement;
      else globals.HTMLInputElement = prevInput;
      if (prevForm === undefined) delete globals.HTMLFormElement;
      else globals.HTMLFormElement = prevForm;
      if (prevDoc === undefined) delete globals.document;
      else globals.document = prevDoc;
      if (prevEvent === undefined) delete globals.Event;
      else globals.Event = prevEvent;
    }
  });
});

describe("registration form contact separation and autofill", () => {
  class FakeEvent {
    type: string;
    bubbles?: boolean | undefined;
    constructor(type: string, init?: { bubbles?: boolean | undefined }) {
      this.type = type;
      this.bubbles = init?.bubbles;
    }
  }

  class FakeElement {
    tagName: string;
    id = "";
    attributes = new Map<string, string>();
    children: FakeElement[] = [];
    parentElement: FakeElement | null = null;
    ownerDocument: FakeDocument | null = null;
    isConnected = true;
    hidden = false;
    style: Record<string, string> = {};
    ownText = "";
    events: string[] = [];

    constructor(tagName: string, attrs: Record<string, string> = {}, text = "") {
      this.tagName = tagName.toUpperCase();
      this.ownText = text;
      for (const [k, v] of Object.entries(attrs)) {
        this.setAttribute(k, v);
      }
    }

    get textContent(): string {
      if (this.children.length === 0) return this.ownText;
      return [this.ownText, ...this.children.map((c) => c.textContent)]
        .filter(Boolean)
        .join(" ");
    }

    set textContent(value: string) {
      this.ownText = value;
      this.children = [];
    }

    setAttribute(name: string, value: string): void {
      const lower = name.toLowerCase();
      this.attributes.set(lower, value);
      if (lower === "id") this.id = value;
    }

    getAttribute(name: string): string | null {
      return this.attributes.get(name.toLowerCase()) ?? null;
    }

    hasAttribute(name: string): boolean {
      return this.attributes.has(name.toLowerCase());
    }

    append(...nodes: FakeElement[]): void {
      const assignDoc = (el: FakeElement, doc: FakeDocument | null) => {
        el.ownerDocument = doc;
        for (const child of el.children) assignDoc(child, doc);
      };
      for (const node of nodes) {
        node.parentElement = this;
        assignDoc(node, this.ownerDocument);
        this.children.push(node);
      }
    }

    getBoundingClientRect() {
      return { width: 280, height: 42, top: 100, left: 20, right: 300, bottom: 142 };
    }

    dispatchEvent(event: FakeEvent): boolean {
      this.events.push(event.type);
      return true;
    }

    matches(selector: string): boolean {
      const matchesClause = (clause: string): boolean => {
        let rest = clause.trim();
        if (!rest) return false;
        const tagMatch = /^[a-z0-9]+/i.exec(rest);
        if (tagMatch) {
          if (this.tagName !== tagMatch[0].toUpperCase()) return false;
          rest = rest.slice(tagMatch[0].length);
        }
        const notMatch = /:not\(([^)]+)\)/g;
        for (const m of rest.matchAll(notMatch)) {
          if (m[1] && matchesClause(m[1])) return false;
        }
        rest = rest.replace(notMatch, "");
        if (/:disabled\b/.test(rest)) {
          if (!(this as { disabled?: boolean }).disabled) return false;
          rest = rest.replace(/:disabled\b/g, "");
        }
        let matched = true;
        rest = rest.replace(
          /\[([^\]=*~^$|]+)(?:(\*?=)['"]?([^'"\]]+)['"]?(?:\s+[iI])?)?\]/g,
          (_, rawAttr: string, op?: string, expected?: string) => {
            const attr = rawAttr.trim().toLowerCase();
            if (!this.hasAttribute(attr)) {
              matched = false;
            } else if (expected !== undefined) {
              const actual = this.getAttribute(attr) ?? "";
              if (op === "*=") {
                if (!actual.toLowerCase().includes(expected.toLowerCase())) {
                  matched = false;
                }
              } else if (actual !== expected) {
                matched = false;
              }
            }
            return "";
          },
        );
        return matched && rest.trim() === "";
      };
      return selector.split(",").some((part) => matchesClause(part));
    }

    closest(selector: string): FakeElement | null {
      if (this.matches(selector)) return this;
      let cur = this.parentElement;
      while (cur) {
        if (cur.matches(selector)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }

    querySelectorAll(selector: string): FakeElement[] {
      const out: FakeElement[] = [];
      const walk = (node: FakeElement) => {
        for (const child of node.children) {
          if (child.matches(selector)) out.push(child);
          walk(child);
        }
      };
      walk(this);
      return out;
    }

    querySelector(selector: string): FakeElement | null {
      return this.querySelectorAll(selector)[0] ?? null;
    }
  }

  class FakeInput extends FakeElement {
    type = "text";
    name = "";
    private _value = "";
    autocomplete = "";
    placeholder = "";
    readOnly = false;
    disabled = false;
    override hidden = false;
    form: FakeForm | null = null;
    labels: FakeElement[] = [];

    get value(): string {
      return this._value;
    }

    set value(v: string) {
      this._value = v;
    }

    constructor(attrs: Record<string, string> = {}) {
      super("input", attrs);
      if (attrs.type) this.type = attrs.type;
      if (attrs.name) this.name = attrs.name;
      if (attrs.autocomplete) this.autocomplete = attrs.autocomplete;
      if (attrs.placeholder) this.placeholder = attrs.placeholder;
      if (attrs.value) this._value = attrs.value;
    }

    override getAttribute(name: string): string | null {
      const explicit = super.getAttribute(name);
      if (explicit !== null) return explicit;
      const lower = name.toLowerCase();
      if (lower === "type") return this.type;
      if (lower === "name") return this.name || null;
      if (lower === "autocomplete") return this.autocomplete || null;
      if (lower === "placeholder") return this.placeholder || null;
      return null;
    }

    override hasAttribute(name: string): boolean {
      return super.hasAttribute(name) || this.getAttribute(name) !== null;
    }
  }

  class FakeForm extends FakeElement {
    private _action = "";
    private _method = "post";

    get action(): string {
      return this._action;
    }

    set action(v: string) {
      this._action = v;
      this.setAttribute("action", v);
    }

    get method(): string {
      return this._method;
    }

    set method(v: string) {
      this._method = v;
      this.setAttribute("method", v);
    }

    constructor(attrs: Record<string, string> = {}) {
      super("form", attrs);
      if (attrs.action) this._action = attrs.action;
      if (attrs.method) this._method = attrs.method;
    }
  }

  class FakeDocument {
    location: URL;
    title = "";
    get baseURI(): string {
      return this.location.href;
    }
    defaultView: {
      location: URL;
      getComputedStyle: () => { display: string; visibility: string; opacity: string };
    };
    documentElement: FakeElement;
    body: FakeElement;
    activeElement: FakeElement | null = null;

    constructor(href: string) {
      this.location = new URL(href);
      this.defaultView = {
        location: this.location,
        getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      };
      this.documentElement = new FakeElement("html");
      this.body = new FakeElement("body");
      this.documentElement.ownerDocument = this;
      this.body.ownerDocument = this;
      this.documentElement.append(this.body);
    }

    querySelectorAll(selector: string): FakeElement[] {
      return this.documentElement.querySelectorAll(selector);
    }

    querySelector(selector: string): FakeElement | null {
      return this.documentElement.querySelector(selector);
    }

    getElementById(id: string): FakeElement | null {
      const walk = (node: FakeElement): FakeElement | null => {
        if (node.id === id) return node;
        for (const child of node.children) {
          const hit = walk(child);
          if (hit) return hit;
        }
        return null;
      };
      return walk(this.documentElement);
    }
  }

  async function withFakeDom<T>(href: string, fn: (doc: FakeDocument) => Promise<T> | T): Promise<T> {
    const globals = globalThis as Record<string, unknown>;
    const saved = {
      Element: globals.Element,
      HTMLElement: globals.HTMLElement,
      HTMLInputElement: globals.HTMLInputElement,
      HTMLFormElement: globals.HTMLFormElement,
      document: globals.document,
      window: globals.window,
      Event: globals.Event,
      getComputedStyle: globals.getComputedStyle,
    };
    const doc = new FakeDocument(href);
    globals.Element = FakeElement;
    globals.HTMLElement = FakeElement;
    globals.HTMLInputElement = FakeInput;
    globals.HTMLFormElement = FakeForm;
    globals.document = doc;
    globals.window = doc.defaultView;
    globals.Event = FakeEvent;
    globals.getComputedStyle = doc.defaultView.getComputedStyle;
    try {
      return await fn(doc);
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete globals[k];
        else globals[k] = v;
      }
    }
  }

  test("treats Crunchyroll /register Create Account as registration emailOrPhone and excludes saved logins", async () => {
    const {
      isRegistrationFormContext,
      isEligibleLoginInput,
      getRegistrationContactKind,
      fillRegistrationContact,
    } = await import("./inline-autofill");

    await withFakeDom("https://sso.crunchyroll.com/register", (doc) => {
      const main = new FakeElement("main");
      const heading = new FakeElement("h1", {}, "Create Account");
      const form = new FakeForm({ method: "post" });
      const label = new FakeElement("label", { for: "reg-id" }, "Email or Phone Number");
      const input = new FakeInput({
        id: "reg-id",
        type: "text",
        autocomplete: "email",
        name: "emailOrPhone",
      });
      input.form = form;
      input.labels = [label];
      const submit = new FakeElement("button", { type: "submit" }, "NEXT");
      const altPrompt = new FakeElement("p", {}, "Already have an account?");
      altPrompt.append(new FakeElement("a", { href: "/login" }, "LOG IN"));
      form.append(label, input, submit, altPrompt);
      main.append(heading, form);
      doc.body.append(main);

      expect(isRegistrationFormContext(input as unknown as HTMLInputElement, doc as unknown as Document)).toBe(true);
      expect(isEligibleLoginInput(input as unknown as HTMLInputElement)).toBe(false);
      expect(getRegistrationContactKind(input as unknown as HTMLInputElement, doc as unknown as Document)).toBe("emailOrPhone");

      const filled = fillRegistrationContact(
        input as unknown as HTMLInputElement,
        "alice@example.com",
        "https://sso.crunchyroll.com",
        doc as unknown as Document,
      );
      expect(filled).toBe(true);
      expect(input.value).toBe("alice@example.com");
      expect(input.events).toContain("input");
      expect(input.events).toContain("change");
    });
  });

  test("keeps two-step login pages with a Create Account link eligible for login autofill", async () => {
    const {
      isRegistrationFormContext,
      isEligibleLoginInput,
      getRegistrationContactKind,
    } = await import("./inline-autofill");

    await withFakeDom("https://sso.crunchyroll.com/login", (doc) => {
      const main = new FakeElement("main");
      const heading = new FakeElement("h1", {}, "Log In");
      const form = new FakeForm({ method: "post" });
      const label = new FakeElement("label", { for: "login-id" }, "Email or Phone Number");
      const input = new FakeInput({
        id: "login-id",
        type: "text",
        autocomplete: "username",
        name: "email",
      });
      input.form = form;
      input.labels = [label];
      const submit = new FakeElement("button", { type: "submit" }, "NEXT");
      const signup = new FakeElement("p", {}, "No account?");
      signup.append(new FakeElement("a", { href: "/register" }, "Create Account"));
      form.append(label, input, submit, signup);
      main.append(heading, form);
      doc.body.append(main);

      expect(isRegistrationFormContext(input as unknown as HTMLInputElement, doc as unknown as Document)).toBe(false);
      expect(isEligibleLoginInput(input as unknown as HTMLInputElement)).toBe(true);
      expect(getRegistrationContactKind(input as unknown as HTMLInputElement, doc as unknown as Document)).toBe(null);
    });
  });

  test("classifies email, phone, username-only, and unsafe registration forms accurately", async () => {
    const {
      isEligibleLoginInput,
      getRegistrationContactKind,
      fillRegistrationContact,
    } = await import("./inline-autofill");

    await withFakeDom("https://example.com/signup", (doc) => {
      const form = new FakeForm({ method: "post" });
      const heading = new FakeElement("h2", {}, "Sign Up");
      const email = new FakeInput({ type: "email", autocomplete: "email", name: "email" });
      const phone = new FakeInput({ type: "tel", autocomplete: "tel", name: "phone" });
      const username = new FakeInput({
        type: "text",
        autocomplete: "username",
        name: "handle",
        placeholder: "Choose a username",
      });
      const pw = new FakeInput({ type: "password", autocomplete: "new-password", name: "password" });
      for (const el of [email, phone, username, pw]) el.form = form;
      form.append(heading, email, phone, username, pw);
      doc.body.append(form);

      expect(isEligibleLoginInput(email as unknown as HTMLInputElement)).toBe(false);
      expect(isEligibleLoginInput(phone as unknown as HTMLInputElement)).toBe(false);
      expect(isEligibleLoginInput(username as unknown as HTMLInputElement)).toBe(false);

      expect(getRegistrationContactKind(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe("email");
      expect(getRegistrationContactKind(phone as unknown as HTMLInputElement, doc as unknown as Document)).toBe("phone");
      expect(getRegistrationContactKind(username as unknown as HTMLInputElement, doc as unknown as Document)).toBe(null);
      expect(getRegistrationContactKind(pw as unknown as HTMLInputElement, doc as unknown as Document)).toBe(null);

      form.method = "get";
      expect(
        fillRegistrationContact(
          email as unknown as HTMLInputElement,
          "a@b.com",
          "https://example.com",
          doc as unknown as Document,
        ),
      ).toBe(false);
      expect(email.value).toBe("");

      form.method = "post";
      form.action = "https://evil.example/steal";
      expect(
        fillRegistrationContact(
          email as unknown as HTMLInputElement,
          "a@b.com",
          "https://example.com",
          doc as unknown as Document,
        ),
      ).toBe(false);
      expect(email.value).toBe("");

      form.action = "https://example.com/signup";
      expect(
        fillRegistrationContact(
          email as unknown as HTMLInputElement,
          "a@b.com",
          "https://example.com",
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(email.value).toBe("a@b.com");
    });
  });

  test("classifies newsletter and footer email inputs as personal contact fields even with autocomplete=email", async () => {
    const {
      isEligibleLoginInput,
      getRegistrationContactKind,
      fillRegistrationContact,
    } = await import("./inline-autofill");

    await withFakeDom("https://indeedfoundation.org/", (doc) => {
      const footer = new FakeElement("footer");
      const heading = new FakeElement("h2", {}, "Stay in Touch");
      const form = new FakeForm({ method: "post" });
      const email = new FakeInput({
        type: "email",
        autocomplete: "email",
        placeholder: "Enter your email",
      });
      email.form = form;
      const submit = new FakeElement("button", { type: "submit" }, "Subscribe");
      form.append(email, submit);
      footer.append(heading, form);
      doc.body.append(footer);

      expect(isEligibleLoginInput(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe(false);
      expect(getRegistrationContactKind(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe("email");
      expect(
        fillRegistrationContact(
          email as unknown as HTMLInputElement,
          "user@example.test",
          "https://indeedfoundation.org",
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(email.value).toBe("user@example.test");
    });

    await withFakeDom("https://example.com/", (doc) => {
      const section = new FakeElement("section");
      const heading = new FakeElement("h2", {}, "Newsletter");
      const form = new FakeForm({ method: "post" });
      const email = new FakeInput({
        type: "email",
        autocomplete: "email",
        placeholder: "Enter your email",
      });
      email.form = form;
      const submit = new FakeElement("button", { type: "submit" }, "Join");
      form.append(email, submit);
      section.append(heading, form);
      doc.body.append(section);

      expect(isEligibleLoginInput(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe(false);
      expect(getRegistrationContactKind(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe("email");
    });

    await withFakeDom("https://example.com/login", (doc) => {
      const form = new FakeForm({ method: "post" });
      const heading = new FakeElement("h2", {}, "Sign in");
      const email = new FakeInput({
        type: "email",
        autocomplete: "email",
        placeholder: "Enter your email",
      });
      email.form = form;
      const submit = new FakeElement("button", { type: "submit" }, "Continue");
      form.append(heading, email, submit);
      doc.body.append(form);

      expect(isEligibleLoginInput(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe(true);
      expect(getRegistrationContactKind(email as unknown as HTMLInputElement, doc as unknown as Document)).toBe(null);
    });
  });

  test("getPersonalContactKind allows personal email fallback on login forms while excluding password fields", async () => {
    const {
      getPersonalContactKind,
      getRegistrationContactKind,
      fillRegistrationContact,
    } = await import("./inline-autofill");

    await withFakeDom("https://www.raycast.com/users/sign_in", (doc) => {
      const form = new FakeForm({ method: "post" });
      const heading = new FakeElement("h1", {}, "Log in to Raycast");
      const email = new FakeInput({
        type: "email",
        placeholder: "Email address",
      });
      const password = new FakeInput({
        type: "password",
        placeholder: "Password (optional)",
      });
      email.form = form;
      password.form = form;
      const submit = new FakeElement("button", { type: "submit" }, "Log in");
      form.append(heading, email, password, submit);
      doc.body.append(form);

      expect(
        getRegistrationContactKind(
          email as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(null);
      expect(
        getPersonalContactKind(
          email as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("email");
      expect(
        getPersonalContactKind(
          password as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(null);
      expect(
        fillRegistrationContact(
          email as unknown as HTMLInputElement,
          "user@example.test",
          "https://www.raycast.com",
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(email.value).toBe("user@example.test");
    });
  });

  test("payment card autofill classifies card fields, routes postal code to Address picker, excludes CVV/CVC, and fills payment forms", async () => {
    const {
      extractBillingPostalAndCountry,
      fillAddressFields,
      fillPaymentCardFields,
      getAddressFieldKind,
      getEligiblePaymentInputKind,
      getPaymentCardFieldKind,
    } = await import("./inline-autofill");

    expect(
      extractBillingPostalAndCountry("42 Example Road, Example City, 110001, India"),
    ).toEqual({ postalCode: "110001", country: "India" });

    await withFakeDom("https://shop.example/checkout", (doc) => {
      const form = new FakeForm({ method: "post" });
      const cardNumber = new FakeInput({
        type: "text",
        autocomplete: "cc-number",
        placeholder: "•••• •••• •••• ••••",
      });
      const cardExp = new FakeInput({
        type: "text",
        autocomplete: "cc-exp",
        placeholder: "MM/YY",
      });
      const cardCsc = new FakeInput({
        type: "text",
        autocomplete: "cc-csc",
        placeholder: "•••",
        "aria-label": "Code",
      });
      const cardName = new FakeInput({
        type: "text",
        autocomplete: "cc-name",
        placeholder: "Cardholder name",
      });
      const postal = new FakeInput({
        type: "text",
        autocomplete: "postal-code",
        placeholder: "Postal code",
      });
      cardNumber.form = form;
      cardExp.form = form;
      cardCsc.form = form;
      cardName.form = form;
      postal.form = form;
      form.append(cardNumber, cardExp, cardCsc, cardName, postal);
      doc.body.append(form);

      expect(
        getPaymentCardFieldKind(cardNumber as unknown as HTMLInputElement),
      ).toBe("cc-number");
      expect(
        getPaymentCardFieldKind(cardExp as unknown as HTMLInputElement),
      ).toBe("cc-exp");
      expect(
        getPaymentCardFieldKind(cardName as unknown as HTMLInputElement),
      ).toBe("cc-name");
      expect(
        getPaymentCardFieldKind(cardCsc as unknown as HTMLInputElement),
      ).toBe(null);
      expect(
        getEligiblePaymentInputKind(
          postal as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(null);
      expect(
        getAddressFieldKind(
          postal as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("postal-code");

      const filled = fillPaymentCardFields(
        cardNumber as unknown as HTMLInputElement,
        {
          cardholderName: "Alice Example",
          cardNumber: "4111111111111111",
          expirationMonth: 7,
          expirationYear: 2027,
          postalCode: "110001",
          country: "India",
        },
        "https://shop.example",
        doc as unknown as Document,
      );

      expect(filled.length).toBe(4);
      expect(cardNumber.value).toBe("4111 1111 1111 1111");
      expect(cardExp.value).toBe("07/27");
      expect(cardName.value).toBe("Alice Example");
      expect(postal.value).toBe("110001");
      expect(cardCsc.value).toBe("");

      const addrFilled = fillAddressFields(
        postal as unknown as HTMLInputElement,
        {
          streetLine1: "123 Example Road",
          city: "Example City",
          postalCode: "110002",
          country: "India",
        },
        "https://shop.example",
        doc as unknown as Document,
      );
      expect(addrFilled.length).toBe(1);
      expect(postal.value).toBe("110002");
      expect(cardNumber.value).toBe("4111 1111 1111 1111");
    });
  });

  test("payment card detection handles spaced-dot placeholders, camelCase names, and unassociated sibling labels", async () => {
    const {
      getAddressFieldKind,
      getEligiblePaymentInputKind,
      getPaymentCardFieldKind,
    } = await import("./inline-autofill");

    await withFakeDom("https://www.example.com/getpremium", (doc) => {
      const form = new FakeForm({ method: "post" });

      const numWrap = new FakeElement("div");
      const numLabel = new FakeElement("label", {}, "CARD NUMBER");
      const numInput = new FakeInput({
        type: "text",
        name: "encryptedCardNumber",
        placeholder: "• • • •  • • • •  • • • •  • • • •",
      });
      numInput.getBoundingClientRect = () => ({
        width: 220,
        height: 18,
        top: 0,
        left: 0,
        right: 220,
        bottom: 18,
      });
      numInput.form = form;
      numWrap.append(numLabel, numInput);

      const expWrap = new FakeElement("div");
      const expLabel = new FakeElement("label", {}, "EXPIRATION DATE");
      const expInput = new FakeInput({
        type: "text",
        name: "creditCardDate",
        "aria-label": "Credit card expiration",
        placeholder: "MM/YY",
      });
      expInput.getBoundingClientRect = () => ({
        width: 96,
        height: 18,
        top: 0,
        left: 0,
        right: 96,
        bottom: 18,
      });
      expInput.form = form;
      expWrap.append(expLabel, expInput);

      const cscWrap = new FakeElement("div");
      const cscLabel = new FakeElement("label", {}, "CODE");
      const cscInput = new FakeInput({
        type: "text",
        name: "code",
        placeholder: "• • •",
      });
      cscInput.getBoundingClientRect = () => ({
        width: 70,
        height: 18,
        top: 0,
        left: 0,
        right: 70,
        bottom: 18,
      });
      cscInput.form = form;
      cscWrap.append(cscLabel, cscInput);

      const nameWrap = new FakeElement("div");
      const nameLabel = new FakeElement("label", {}, "CARDHOLDER NAME");
      const nameInput = new FakeInput({
        type: "text",
        name: "name",
      });
      nameInput.form = form;
      nameWrap.append(nameLabel, nameInput);

      const postalWrap = new FakeElement("div");
      const postalLabel = new FakeElement("label", {}, "POSTAL CODE");
      const postalInput = new FakeInput({
        type: "text",
        name: "billingPostalCode",
      });
      postalInput.form = form;
      postalWrap.append(postalLabel, postalInput);

      form.append(numWrap, expWrap, cscWrap, nameWrap, postalWrap);
      doc.body.append(form);

      expect(
        getPaymentCardFieldKind(
          numInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("cc-number");
      expect(
        getPaymentCardFieldKind(
          expInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("cc-exp");
      expect(
        getPaymentCardFieldKind(
          cscInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(null);
      expect(
        getPaymentCardFieldKind(
          nameInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("cc-name");
      expect(
        getEligiblePaymentInputKind(
          postalInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(null);
      expect(
        getAddressFieldKind(
          postalInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("postal-code");
    });
  });

  test("excludes OTP and email verification code inputs (including type=password) from password and login detection", async () => {
    const { isEligibleLoginInput, isOtpInput, isPasswordInput } = await import(
      "./inline-autofill"
    );

    // EPFO Login Second Factor Authentication: type="password" OTP field
    await withFakeDom(
      "https://unifiedportal-mem.epfindia.gov.in/memberinterface/ekyc/otpLogin",
      (doc) => {
        doc.title = "EPFO: Multi Factor Authentication";
        const form = new FakeForm({ method: "post" });
        const heading = new FakeElement(
          "h2",
          {},
          "Login Second Factor Authentication",
        );
        const label = new FakeElement("label", { for: "otp" }, "One Time Password *");
        const otpInput = new FakeInput({
          id: "otp",
          name: "otp",
          type: "password",
          placeholder: "Enter 6 digit OTP",
        });
        otpInput.form = form;
        otpInput.labels = [label];
        form.append(heading, label, otpInput);
        doc.body.append(form);

        expect(
          isOtpInput(
            otpInput as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(true);
        expect(
          isPasswordInput(
            otpInput as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(false);
        expect(
          isEligibleLoginInput(
            otpInput as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(false);
      },
    );

    // Email verification code masked as type="password" + bare masked input on an OTP step
    await withFakeDom("https://accounts.example/verify-otp", (doc) => {
      const form = new FakeForm({ method: "post" });
      const emailCode = new FakeInput({
        id: "emailCode",
        name: "emailCode",
        type: "password",
        placeholder: "Enter 6 digit code",
      });
      emailCode.form = form;
      form.append(emailCode);
      doc.body.append(form);

      expect(
        isOtpInput(
          emailCode as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(
        isPasswordInput(
          emailCode as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(false);
    });

    // Context-only bare masked OTP input (no OTP word on the input itself)
    await withFakeDom(
      "https://unifiedportal-mem.epfindia.gov.in/memberinterface/ekyc/otpLogin",
      (doc) => {
        const form = new FakeForm({ method: "post" });
        const heading = new FakeElement("h2", {}, "Second Factor Authentication");
        const bareInput = new FakeInput({
          id: "code",
          name: "code",
          type: "password",
        });
        bareInput.form = form;
        const submit = new FakeElement("button", { type: "submit" }, "Verify OTP");
        form.append(heading, bareInput, submit);
        doc.body.append(form);

        expect(
          isOtpInput(
            bareInput as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(true);
        expect(
          isPasswordInput(
            bareInput as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(false);
      },
    );

    // Real password input on a /2fa settings page remains a valid password field
    await withFakeDom("https://accounts.example/settings/2fa", (doc) => {
      const form = new FakeForm({ method: "post" });
      const heading = new FakeElement("h2", {}, "Two-Factor Authentication");
      const pw = new FakeInput({
        id: "password",
        name: "password",
        type: "password",
        autocomplete: "current-password",
        placeholder: "Password",
      });
      pw.form = form;
      form.append(heading, pw);
      doc.body.append(form);

      expect(
        isOtpInput(pw as unknown as HTMLInputElement, doc as unknown as Document),
      ).toBe(false);
      expect(
        isPasswordInput(
          pw as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
    });
  });

  test("classifies New Password and Confirm New Password as registration passwords and fills both from either field", async () => {
    const {
      fillRegistrationPassword,
      findRegistrationPasswordTargets,
      isRegistrationPasswordInput,
    } = await import("./inline-autofill");

    // EPFO-style change password page: form-less / div-wrapped inputs, mismatched autocomplete, tooltip mentioning old password
    await withFakeDom(
      "https://unifiedportal-mem.epfindia.gov.in/memberinterface/no_auth/changePass/changePassword",
      (doc) => {
        const container = new FakeElement("main");
        const oldWrap = new FakeElement("div");
        const oldPw = new FakeInput({
          id: "oldPassword",
          name: "oldPassword",
          type: "password",
          placeholder: "Old Password",
        });
        oldWrap.append(oldPw);

        const newWrap = new FakeElement("div");
        const newLabel = new FakeElement(
          "label",
          { for: "newPassword" },
          "New Password * (Cannot match old password)",
        );
        const newPw = new FakeInput({
          id: "newPassword",
          name: "newPassword",
          type: "password",
          autocomplete: "current-password",
          placeholder: "New Password",
        });
        newPw.labels = [newLabel];
        newWrap.append(newLabel, newPw);

        const confirmWrap = new FakeElement("div");
        const confirmPw = new FakeInput({
          id: "confirmNewPassword",
          name: "confirmNewPassword",
          type: "password",
          placeholder: "Confirm New Password",
        });
        confirmWrap.append(confirmPw);

        container.append(oldWrap, newWrap, confirmWrap);
        doc.body.append(container);

        expect(
          isRegistrationPasswordInput(
            oldPw as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(false);
        expect(
          isRegistrationPasswordInput(
            newPw as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(true);
        expect(
          isRegistrationPasswordInput(
            confirmPw as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(true);

        // Triggering from New Password fills both New Password and Confirm New Password, leaving Old Password untouched
        oldPw.value = "ExistingOld#123";
        expect(
          findRegistrationPasswordTargets(
            newPw as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toEqual([newPw, confirmPw]);
        const filledFromNew = fillRegistrationPassword(
          newPw as unknown as HTMLInputElement,
          "GeneratedStrong#111!",
          "https://unifiedportal-mem.epfindia.gov.in",
          doc as unknown as Document,
        );
        expect(filledFromNew).toEqual([newPw, confirmPw]);
        expect(oldPw.value).toBe("ExistingOld#123");
        expect(newPw.value).toBe("GeneratedStrong#111!");
        expect(confirmPw.value).toBe("GeneratedStrong#111!");

        // Triggering from Confirm New Password also fills both New Password and Confirm New Password
        const filledFromConfirm = fillRegistrationPassword(
          confirmPw as unknown as HTMLInputElement,
          "GeneratedStrong#222!",
          "https://unifiedportal-mem.epfindia.gov.in",
          doc as unknown as Document,
        );
        expect(filledFromConfirm).toEqual([newPw, confirmPw]);
        expect(oldPw.value).toBe("ExistingOld#123");
        expect(newPw.value).toBe("GeneratedStrong#222!");
        expect(confirmPw.value).toBe("GeneratedStrong#222!");
      },
    );

    // 2-field change password form (Old Password + New Password) must not overwrite Old Password
    await withFakeDom("https://example.com/change-password", (doc) => {
      const form = new FakeForm({ method: "post" });
      const oldPw = new FakeInput({
        id: "oldPassword",
        type: "password",
        placeholder: "Current Password",
      });
      const newPw = new FakeInput({
        id: "newPassword",
        type: "password",
        placeholder: "New Password",
      });
      oldPw.form = form;
      newPw.form = form;
      form.append(oldPw, newPw);
      doc.body.append(form);

      oldPw.value = "OldSecret#1";
      const filled = fillRegistrationPassword(
        newPw as unknown as HTMLInputElement,
        "NewSecret#2",
        "https://example.com",
        doc as unknown as Document,
      );
      expect(filled).toEqual([newPw]);
      expect(oldPw.value).toBe("OldSecret#1");
      expect(newPw.value).toBe("NewSecret#2");
    });
  });

  test("excludes bank account and KYC inputs from login autofill while keeping real login account IDs eligible", async () => {
    const { isEligibleLoginInput } = await import("./inline-autofill");

    await withFakeDom(
      "https://unifiedportal-mem.epfindia.gov.in/memberinterface/cenonline/claim/getReceipt",
      (doc) => {
        const table = new FakeElement("table");
        const row = new FakeElement("tr");
        const labelCell = new FakeElement(
          "td",
          {},
          "Bank Account No. (As seeded against UAN) *",
        );
        const inputCell = new FakeElement("td");
        const bankInput = new FakeInput({
          id: "bankAccountNo",
          name: "bankAccountNo",
          type: "text",
          placeholder: "Enter Bank Account Number",
        });
        inputCell.append(bankInput);
        row.append(labelCell, inputCell);
        table.append(row);
        doc.body.append(table);

        expect(
          isEligibleLoginInput(
            bankInput as unknown as HTMLInputElement,
            doc as unknown as Document,
          ),
        ).toBe(false);
      },
    );

    await withFakeDom("https://signin.aws.amazon.com/signin", (doc) => {
      const form = new FakeForm({ method: "post" });
      const accountId = new FakeInput({
        id: "account",
        name: "account",
        type: "text",
        placeholder: "Account ID (12 digits) or account alias",
      });
      accountId.form = form;
      const submit = new FakeElement("button", { type: "submit" }, "Next");
      form.append(accountId, submit);
      doc.body.append(form);

      expect(
        isEligibleLoginInput(
          accountId as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
    });
  });

  test("classifies single-password signup forms (like Zoho Mail) as registration password inputs without affecting login forms", async () => {
    const {
      fillRegistrationContact,
      fillRegistrationPassword,
      getPersonalContactKind,
      getRegistrationContactKind,
      isEligibleLoginInput,
      isRegistrationFormContext,
      isRegistrationPasswordInput,
    } = await import("./inline-autofill");

    // Zoho Mail style embedded signup card on a marketing URL with single Password field and social sign-in buttons
    await withFakeDom("https://www.zoho.com/mail/?zsrc=fromproduct", (doc) => {
      const card = new FakeElement("section");
      const alreadyPrompt = new FakeElement("p", {}, "Already using Zoho? ");
      alreadyPrompt.append(new FakeElement("a", { href: "/signin" }, "Sign In"));
      const heading = new FakeElement("h2", {}, "Get started with ad-free email.");
      const form = new FakeForm({ method: "post" });
      const nameInput = new FakeInput({
        id: "firstname",
        name: "firstname",
        type: "text",
        placeholder: "Name *",
      });
      const emailInput = new FakeInput({
        id: "email",
        name: "email",
        type: "email",
        placeholder: "Email *",
      });
      const pwInput = new FakeInput({
        id: "password",
        name: "password",
        type: "password",
        placeholder: "Password *",
      });
      const phoneWrap = new FakeElement("div");
      const dialPrefix = new FakeElement("span", {}, "+91");
      const phoneInput = new FakeInput({
        id: "rmobile",
        name: "rmobile",
        type: "tel",
        placeholder: "Phone Number",
      });
      phoneWrap.append(dialPrefix, phoneInput);
      const tosWrap = new FakeElement(
        "label",
        {},
        "I agree to the Terms of Service and Privacy Policy.",
      );
      const tosCheck = new FakeInput({
        id: "tos",
        name: "tos",
        type: "checkbox",
      });
      tosCheck.labels = [tosWrap];
      tosWrap.append(tosCheck);

      const submit = new FakeElement("button", { type: "submit" }, "SIGN UP NOW");
      const googleBtn = new FakeElement(
        "button",
        { "aria-label": "Sign in with Google" },
        "Sign in with Google",
      );
      for (const el of [nameInput, emailInput, pwInput, phoneInput, tosCheck]) {
        el.form = form;
      }
      form.append(
        nameInput,
        emailInput,
        pwInput,
        phoneWrap,
        tosWrap,
        submit,
        googleBtn,
      );
      card.append(alreadyPrompt, heading, form);
      doc.body.append(card);

      expect(
        isRegistrationPasswordInput(
          pwInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(
        isRegistrationFormContext(
          emailInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(
        isEligibleLoginInput(
          emailInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(false);
      expect(
        getRegistrationContactKind(
          nameInput as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("name");
      expect(
        getPersonalContactKind(
          new FakeInput({
            name: "companyName",
            type: "text",
            placeholder: "Company Name",
          }) as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(null);
      expect(
        getPersonalContactKind(
          new FakeInput({
            name: "firstName",
            type: "text",
            placeholder: "First Name",
          }) as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("firstName");
      expect(
        getPersonalContactKind(
          new FakeInput({
            name: "lastName",
            type: "text",
            placeholder: "Last Name",
          }) as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("lastName");

      const filled = fillRegistrationPassword(
        pwInput as unknown as HTMLInputElement,
        "StrongGenerated#2026!",
        "https://www.zoho.com",
        doc as unknown as Document,
      );
      expect(filled).toEqual([pwInput]);
      expect(pwInput.value).toBe("StrongGenerated#2026!");

      // Cross-domain HTTPS signup action (e.g. www.zoho.com -> accounts.zoho.in) and no-op JS action must allow generated passwords and related-site personal contacts
      form.action = "https://accounts.zoho.in/register";
      pwInput.value = "";
      expect(
        fillRegistrationPassword(
          pwInput as unknown as HTMLInputElement,
          "RegionalZoho#2026!",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toEqual([pwInput]);
      expect(pwInput.value).toBe("RegionalZoho#2026!");
      expect(
        fillRegistrationContact(
          nameInput as unknown as HTMLInputElement,
          "Alice Example",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(nameInput.value).toBe("Alice Example");
      expect(
        fillRegistrationContact(
          emailInput as unknown as HTMLInputElement,
          "alice@example.com",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(emailInput.value).toBe("alice@example.com");
      expect(
        fillRegistrationContact(
          phoneInput as unknown as HTMLInputElement,
          "+91 9876543210",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toBe(true);
      // Adjacent "+91" prefix in phoneWrap strips the duplicate country dial code
      expect(phoneInput.value).toBe("9876543210");

      // Without an adjacent prefix or tel-national, the full international number is preserved
      const plainPhone = new FakeInput({
        id: "intl-phone",
        name: "phone",
        type: "tel",
        placeholder: "Phone Number",
      });
      plainPhone.form = form;
      form.append(plainPhone);
      expect(
        fillRegistrationContact(
          plainPhone as unknown as HTMLInputElement,
          "+91 9876543210",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toBe(true);
      expect(plainPhone.value).toBe("+91 9876543210");

      // Unrelated lookalike domain must still be rejected for contacts
      form.action = "https://accounts.zoho.com.evil.com/register";
      emailInput.value = "";
      expect(
        fillRegistrationContact(
          emailInput as unknown as HTMLInputElement,
          "alice@example.com",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toBe(false);
      expect(emailInput.value).toBe("");

      form.action = "javascript:void(0)";
      pwInput.value = "";
      expect(
        fillRegistrationPassword(
          pwInput as unknown as HTMLInputElement,
          "SpaSignup#2026!",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toEqual([pwInput]);
      expect(pwInput.value).toBe("SpaSignup#2026!");

      // Plain HTTP action and explicit GET method must still be blocked
      form.action = "http://accounts.zoho.in/register";
      pwInput.value = "";
      expect(
        fillRegistrationPassword(
          pwInput as unknown as HTMLInputElement,
          "BlockedHttp#2026!",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toEqual([]);
      expect(pwInput.value).toBe("");

      form.action = "https://accounts.zoho.in/register";
      form.method = "get";
      expect(
        fillRegistrationPassword(
          pwInput as unknown as HTMLInputElement,
          "BlockedGet#2026!",
          "https://www.zoho.com",
          doc as unknown as Document,
        ),
      ).toEqual([]);
    });

    // Generic single-password signup detected via Terms checkbox & profile fields even with "Continue" submit
    await withFakeDom("https://example.com/", (doc) => {
      const form = new FakeForm({ method: "post" });
      const fullName = new FakeInput({
        name: "fullName",
        type: "text",
        placeholder: "Full name",
      });
      const email = new FakeInput({
        name: "email",
        type: "email",
        placeholder: "Work email",
      });
      const pw = new FakeInput({
        name: "password",
        type: "password",
        placeholder: "Password",
      });
      const submit = new FakeElement("button", { type: "submit" }, "Continue");
      for (const el of [fullName, email, pw]) el.form = form;
      form.append(fullName, email, pw, submit);
      doc.body.append(form);

      expect(
        isRegistrationPasswordInput(
          pw as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
    });

    // Standard login form (even with "Sign up" link and "Remember me" checkbox) must NOT trigger registration password
    await withFakeDom("https://www.zoho.com/mail/", (doc) => {
      doc.title = "Get Started with Zoho Mail";
      const form = new FakeForm({ method: "post" });
      const heading = new FakeElement("h2", {}, "Sign in to Zoho");
      const email = new FakeInput({
        name: "email",
        type: "email",
        placeholder: "Email",
      });
      const pw = new FakeInput({
        name: "password",
        type: "password",
        placeholder: "Password",
      });
      const rememberLabel = new FakeElement("label", {}, "Remember me");
      const remember = new FakeInput({ name: "remember", type: "checkbox" });
      remember.labels = [rememberLabel];
      rememberLabel.append(remember);
      const submit = new FakeElement("button", { type: "submit" }, "Continue");
      const signupLink = new FakeElement("a", { href: "/signup" }, "Sign up now");
      for (const el of [email, pw, remember]) el.form = form;
      form.append(heading, email, pw, rememberLabel, submit, signupLink);
      doc.body.append(form);

      expect(
        isRegistrationPasswordInput(
          pw as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(false);
      expect(
        isEligibleLoginInput(
          email as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);
    });
  });

  test("classifies and autofills 3-field AWS IAM sign-in (Account ID or alias, IAM username, Password)", async () => {
    const {
      classifyLoginFormIdentifiers,
      extractSecondaryFieldLabel,
      fillInlineLoginFields,
      hasPrefilledPeerIdentifier,
    } = await import("./inline-autofill.js");

    const buildAwsForm = (doc: FakeDocument) => {
      const form = new FakeForm({
        method: "post",
        action: "https://us-east-2.signin.aws.amazon.com/oauth",
      });
      const accountLabel = new FakeElement(
        "label",
        { for: "account" },
        "Account ID or alias (Don't have?)",
      );
      const account = new FakeInput({
        id: "account",
        name: "account",
        type: "text",
      });
      account.labels = [accountLabel];

      const userLabel = new FakeElement(
        "label",
        { for: "username" },
        "IAM username",
      );
      const username = new FakeInput({
        id: "username",
        name: "username",
        type: "text",
      });
      username.labels = [userLabel];

      const password = new FakeInput({
        id: "password",
        name: "password",
        type: "password",
      });
      for (const el of [account, username, password]) el.form = form;
      form.append(accountLabel, account, userLabel, username, password);
      doc.body.append(form);
      return { account, username, password };
    };

    const origin = "https://us-east-2.signin.aws.amazon.com";

    // 1. Classification, label cleaning, prefilled hint detection, and custom-field fill from IAM username
    await withFakeDom(`${origin}/oauth`, (doc) => {
      const { account, username, password } = buildAwsForm(doc);
      const classified = classifyLoginFormIdentifiers(
        [
          account as unknown as HTMLInputElement,
          username as unknown as HTMLInputElement,
        ],
        doc as unknown as Document,
      );
      expect(classified.primary).toBe(username);
      expect(classified.secondary).toEqual([account]);
      expect(
        extractSecondaryFieldLabel(
          account as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe("Account ID or alias");

      account.value = "714954281204";
      expect(
        hasPrefilledPeerIdentifier(
          username as unknown as HTMLInputElement,
          doc as unknown as Document,
        ),
      ).toBe(true);

      account.value = "";
      const filled = fillInlineLoginFields(
        username as unknown as HTMLInputElement,
        {
          username: "divya-admin",
          email: "",
          password: "SuperSecretPassword!9",
          custom: [
            {
              label: "Account ID or alias",
              value: "714954281204",
              hidden: false,
            },
          ],
        },
        origin,
        doc as unknown as Document,
      );
      expect(filled).toHaveLength(3);
      expect(account.value).toBe("714954281204");
      expect(username.value).toBe("divya-admin");
      expect(password.value).toBe("SuperSecretPassword!9");
    });

    // 2. Triggering from Account ID or alias fills all 3 fields via alternateUsername fallback
    await withFakeDom(`${origin}/oauth`, (doc) => {
      const { account, username, password } = buildAwsForm(doc);
      const filled = fillInlineLoginFields(
        account as unknown as HTMLInputElement,
        {
          username: "divya-admin",
          email: "",
          alternateUsername: "acme-prod-alias",
          password: "SuperSecretPassword!9",
        },
        origin,
        doc as unknown as Document,
      );
      expect(filled).toHaveLength(3);
      expect(account.value).toBe("acme-prod-alias");
      expect(username.value).toBe("divya-admin");
      expect(password.value).toBe("SuperSecretPassword!9");
    });

    // 3. Triggering from Password fills all 3 fields, and never auto-fills hidden custom fields into text inputs
    await withFakeDom(`${origin}/oauth`, (doc) => {
      const { account, username, password } = buildAwsForm(doc);
      fillInlineLoginFields(
        password as unknown as HTMLInputElement,
        {
          username: "divya-admin",
          email: "",
          password: "SuperSecretPassword!9",
          custom: [
            {
              label: "Account ID or alias",
              value: "secret-should-not-autofill",
              hidden: true,
            },
          ],
        },
        origin,
        doc as unknown as Document,
      );
      expect(account.value).toBe("");
      expect(username.value).toBe("divya-admin");
      expect(password.value).toBe("SuperSecretPassword!9");
    });
  });

  test("collectSubmittedLoginInputs captures non-<form> login containers (like practicetestautomation.com) while ignoring header search and footer inputs", async () => {
    const { collectSubmittedLoginInputs } = await import("./inline-autofill.js");

    await withFakeDom("https://practicetestautomation.com/practice-test-login/", (doc) => {
      const header = new FakeElement("header");
      const search = new FakeInput({
        id: "site-search",
        name: "search",
        type: "text",
        placeholder: "Search...",
      });
      header.append(search);

      const loginDiv = new FakeElement("div", { id: "form" });
      const user = new FakeInput({
        id: "username",
        name: "username",
        type: "text",
        value: "student",
      });
      const pass = new FakeInput({
        id: "password",
        name: "password",
        type: "password",
        value: "Password123",
      });
      const submitBtn = new FakeElement("button", { id: "submit" }, "Submit");
      loginDiv.append(user, pass, submitBtn);

      const footer = new FakeElement("footer");
      const newsletter = new FakeInput({
        id: "newsletter-email",
        name: "email",
        type: "email",
        value: "news@example.com",
      });
      footer.append(newsletter);

      doc.body.append(header, loginDiv, footer);

      const captured = collectSubmittedLoginInputs(
        null,
        submitBtn as unknown as Element,
        doc as unknown as Document,
      );
      expect(captured.passwords).toEqual([pass]);
      expect(captured.identifiers).toEqual([user]);
    });
  });

  test("isLoginErrorVisible detects visible invalid-password alerts and ignores hidden or normal text", async () => {
    const { isLoginErrorVisible } = await import("./inline-autofill.js");

    await withFakeDom("https://practicetestautomation.com/practice-test-login/", (doc) => {
      const hiddenErr = new FakeElement(
        "div",
        { id: "error", class: "error" },
        "Your password is invalid!",
      );
      hiddenErr.hidden = true;
      doc.body.append(hiddenErr);
      expect(isLoginErrorVisible(doc as unknown as Document)).toBe(false);

      hiddenErr.hidden = false;
      expect(isLoginErrorVisible(doc as unknown as Document)).toBe(true);

      // Opacity-0 error banners (like practicetestautomation.com's #error before .show) must NOT count as visible
      const prevStyle = doc.defaultView.getComputedStyle;
      doc.defaultView.getComputedStyle = () => ({
        display: "block",
        visibility: "visible",
        opacity: "0",
      });
      expect(isLoginErrorVisible(doc as unknown as Document)).toBe(false);
      doc.defaultView.getComputedStyle = prevStyle;
    });

    await withFakeDom("https://practicetestautomation.com/logged-in-successfully/", (doc) => {
      const ok = new FakeElement(
        "div",
        { class: "alert" },
        "Congratulations student. You successfully logged in!",
      );
      doc.body.append(ok);
      expect(isLoginErrorVisible(doc as unknown as Document)).toBe(false);
    });
  });
});
