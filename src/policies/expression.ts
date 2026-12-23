/**
 * Safe JS-subset expression interpreter for authentik-benchmarked expression
 * policies (docs/design/authentik-policies.md). The interpreter resolves
 * identifiers only from locals, the provided context, allowlisted namespaces
 * and helpers; member access goes through a blocked-name/allowlisted-method
 * gate restricted to plain-data receivers. Every node evaluation consumes a
 * step from a strict budget, so evaluation always terminates and no host
 * global, dynamic code, or prototype trick is reachable.
 *
 * Writes are confined: an assignment may target a local, an object or array
 * the expression built itself, or the request's `context` dict (the
 * documented authentik write-through). Exposed namespaces, helpers, the user
 * snapshot and every other host-provided object are read-only, so one
 * evaluation can never change what a later one (or the host) sees. String
 * and array growth is capped so a short loop cannot exhaust isolate memory.
 *
 * Supported syntax (mirrors the authentik example style):
 *   let/const bindings, assignments to locals and context objects, if/else,
 *   while/for with bounded steps, return, ternaries, the usual operators,
 *   object/array literals, calls to the provided helpers and to a fixed
 *   method allowlist on primitive values and plain data.
 */

const MAX_SOURCE_LENGTH = 20_000;
export const DEFAULT_STEP_BUDGET = 200_000;
/** Longest string any single operation may produce. */
export const MAX_STRING_LENGTH = 64 * 1024;
/** Longest array an expression may build or grow. */
export const MAX_ARRAY_LENGTH = 100_000;
/** Elements visited while turning one value into text (nested arrays repeat). */
const MAX_STRINGIFY_VISITS = 200_000;
/** Objects visited when classifying what the host handed in. */
const MAX_CLASSIFY_NODES = 10_000;

const BLOCKED_MEMBERS = new Set([
  "__proto__", "prototype", "constructor", "caller", "callee", "arguments",
  "eval", "Function", "globalThis", "self", "window", "import",
]);

const METHOD_ALLOWLIST = new Set([
  // strings
  "includes", "indexOf", "split", "slice", "substring", "substr", "toLowerCase",
  "toUpperCase", "trim", "startsWith", "endsWith", "replace", "charAt", "charCodeAt",
  "padStart", "padEnd", "repeat", "concat", "at",
  // arrays
  "join", "map", "filter", "find", "some", "every", "includes", "indexOf", "slice",
  "concat", "push", "pop", "shift", "unshift", "at", "reduce",
  // numbers are compared as data; Date/Number handled by globals
]);

export class ExpressionStepLimit extends Error {
  constructor() {
    super("expression exceeded its execution budget");
  }
}

function tooLong(): Error {
  return new Error(`expression produced a string longer than ${MAX_STRING_LENGTH} characters`);
}

function tooManyElements(): Error {
  return new Error(`expression produced an array longer than ${MAX_ARRAY_LENGTH} elements`);
}

/**
 * Array-to-text conversion (what `String(array)` and `array.join` do) with the
 * output and the visited elements bounded. A few nested arrays that repeat
 * the same reference expand exponentially when joined, so the host's own
 * conversion is never trusted with expression-built values.
 */
export function boundedJoin(array: unknown[], separator = ",", limit = MAX_STRING_LENGTH): string {
  let visits = 0;
  const render = (item: unknown, depth: number): string => {
    if (++visits > MAX_STRINGIFY_VISITS || depth > 32) throw tooLong();
    if (item === null || item === undefined) return "";
    if (Array.isArray(item)) return joinOf(item, ",", depth + 1);
    return typeof item === "object" ? "[object Object]" : String(item);
  };
  const joinOf = (items: unknown[], glue: string, depth: number): string => {
    if (items.length > MAX_ARRAY_LENGTH) throw tooManyElements();
    let out = "";
    for (let index = 0; index < items.length; index += 1) {
      if (index > 0) out += glue;
      out += render(items[index], depth);
      if (out.length > limit) throw tooLong();
    }
    return out;
  };
  return joinOf(array, separator, 0);
}

/** `String(value)` with the same bounds; helpers use it on expression input. */
export function boundedString(value: unknown, limit = MAX_STRING_LENGTH): string {
  const text = Array.isArray(value) ? boundedJoin(value, ",", limit)
    : typeof value === "object" && value !== null ? "[object Object]"
    : String(value);
  if (text.length > limit) throw tooLong();
  return text;
}

/** `JSON.stringify` for method arguments, bounded the same way. */
function boundedJson(value: unknown): string {
  let visits = 0;
  let size = 0;
  const text = JSON.stringify(value, (key, item: unknown) => {
    if (++visits > MAX_STRINGIFY_VISITS) throw tooLong();
    size += key.length + (typeof item === "string" ? item.length : 1);
    if (size > MAX_STRING_LENGTH) throw tooLong();
    return item;
  });
  if (text !== undefined && text.length > MAX_STRING_LENGTH) throw tooLong();
  return text;
}

export interface ExpressionScope {
  /** Allowlisted helper functions plus named variables. */
  globals: Record<string, unknown>;
  stepBudget: number;
}

interface Token {
  type: "num" | "str" | "ident" | "punct" | "eof";
  value: string;
}

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  while (index < source.length) {
    const character = source[index]!;
    if (/\s/.test(character)) { index += 1; continue; }
    if (/^\/\//.test(source.slice(index, index + 2))) {
      const end = source.indexOf("\n", index);
      index = end === -1 ? source.length : end + 1;
      continue;
    }
    if (/^\/\*/.test(source.slice(index, index + 2))) {
      const end = source.indexOf("*/", index + 2);
      if (end === -1) throw new Error("unterminated block comment");
      index = end + 2;
      continue;
    }
    if (/[0-9]/.test(character) || (character === "." && /[0-9]/.test(source[index + 1] ?? ""))) {
      let end = index;
      while (end < source.length && /[0-9.eE+\-]/.test(source[end]!)) {
        // Stop on +/- that are not exponent markers.
        if ((source[end] === "+" || source[end] === "-") && !/[eE]/.test(source[end - 1] ?? "")) break;
        end += 1;
      }
      tokens.push({ type: "num", value: source.slice(index, end) });
      index = end;
      continue;
    }
    if (character === '"' || character === "'" || character === "`") {
      let end = index + 1;
      let value = "";
      while (end < source.length && source[end] !== character) {
        if (source[end] === "\\") {
          const next = source[end + 1];
          value += next === "n" ? "\n" : next === "t" ? "\t" : next === "\r" ? "" : next;
          end += 2;
          continue;
        }
        value += source[end];
        end += 1;
      }
      if (end >= source.length) throw new Error("unterminated string literal");
      tokens.push({ type: "str", value });
      index = end + 1;
      continue;
    }
    if (/[A-Za-z_$]/.test(character)) {
      let end = index;
      while (end < source.length && /[A-Za-z0-9_$]/.test(source[end]!)) end += 1;
      tokens.push({ type: "ident", value: source.slice(index, end) });
      index = end;
      continue;
    }
    const three = source.slice(index, index + 3);
    if (three === "===" || three === "!==" || three === "<=" || three === ">=" || three === "&&" || three === "||") {
      tokens.push({ type: "punct", value: three });
      index += 3;
      continue;
    }
    const two = source.slice(index, index + 2);
    if (["==", "!=", "<=", ">=", "&&", "||", "+=", "-="].includes(two)) {
      tokens.push({ type: "punct", value: two });
      index += 2;
      continue;
    }
    if ("+-*/%<>!=()[]{};,.:?".includes(character)) {
      tokens.push({ type: "punct", value: character });
      index += 1;
      continue;
    }
    throw new Error(`unsupported character ${JSON.stringify(character)}`);
  }
  tokens.push({ type: "eof", value: "" });
  return tokens;
}

// --- parser -----------------------------------------------------------------

type Node =
  | { kind: "num"; value: number }
  | { kind: "str"; value: string }
  | { kind: "bool"; value: boolean }
  | { kind: "null" }
  | { kind: "undef" }
  | { kind: "ident"; name: string }
  | { kind: "member"; object: Node; property: string; computed: boolean }
  | { kind: "index"; object: Node; index: Node }
  | { kind: "call"; callee: Node; args: Node[] }
  | { kind: "unary"; op: string; operand: Node }
  | { kind: "binary"; op: string; left: Node; right: Node }
  | { kind: "logical"; op: string; left: Node; right: Node }
  | { kind: "assign"; op: string; target: Node; value: Node }
  | { kind: "ternary"; test: Node; consequent: Node; alternate: Node }
  | { kind: "object"; entries: Array<{ key: string; value: Node }> }
  | { kind: "array"; elements: Node[] }
  | { kind: "let"; name: string; value: Node | null }
  | { kind: "if"; test: Node; consequent: Node; alternate: Node | null }
  | { kind: "while"; test: Node; body: Node }
  | { kind: "for"; init: Node | null; test: Node | null; update: Node | null; body: Node }
  | { kind: "return"; value: Node | null }
  | { kind: "block"; body: Node[] }
  | { kind: "expr"; expression: Node };

const PUNCT = /^(\+\+|--|===|!==|<=|>=|==|!=|&&|\|\||[+\-*/%<>!=(){}\[\];,.?:])$/;
function isIdentifier(text: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(text);
}

class Parser {
  private position = 0;
  constructor(private readonly tokens: Token[]) {}

  private peek(): Token { return this.tokens[this.position]!; }
  private consume(): Token { return this.tokens[this.position++]!; }
  private expectPunct(value: string): void {
    const token = this.consume();
    if (token.type !== "punct" || token.value !== value) {
      throw new Error(`expected ${value}, found ${JSON.stringify(token.value || token.type)}`);
    }
  }
  private acceptPunct(value: string): boolean {
    if (this.peek().type === "punct" && this.peek().value === value) { this.consume(); return true; }
    return false;
  }

  parseProgram(): Node {
    const body: Node[] = [];
    while (this.peek().type !== "eof") body.push(this.parseStatement());
    return { kind: "block", body };
  }

  private parseStatement(): Node {
    const token = this.peek();
    if (token.type === "punct" && token.value === ";") { this.consume(); return { kind: "block", body: [] }; }
    if (token.type === "punct" && token.value === "{") return this.parseBlock();
    if (token.type === "ident") {
      if (token.value === "let" || token.value === "const" || token.value === "var") {
        this.consume();
        const name = this.consume();
        if (name.type !== "ident") throw new Error("expected a binding name");
        if (BLOCKED_MEMBERS.has(name.value)) throw new Error("blocked binding name");
        let value: Node | null = null;
        if (this.acceptPunct("=")) value = this.parseExpression();
        this.consumeSemicolon();
        return { kind: "let", name: name.value, value };
      }
      if (token.value === "if") return this.parseIf();
      if (token.value === "while") {
        this.consume();
        this.expectPunct("(");
        const test = this.parseExpression();
        this.expectPunct(")");
        return { kind: "while", test, body: this.parseStatement() };
      }
      if (token.value === "for") {
        this.consume();
        this.expectPunct("(");
        const init = this.peek().value === ";" ? null : (this.peek().value === "let" || this.peek().value === "var" ? this.parseStatement() : this.parseExpressionStatement());
        this.expectPunct(";");
        const test = this.peek().value !== ";" ? this.parseExpression() : null;
        this.expectPunct(";");
        const update = this.peek().value !== ")" ? this.parseExpression() : null;
        this.expectPunct(")");
        return { kind: "for", init, test, update, body: this.parseStatement() };
      }
      if (token.value === "return") {
        this.consume();
        if (this.acceptPunct(";")) return { kind: "return", value: null };
        const value = this.parseExpression();
        this.consumeSemicolon();
        return { kind: "return", value };
      }
    }
    return this.parseExpressionStatement();
  }

  private consumeSemicolon(): void {
    if (this.peek().type === "eof") return;
    if (this.peek().type === "punct" && this.peek().value === ";") { this.consume(); return; }
    if (this.peek().type === "punct" && this.peek().value === "}") return; // block end (lenient ASI)
    if (this.peek().type === "ident" && this.peek().value === "else") return;
    this.expectPunct(";");
  }

  private parseExpressionStatement(): Node {
    const expression = this.parseExpression();
    this.consumeSemicolon();
    return { kind: "expr", expression };
  }

  private parseBlock(): Node {
    this.expectPunct("{");
    const body: Node[] = [];
    while (!(this.peek().type === "punct" && this.peek().value === "}")) {
      if (this.peek().type === "eof") throw new Error("unterminated block");
      body.push(this.parseStatement());
    }
    this.consume();
    return { kind: "block", body };
  }

  private parseIf(): Node {
    this.consume();
    this.expectPunct("(");
    const test = this.parseExpression();
    this.expectPunct(")");
    const consequent = this.parseStatement();
    let alternate: Node | null = null;
    if (this.peek().type === "ident" && this.peek().value === "else") {
      this.consume();
      alternate = this.peek().value === "if" ? this.parseIf() : this.parseStatement();
    }
    return { kind: "if", test, consequent, alternate };
  }

  parseExpression(): Node {
    let expression = this.parseAssignment();
    while (this.acceptPunct(",")) {
      // Comma only valid inside literal contexts; reject outside by treating as error.
      throw new Error("comma expressions are not supported");
    }
    return expression;
  }

  private parseAssignment(): Node {
    const left = this.parseTernary();
    const token = this.peek();
    if (token.type === "punct" && (token.value === "=" || token.value === "+=" || token.value === "-=")) {
      this.consume();
      const value = this.parseAssignment();
      if (left.kind !== "ident" && left.kind !== "member" && left.kind !== "index") {
        throw new Error("invalid assignment target");
      }
      return { kind: "assign", op: token.value, target: left, value };
    }
    return left;
  }

  private parseTernary(): Node {
    const test = this.parseLogical();
    if (this.peek().type === "punct" && this.peek().value === "?") {
      this.consume();
      const consequent = this.parseAssignment();
      this.expectPunct(":");
      const alternate = this.parseAssignment();
      return { kind: "ternary", test, consequent, alternate };
    }
    return test;
  }

  private parseLogical(): Node {
    let left = this.parseBinary();
    while (this.peek().type === "punct" && (this.peek().value === "&&" || this.peek().value === "||")) {
      const op = this.consume().value;
      const right = this.parseBinary();
      left = { kind: "logical", op, left, right };
    }
    return left;
  }

  private parseBinary(): Node {
    const EQUALITY = ["==", "!=", "===", "!=="];
    const RELATIONAL = ["<", ">", "<=", ">="];
    const ADDITIVE = ["+", "-"];
    const MULTIPLICATIVE = ["*", "/", "%"];
    const parseTier = (operators: string[], next: () => Node): (() => Node) => {
      let recurse = next;
      return () => {
        let left = recurse();
        for (;;) {
          const token = this.peek();
          if (token.type !== "punct" || !operators.includes(token.value)) return left;
          const op = this.consume().value;
          left = { kind: "binary", op, left, right: recurse() };
        }
      };
    };
    const multiplicative = parseTier(MULTIPLICATIVE, () => this.parseUnary());
    const additive = parseTier(ADDITIVE, multiplicative);
    const relational = parseTier(RELATIONAL, additive);
    return parseTier(EQUALITY, relational)();
  }

  private parseUnary(): Node {
    const token = this.peek();
    if (token.type === "punct" && (token.value === "!" || token.value === "-" || token.value === "+")) {
      this.consume();
      return { kind: "unary", op: token.value, operand: this.parseUnary() };
    }
    return this.parsePostfix();
  }

  private parsePostfix(): Node {
    let node = this.parsePrimary();
    for (;;) {
      const token = this.peek();
      if (token.type === "punct" && token.value === ".") {
        this.consume();
        const property = this.consume();
        if (property.type !== "ident") throw new Error("expected a property name");
        node = { kind: "member", object: node, property: property.value, computed: false };
        continue;
      }
      if (token.type === "punct" && token.value === "[") {
        this.consume();
        const index = this.parseExpression();
        this.expectPunct("]");
        node = { kind: "index", object: node, index };
        continue;
      }
      if (token.type === "punct" && token.value === "(") {
        this.consume();
        const args: Node[] = [];
        while (!(this.peek().type === "punct" && this.peek().value === ")")) {
          args.push(this.parseAssignment());
          if (!this.acceptPunct(",")) break;
        }
        this.expectPunct(")");
        node = { kind: "call", callee: node, args };
        continue;
      }
      return node;
    }
  }

  private parsePrimary(): Node {
    const token = this.consume();
    if (token.type === "num") {
      const value = Number(token.value);
      if (!Number.isFinite(value)) throw new Error("invalid number literal");
      return { kind: "num", value };
    }
    if (token.type === "str") return { kind: "str", value: token.value };
    if (token.type === "ident") {
      if (token.value === "true" || token.value === "false") return { kind: "bool", value: token.value === "true" };
      if (token.value === "null") return { kind: "null" };
      if (token.value === "undefined") return { kind: "undef" };
      if (["new", "function", "typeof", "delete", "throw", "try", "catch", "eval", "import"].includes(token.value)) {
        throw new Error(`unsupported construct: ${token.value}`);
      }
      return { kind: "ident", name: token.value };
    }
    if (token.type === "punct") {
      if (token.value === "(") {
        const expression = this.parseExpression();
        this.expectPunct(")");
        return expression;
      }
      if (token.value === "{") {
        const entries: Array<{ key: string; value: Node }> = [];
        while (!(this.peek().type === "punct" && this.peek().value === "}")) {
          const key = this.consume();
          if (key.type !== "ident" && key.type !== "str") throw new Error("expected an object key");
          this.expectPunct(":");
          entries.push({ key: key.value, value: this.parseAssignment() });
          if (!this.acceptPunct(",")) break;
        }
        this.expectPunct("}");
        return { kind: "object", entries };
      }
      if (token.value === "[") {
        const elements: Node[] = [];
        while (!(this.peek().type === "punct" && this.peek().value === "]")) {
          elements.push(this.parseAssignment());
          if (!this.acceptPunct(",")) break;
        }
        this.expectPunct("]");
        return { kind: "array", elements };
      }
      if (token.value === "!") return { kind: "unary", op: "!", operand: this.parseUnary() };
    }
    throw new Error(`unexpected token ${JSON.stringify(token.value || token.type)}`);
  }
}

// --- evaluator ---------------------------------------------------------------

class StepCounter {
  private steps = 0;
  constructor(private readonly budget: number) {}
  tick(): void {
    this.steps += 1;
    if (this.steps > this.budget) throw new ExpressionStepLimit();
  }
  get used(): number { return this.steps; }
}

class Scope {
  private values = new Map<string, unknown>();
  constructor(private readonly parent: Scope | null) {}
  lookup(name: string): { found: boolean; value: unknown } {
    let scope: Scope | null = this;
    while (scope) {
      if (scope.values.has(name)) return { found: true, value: scope.values.get(name) };
      scope = scope.parent;
    }
    return { found: false, value: undefined };
  }
  declare(name: string, value: unknown): void { this.values.set(name, value); }
  assign(name: string, value: unknown): boolean {
    let scope: Scope | null = this;
    while (scope) {
      if (scope.values.has(name)) { scope.values.set(name, value); return true; }
      scope = scope.parent;
    }
    return false;
  }
  child(): Scope { return new Scope(this); }
}

interface ReturnSignal {
  __expressionReturn: true;
  value: unknown;
}

function isReturnSignal(error: unknown): error is ReturnSignal {
  return typeof error === "object" && error !== null && (error as { __expressionReturn?: unknown }).__expressionReturn === true;
}



interface HelperState {
  steps: number;
}

function plainData(value: unknown): boolean {
  if (value === null || typeof value !== "object") return typeof value !== "function";
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === Array.prototype;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

function isContainer(value: unknown): value is object {
  return isPlainObject(value) || Array.isArray(value);
}

/** Breadth-first over plain objects and arrays, bounded; `skip` prunes a branch. */
function walkContainers(start: unknown, visit: (value: object) => void, skip: (value: object) => boolean): void {
  const queue: unknown[] = [start];
  const seen = new Set<object>();
  while (queue.length > 0 && seen.size < MAX_CLASSIFY_NODES) {
    const value = queue.shift();
    if (!isContainer(value) || seen.has(value) || skip(value)) continue;
    seen.add(value);
    visit(value);
    for (const child of Object.values(value)) if (isContainer(child)) queue.push(child);
  }
}

class Evaluator {
  /** Objects and arrays the expression built itself: always writable. */
  private readonly owned = new WeakSet<object>();
  /** The request's mutable context dict and everything reached through it. */
  private readonly contextObjects = new WeakSet<object>();
  /** Host-provided values (namespaces, user snapshot, helpers): never writable. */
  private readonly protectedObjects = new WeakSet<object>();

  constructor(
    private readonly scope: ExpressionScope,
    private readonly counter: StepCounter,
    private readonly state: HelperState,
  ) {
    // The `context` global is the authentik "mutable dict". Globals that alias
    // one of its entries (prompt_data, pending_user) belong to it too; every
    // other global is host state. Protection is decided first and wins, so a
    // host object an earlier policy parked inside the context stays read-only.
    const root = scope.globals.context;
    const aliases = new Set<unknown>(isContainer(root) ? Object.values(root) : []);
    for (const value of Object.values(scope.globals)) {
      if (value === root || aliases.has(value)) continue;
      walkContainers(value, (item) => this.protectedObjects.add(item), (item) => item === root);
    }
    walkContainers(root, (item) => this.contextObjects.add(item), (item) => this.protectedObjects.has(item));
  }

  private own<T>(value: T): T {
    if (isContainer(value) && !this.protectedObjects.has(value)) this.owned.add(value);
    return value;
  }

  private assertWritable(target: unknown): void {
    if (
      !isContainer(target) || this.protectedObjects.has(target) || Object.isFrozen(target) ||
      (!this.owned.has(target) && !this.contextObjects.has(target))
    ) {
      throw new Error("assignment is limited to locals, values the expression created, and the request context");
    }
  }

  async evaluate(node: Node, scope: Scope): Promise<unknown> {
    this.counter.tick();
    switch (node.kind) {
      case "num": return node.value;
      case "str": return node.value;
      case "bool": return node.value;
      case "null": return null;
      case "undef": return undefined;
      case "ident": {
        if (Object.prototype.hasOwnProperty.call(this.scope.globals, node.name)) {
          const global = this.scope.globals[node.name];
          if (typeof global === "function") throw new Error(`${node.name} is not callable without arguments here`);
          return global;
        }
        const found = scope.lookup(node.name);
        if (!found.found) throw new Error(`unknown identifier ${node.name}`);
        return found.value;
      }
      case "member": {
        const object = await this.evaluate(node.object, scope);
        return this.readMember(object, node.property);
      }
      case "index": {
        const object = await this.evaluate(node.object, scope);
        const key = await this.evaluate(node.index, scope);
        return this.readMember(object, boundedString(key));
      }
      case "call": {
        if (node.callee.kind === "member") {
          const receiver = await this.evaluate(node.callee.object, scope);
          const method = node.callee.property;
          this.assertMember(method);
          const args: unknown[] = [];
          for (const argument of node.args) args.push(await this.evaluate(argument, scope));
          return this.callReceiverMethod(receiver, method, args);
        }
        if (node.callee.kind !== "ident") throw new Error("only named helpers are callable");
        const found = scope.lookup(node.callee.name);
        const helper = found.found ? found.value : this.scope.globals[node.callee.name];
        if (typeof helper !== "function") throw new Error(`${node.callee.name} is not callable`);
        const args: unknown[] = [];
        for (const argument of node.args) args.push(await this.evaluate(argument, scope));
        const result: unknown = await helper(...args);
        // Array(n) and friends: a result is held to the same size bounds as
        // anything the expression builds itself.
        if (typeof result === "string" && result.length > MAX_STRING_LENGTH) throw tooLong();
        if (Array.isArray(result) && result.length > MAX_ARRAY_LENGTH) throw tooManyElements();
        return result;
      }
      case "unary": {
        const operand = await this.evaluate(node.operand, scope);
        if (node.op === "!") return !operand;
        const asNumber = typeof operand === "number" ? operand
          : typeof operand === "boolean" ? (operand ? 1 : 0)
          : typeof operand === "string" ? Number(operand)
          : Number.isNaN(Number(operand)) ? ((): never => { throw new Error("operand is not numeric"); })() : Number(operand);
        return node.op === "-" ? -asNumber : +asNumber;
      }
      case "binary": {
        const left = await this.evaluate(node.left, scope);
        const right = await this.evaluate(node.right, scope);
        return this.binary(node.op, left, right);
      }
      case "logical": {
        const left = await this.evaluate(node.left, scope);
        if (node.op === "&&") return left ? await this.evaluate(node.right, scope) : left;
        return left ? left : await this.evaluate(node.right, scope);
      }
      case "ternary": {
        return (await this.evaluate(node.test, scope))
          ? await this.evaluate(node.consequent, scope)
          : await this.evaluate(node.alternate, scope);
      }
      case "assign": {
        let value = await this.evaluate(node.value, scope);
        if (node.op !== "=") {
          const current = await this.evaluateRead(node.target, scope);
          value = this.binary(node.op === "+=" ? "+" : "-", current, value);
        }
        await this.evaluateWrite(node.target, value, scope);
        return value;
      }
      case "object": {
        const result: Record<string, unknown> = {};
        for (const entry of node.entries) {
          this.assertMember(entry.key);
          result[entry.key] = await this.evaluate(entry.value, scope);
        }
        return this.own(result);
      }
      case "array": {
        const result: unknown[] = [];
        for (const element of node.elements) result.push(await this.evaluate(element, scope));
        return this.own(result);
      }
      case "let": {
        scope.declare(node.name, node.value === null ? undefined : await this.evaluate(node.value, scope));
        return undefined;
      }
      case "if": {
        if (await this.evaluate(node.test, scope)) return await this.evaluate(node.consequent, scope);
        return node.alternate ? await this.evaluate(node.alternate, scope) : undefined;
      }
      case "while": {
        this.counter.tick();
        let guard = 0;
        while (await this.evaluate(node.test, scope)) {
          this.counter.tick();
          if (++guard > this.scope.stepBudget) throw new ExpressionStepLimit();
          const bodyStatements = node.body.kind === "block" ? node.body.body : [node.body];
          await this.evaluateStatements(bodyStatements, scope.child());
        }
        return undefined;
      }
      case "for": {
        this.counter.tick();
        const loopScope = scope.child();
        if (node.init) await this.evaluate(node.init, loopScope);
        let guard = 0;
        while (node.test === null || await this.evaluate(node.test, loopScope)) {
          this.counter.tick();
          if (++guard > this.scope.stepBudget) throw new ExpressionStepLimit();
          const bodyStatements = node.body.kind === "block" ? node.body.body : [node.body];
          await this.evaluateStatements(bodyStatements, loopScope.child());
          if (node.update) await this.evaluate(node.update, loopScope);
        }
        return undefined;
      }
      case "return": {
        const returnedValue = node.value === null ? undefined : await this.evaluate(node.value, scope);
        throw { __expressionReturn: true, value: returnedValue } satisfies ReturnSignal;
      }
      case "block": {
        return await this.evaluateStatements(node.body, scope.child());
      }
      case "expr": return await this.evaluate(node.expression, scope);
    }
  }

  private async evaluateStatements(statements: Node[], scope: Scope): Promise<unknown> {
    let last: unknown = undefined;
    for (const statement of statements) {
      this.counter.tick();
      last = await this.evaluate(statement, scope);
    }
    return last;
  }

  private assertMember(name: string): void {
    if (BLOCKED_MEMBERS.has(name)) throw new Error(`access to ${name} is not permitted`);
  }

  private readMember(object: unknown, property: string): unknown {
    if (object === null || object === undefined) throw new Error("cannot read properties of null");
    this.assertMember(property);
    if (!plainData(object)) throw new Error("member access is limited to plain data and helper receivers");
    if (isPlainObject(object) || Array.isArray(object)) {
      if (!Object.prototype.hasOwnProperty.call(object, property) && !(object instanceof Array && /^\d+$/.test(property))) {
        if (!(property === "length" && Array.isArray(object))) return undefined;
      }
    }
    const value = (object as Record<string, unknown>)[property];
    if (typeof value === "function") throw new Error(`${property} is not callable on plain data`);
    // Whatever hangs off the context dict is part of it (unless it is host
    // state someone stored there).
    if (isContainer(value) && this.contextObjects.has(object as object) && !this.protectedObjects.has(value)) {
      this.contextObjects.add(value);
    }
    return value;
  }

  private callReceiverMethod(receiver: unknown, method: string, args: unknown[]): unknown {
    this.assertMember(method);
    if (receiver === null || receiver === undefined) throw new Error("cannot call methods on null");
    if (["map", "filter", "find", "some", "every", "reduce"].includes(method)) {
      throw new Error(`${method} needs a function argument; use a while loop over indexes instead`);
    }
    if (!METHOD_ALLOWLIST.has(method)) {
      throw new Error(`method ${method} is not allowed`);
    }
    if (receiver === null || receiver === undefined) throw new Error("cannot call methods on null");
    const callOn = (host: object): unknown => {
      const onString = typeof host === "string";
      const parameters = args.map((parameter) => (typeof parameter === "function" ? undefined
        : typeof parameter === "object" && parameter !== null && !Array.isArray(parameter)
          ? boundedJson(parameter)
          // String methods would turn an array argument into text themselves.
          : onString && Array.isArray(parameter) ? boundedJoin(parameter) : parameter));
      this.assertGrowth(host, method, parameters);
      if (Array.isArray(host) && method === "join") {
        return boundedJoin(host, parameters[0] === undefined ? "," : boundedString(parameters[0]));
      }
      const result = (host as unknown as Record<string, (...values: unknown[]) => unknown>)[method](...parameters);
      if (typeof result === "function" || (typeof result === "object" && result !== null && !Array.isArray(result))) {
        throw new Error(`${method} returned a non-primitive value`);
      }
      if (typeof result === "string" && result.length > MAX_STRING_LENGTH) throw tooLong();
      if (Array.isArray(result)) {
        if (result.length > MAX_ARRAY_LENGTH) throw tooManyElements();
        // split/slice/concat hand back a fresh array the expression now owns.
        if (result !== host && (method === "split" || method === "slice" || method === "concat")) this.own(result);
      }
      return result;
    };
    if (typeof receiver === "string") return callOn(receiver as unknown as object);
    if (Array.isArray(receiver)) return callOn(receiver as unknown as object);
    if (typeof receiver === "object") {
      if (method === "hasOwnProperty") {
        return Object.prototype.hasOwnProperty.call(receiver, String(args[0] ?? ""));
      }
      throw new Error(`methods beyond data helpers are not allowed on plain objects`);
    }
    throw new Error("methods are allowed on strings, arrays and plain objects only");
  }

  /**
   * Refuse a call that would mutate host data or grow a value past the caps,
   * before the host method allocates anything.
   */
  private assertGrowth(host: unknown, method: string, parameters: unknown[]): void {
    if (Array.isArray(host)) {
      if (method === "push" || method === "pop" || method === "shift" || method === "unshift") this.assertWritable(host);
      const added = method === "push" || method === "unshift" ? parameters.length
        : method === "concat" ? parameters.reduce<number>((sum, item) => sum + (Array.isArray(item) ? item.length : 1), 0)
        : 0;
      if (host.length + added > MAX_ARRAY_LENGTH) throw tooManyElements();
      return;
    }
    if (typeof host !== "string") return;
    const count = Number(parameters[0]);
    if (method === "repeat" && Number.isFinite(count) && host.length * count > MAX_STRING_LENGTH) throw tooLong();
    if ((method === "padStart" || method === "padEnd") && Number.isFinite(count) && count > MAX_STRING_LENGTH) throw tooLong();
    if (method === "concat" || method === "replace") {
      let total = parameters.reduce<number>((sum, item) => sum + (typeof item === "string" ? item.length : 16), host.length);
      // Each `$&`-style pattern in a replacement can repeat the whole input.
      const replacement = method === "replace" && typeof parameters[1] === "string" ? parameters[1] : "";
      total += (replacement.split("$").length - 1) * host.length;
      if (total > MAX_STRING_LENGTH) throw tooLong();
    }
  }

  private binary(op: string, left: unknown, right: unknown): unknown {
    switch (op) {
      case "+":
        if (typeof left === "string" || typeof right === "string") {
          const leftText = left === null ? "" : boundedString(left);
          const rightText = right === null ? "" : boundedString(right);
          if (leftText.length + rightText.length > MAX_STRING_LENGTH) throw tooLong();
          return `${leftText}${rightText}`;
        }
        return this.asNumber(left) + this.asNumber(right);
      case "-": return this.asNumber(left) - this.asNumber(right);
      case "*": return this.asNumber(left) * this.asNumber(right);
      case "/": return this.asNumber(left) / this.asNumber(right);
      case "%": return this.asNumber(left) % this.asNumber(right);
      case "==": return this.looseEquals(left, right);
      case "!=": return !this.looseEquals(left, right);
      case "===": return left === right;
      case "!==": return left !== right;
      case "<":
      case "<=":
      case ">":
      case ">=":
        if (typeof left === "string" && typeof right === "string") {
          return op === "<" ? left < right : op === "<=" ? left <= right : op === ">" ? left > right : left >= right;
        }
        return op === "<" ? this.asNumber(left) < this.asNumber(right)
          : op === "<=" ? this.asNumber(left) <= this.asNumber(right)
          : op === ">" ? this.asNumber(left) > this.asNumber(right)
          : this.asNumber(left) >= this.asNumber(right);
      default: throw new Error(`unsupported operator ${op}`);
    }
  }

  /**
   * Loose equality against a primitive converts an array to text; do that
   * conversion bounded. Two objects still compare by identity.
   */
  private looseEquals(left: unknown, right: unknown): boolean {
    const objectLeft = typeof left === "object" && left !== null;
    const objectRight = typeof right === "object" && right !== null;
    if (objectLeft && objectRight) return left === right;
    const primitive = (value: unknown) => (Array.isArray(value) ? boundedJoin(value) : value);
    return primitive(left) == primitive(right); // eslint-disable-line eqeqeq
  }

  private asNumber(value: unknown): number {
    if (typeof value === "number") return value;
    if (value === null || value === undefined) return 0;
    if (typeof value === "boolean") return value ? 1 : 0;
    if (typeof value === "string") {
      const parsed = Number(value);
      if (Number.isNaN(parsed)) throw new Error(`cannot use ${JSON.stringify(value)} as a number`);
      return parsed;
    }
    throw new Error("cannot use a complex value as a number");
  }

  private async evaluateRead(target: Node, scope: Scope): Promise<unknown> {
    if (target.kind === "ident") {
      const found = scope.lookup(target.name);
      if (found.found) return found.value;
      if (Object.prototype.hasOwnProperty.call(this.scope.globals, target.name)) {
        const global = this.scope.globals[target.name];
        if (typeof global === "function") throw new Error(`${target.name} is not assignable`);
        return global;
      }
      throw new Error(`unknown identifier ${target.name}`);
    }
    if (target.kind === "member") {
      const object = await this.evaluate(target.object, scope);
      return this.readMember(object, target.property);
    }
    if (target.kind === "index") {
      const object = await this.evaluate(target.object, scope);
      const key = await this.evaluate(target.index, scope);
      return this.readMember(object, boundedString(key));
    }
    throw new Error("invalid assignment target");
  }

  private async evaluateWrite(target: Node, value: unknown, scope: Scope): Promise<void> {
    if (target.kind === "ident") {
      if (!scope.assign(target.name, value)) {
        // Helpers, namespaces and the request bindings are the host's; a
        // policy may shadow none of them by assignment.
        if (Object.prototype.hasOwnProperty.call(this.scope.globals, target.name)) {
          throw new Error(`${target.name} is read-only`);
        }
        scope.declare(target.name, value);
      }
      return;
    }
    if (target.kind === "member") {
      const object = await this.evaluate(target.object, scope);
      if (!isPlainObject(object)) throw new Error("assignment is allowed on plain objects only");
      this.assertMember(target.property);
      this.assertWritable(object);
      (object as Record<string, unknown>)[target.property] = value;
      return;
    }
    if (target.kind === "index") {
      const object = await this.evaluate(target.object, scope);
      const key = await this.evaluate(target.index, scope);
      if (Array.isArray(object)) {
        const index = Number(key);
        if (!Number.isInteger(index) || index < 0 || index >= MAX_ARRAY_LENGTH) throw new Error("invalid array index");
        this.assertWritable(object);
        object[index] = value;
        return;
      }
      if (!isPlainObject(object)) throw new Error("assignment is allowed on plain objects only");
      const property = boundedString(key);
      this.assertMember(property);
      this.assertWritable(object);
      (object as Record<string, unknown>)[property] = value;
      return;
    }
    throw new Error("invalid assignment target");
  }
}

function validateSource(source: string): void {
  if (typeof source !== "string" || source.trim().length === 0) throw new Error("expression body is required");
  if (source.length > MAX_SOURCE_LENGTH) throw new Error(`expression may not exceed ${MAX_SOURCE_LENGTH} characters`);
}

/** Parse and evaluate; returns { value, steps }. */
export async function evaluateExpression(
  source: string,
  buildGlobals: (state: HelperState) => Record<string, unknown>,
  stepBudget = DEFAULT_STEP_BUDGET,
): Promise<{ value: unknown; steps: number }> {
  validateSource(source);
  const counter = new StepCounter(stepBudget);
  const tokens = tokenize(source);
  const program = new Parser(tokens).parseProgram();
  const state: HelperState = { steps: 0 };
  const evaluator = new Evaluator({ globals: buildGlobals(state), stepBudget }, counter, state);
  const scope = new Scope(null);
  try {
    const value = await evaluator.evaluate(program, scope);
    return { value, steps: counter.used };
  } catch (error) {
    if (isReturnSignal(error)) return { value: error.value, steps: counter.used };
    throw error;
  }
}
