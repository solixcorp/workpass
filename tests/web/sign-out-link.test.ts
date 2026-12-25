import { afterEach, describe, expect, test } from "bun:test";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import { readShortCode, shortCodeKind } from "../../web/src/lib/short-code";
import { answeredState, canRetry, refusedState, sendShortSignOut, sendSignOutLink, shortCodeAtStart, signOutToken, takeShortCode } from "../../web/src/lib/sign-out-link";

const token = "Ab3-_fGh1jKlMn0pQrStUv";
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("the token in the address", () => {
  test("is read whole", () => {
    expect(signOutToken(`#${token}`)).toBe(token);
  });

  test("what a mail or message app adds behind it is left out", () => {
    expect([".", ")", "%20", "&utm_source=mail"].map((extra) => signOutToken(`#${token}${extra}`))).toEqual([token, token, token, token]);
  });

  test("a missing, cut or longer one is no token", () => {
    expect(["", "#", `#${token.slice(1)}`, `#${token}x`, `#token=${token}`, token].map(signOutToken)).toEqual([null, null, null, null, null, null]);
  });
});

describe("what the answer means", () => {
  test("only the server's own yes is a sign-out", () => {
    expect(answeredState({ ok: true, again: false })).toBe("done");
    expect(answeredState({ ok: true, again: true })).toBe("again");
    expect([null, "<!doctype html>", {}, { ok: true }, { ok: false, again: false }].map(answeredState)).toEqual(Array(5).fill("unavailable"));
  });

  test("refusals", () => {
    const refused = (status: number, body: unknown) => refusedState(new ApiError(status, "", body));
    expect(refused(404, { code: "invalid_link" })).toBe("invalid");
    expect(refused(429, { code: "rate_limited" })).toBe("rate_limited");
    expect(refused(503, { code: "unavailable" })).toBe("unavailable");
    // The address is not there (an older Worker), or something in between answered.
    expect([refused(404, "Not Found"), refused(502, null), refused(403, { error: "Forbidden" })]).toEqual(["unavailable", "unavailable", "unavailable"]);
    expect(refusedState(new NetworkError(new Error("gone")))).toBe("offline");
    expect(refusedState(new DOMException("", "AbortError"))).toBe("offline");
  });

  test("only what the same link can still do is tried again", () => {
    expect((["done", "again", "invalid", "rate_limited", "unavailable", "offline"] as const).filter(canRetry)).toEqual(["rate_limited", "unavailable", "offline"]);
  });
});

test("one request, with the token in its body only", async () => {
  const calls: Array<[string, RequestInit]> = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push([url, init]);
    return Response.json({ ok: true, again: false });
  }) as unknown as typeof fetch;
  expect(await sendSignOutLink(token)).toBe("done");
  expect(calls.map(([url, init]) => [url, init.method, init.body])).toEqual([["/api/sign-out-link", "POST", JSON.stringify({ token })]]);
});

describe("the text message's short link", () => {
  const take = (pathname: string) => {
    const replaced: Array<[unknown, string, string | URL | null | undefined]> = [];
    const history = { state: { kept: 1 }, replaceState: (state: unknown, unused: string, url?: string | URL | null) => { replaced.push([state, unused, url]); } };
    return { taken: takeShortCode({ pathname }, history), replaced };
  };

  test("the code leaves the address before anything reads it, and the history keeps its state", () => {
    const { taken, replaced } = take("/t/K7MX4PQA");
    expect(taken).toEqual({ code: "K7MX4PQA" });
    expect(replaced).toEqual([[{ kept: 1 }, "", "/t"]]);
  });

  test("what a message app adds behind it is left out; small letters are the same code", () => {
    expect(["/t/K7MX4PQA.", "/t/K7MX4PQA)", "/t/K7MX4PQA/", "/t/k7mx4pqa"].map((path) => take(path).taken?.code)).toEqual(Array(4).fill("K7MX4PQA"));
  });

  test("anything else under /t/ is no code but still leaves the address; other pages are left alone", () => {
    for (const path of ["/t/", "/t/K7MX4PQ", "/t/K7MX4PQAB", "/t/K7MX4PQ0", "/t/%20K7MX4PQA"]) {
      const { taken, replaced } = take(path);
      expect(taken, path).toEqual({ code: null });
      expect(replaced, path).toHaveLength(1);
    }
    for (const path of ["/t", "/sign-out", "/tt/K7MX4PQA", "/"]) {
      const { taken, replaced } = take(path);
      expect(taken).toBeNull();
      expect(replaced).toEqual([]);
    }
    // Outside a browser nothing is taken.
    expect(shortCodeAtStart).toBeNull();
  });

  test("the kind is read from the code itself, for any code", () => {
    expect(readShortCode("k7mx4pqa")).toBe("K7MX4PQA");
    expect(readShortCode("K7MX4PQO")).toBeNull();
    // A and B are neighbours in the alphabet: even and odd.
    expect(shortCodeKind("2222222A")).toBe("sign_out");
    expect(shortCodeKind("2222222B")).toBe("password");
  });

  test("one request, with the code in its body only", async () => {
    const calls: Array<[string, RequestInit]> = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push([url, init]);
      return Response.json({ ok: true, again: true });
    }) as unknown as typeof fetch;
    expect(await sendShortSignOut("K7MX4PQA")).toBe("again");
    expect(calls.map(([url, init]) => [url, init.method, init.body])).toEqual([["/api/sign-out-link", "POST", JSON.stringify({ code: "K7MX4PQA" })]]);
  });
});
