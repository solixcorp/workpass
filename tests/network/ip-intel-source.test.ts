import { afterEach, describe, expect, test } from "bun:test";
import {
  askSource, parseAsnCompanies, parseBgp, parseDnsbl, parseHeat, parseLookup, parsePing, parseRadar, SOURCE_MAX_BYTES, SOURCE_ORIGIN,
} from "../../src/network/ip-intel-source";

const fixture = async (name: string) => JSON.parse(await Bun.file(new URL(`../fixtures/ip-net-coffee/${name}.json`, import.meta.url)).text());
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

describe("reading the answers of ip.net.coffee", () => {
  test("the home address lookup is read field by field and other people's addresses are not kept", async () => {
    const raw = await fixture("lookup-1.2.3.162");
    expect(raw.dc_neighbors.length).toBeGreaterThan(0);
    const lookup = parseLookup(raw, "1.2.3.162")!;
    expect(lookup).toMatchObject({
      ip: "1.2.3.162", cidr: "1.2.3.0/24", companyType: "isp", companyName: "KT", asn: 4766, asOrganization: "Korea Telecom", countryCode: "KR",
      city: "Yongin", trustScore: 100, rpki: "notfound", range: { first: "1.2.3.0", last: "1.2.3.255", prefix: 24 },
      flags: { vpn: false, proxy: false, tor: false, datacenter: false, residential: true, abuser: false },
      abuser: { score: 0, level: "low", threats: [] }, aiVerdict: { label: "Clean residential", confidence: 95 },
    });
    expect(lookup.geo.map((entry) => entry.city)).toEqual(["Yongin", "Suwon-si", "Suwon-si (Yeongtong-gu)", "Suwon-si"]);
    const stored = JSON.stringify(lookup);
    for (const absent of ["dc_neighbors", "192.0.2.44", "neighbour.example", "related", "reasoning", "High trust score"]) expect(stored).not.toContain(absent);
  });

  test("a datacenter and an IPv6 public resolver read as such", async () => {
    const google = parseLookup(await fixture("lookup-8.8.8.8"), "8.8.8.8")!;
    expect(google).toMatchObject({ companyType: "hosting", asn: 15169, rdns: "dns.google", flags: { datacenter: true, publicService: true }, publicService: { service: "Google Public DNS", type: "anycast_dns" } });
    const v6 = parseLookup(await fixture("lookup-2606_4700_4700__1111"), "2606:4700:4700::1111")!;
    expect(v6).toMatchObject({ asn: 13335, rpki: "valid", range: { prefix: 48 } });
    expect(parseDnsbl(await fixture("dnsbl-2606_4700_4700__1111"), "2606:4700:4700::1111")).toEqual({ supported: false });
    expect(parseHeat(await fixture("heat-2606_4700_4700__1111"))).toEqual({ supported: false });
  });

  test("untrusted text is cut, cleaned and never taken for another address", async () => {
    const raw = await fixture("lookup-1.2.3.162");
    expect(parseLookup({ ...raw, ip: "1.2.3.163" }, "1.2.3.162")).toBeNull();
    const evil = parseLookup({ ...raw, company_name: `KT\u202e\u0000<script>alert(1)</script>${"x".repeat(500)}`, rdns: "evil host<>", trust_score: 1000, asn: "AS1; DROP", company_type: "IS P!" }, "1.2.3.162")!;
    expect(evil.companyName!.length).toBeLessThanOrEqual(80);
    expect(evil.companyName).not.toMatch(/[\u0000\u202e]/);
    expect(evil.rdns).toBeNull();
    expect(evil.trustScore).toBeNull();
    expect(evil.asn).toBeNull();
    expect(evil.companyType).toBeNull();
  });

  test("the network-wide and heavier answers", async () => {
    expect(parseRadar(await fixture("radar-AS4766"), "AS4766")).toEqual({ asn: 4766, available: true, human: 75.35, bot: 24.65, days: 28 });
    expect(parseRadar(await fixture("radar-AS4766"), "AS15169")).toBeNull();
    expect(parseRadar(await fixture("radar-AS15169"), "AS15169")).toEqual({ asn: 15169, available: false });
    const heat = parseHeat(await fixture("heat-1.2.3.162"));
    expect(heat).toMatchObject({ supported: true, mode: "冷门", index: 8, change: 3, peak: { day: "2026-12-12", value: 15 } });
    expect(heat?.supported && heat.days.length).toBe(14);
    const bgp = parseBgp(await fixture("bgp-1.2.3.162"))!;
    expect(bgp).toMatchObject({ prefix: "1.0.0.0/13", paths: 357, origins: [{ asn: 4766, name: "Korea Telecom", share: 100 }] });
    expect(bgp.upstreams[0]).toMatchObject({ asn: 6939, share: 40.1, tier1: false });
    expect(bgp.second[0]).toMatchObject({ asn: 24482, via: 2914 });
    expect(JSON.stringify(bgp)).not.toContain("snapshots");
    const dnsbl = parseDnsbl(await fixture("dnsbl-1.2.3.162"), "1.2.3.162");
    expect(dnsbl?.supported && dnsbl.results.length).toBe(12);
    const companies = parseAsnCompanies(await fixture("asncos-AS4766"), "AS4766");
    expect(companies !== "pending" && companies?.companies[0]).toEqual({ name: "Korea Telecom", type: "isp", count: 3153 });
    expect(parseAsnCompanies({ pending: true }, "AS4766")).toBe("pending");
    expect(parsePing(await fixture("ping-1.2.3.162"))).toEqual({ results: { n01: 32, n02: 64, n03: 37, n04: 84, n09: 138, n11: 135, n13: 265, n15: 238 }, pending: [] });
    expect(parsePing({ results: { n01: -1, n99: 5, n02: "7" }, pending: ["n03", "x"] })?.results.n01).toBeNull();
  });
});

describe("one request to the service", () => {
  test("goes to the fixed host with the parsed address only, a generic User-Agent, no redirects and a timeout", async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      seen.push({ url: String(url), init });
      return new Response(await Bun.file(new URL("../fixtures/ip-net-coffee/lookup-1.2.3.162.json", import.meta.url)).text(), { status: 200 });
    }) as typeof fetch;
    const answer = await askSource("lookup", "1.2.3.162");
    expect(answer.ok).toBe(true);
    expect(seen).toHaveLength(1);
    expect(seen[0]!.url).toBe(`${SOURCE_ORIGIN}/api/ip/lookup/1.2.3.162`);
    expect(seen[0]!.init.redirect).toBe("manual");
    expect(seen[0]!.init.signal).toBeInstanceOf(AbortSignal);
    expect(seen[0]!.init.headers).toEqual({ "User-Agent": "Mozilla/5.0", Accept: "application/json" });
    expect(seen[0]!.init.credentials).toBeUndefined();
    expect(await askSource("lookup", "10.0.0.1")).toEqual({ ok: false, failure: "invalid" });
    expect(seen).toHaveLength(1);
  });

  test("redirects, refusals, server errors, a slow or oversized answer and garbage are failures of a kind", async () => {
    const answer = (response: Response | Error) => {
      globalThis.fetch = (async () => { if (response instanceof Error) throw response; return response; }) as unknown as typeof fetch;
      return askSource("lookup", "8.8.8.8");
    };
    expect(await answer(new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }))).toEqual({ ok: false, failure: "redirect" });
    expect(await answer(new Response("slow down", { status: 429, headers: { "retry-after": "120" } }))).toEqual({ ok: false, failure: "rate_limited", retryAfter: 120 });
    expect(await answer(new Response("oops", { status: 503 }))).toMatchObject({ ok: false, failure: "server_error" });
    expect(await answer(new Response("no", { status: 404 }))).toEqual({ ok: false, failure: "refused" });
    expect(await answer(new Response("x".repeat(SOURCE_MAX_BYTES + 10), { status: 200 }))).toEqual({ ok: false, failure: "too_large" });
    expect(await answer(new Response("{not json", { status: 200 }))).toEqual({ ok: false, failure: "invalid" });
    expect(await answer(new Response(JSON.stringify({ ip: "1.1.1.1" }), { status: 200 }))).toEqual({ ok: false, failure: "invalid" });
    expect(await answer(Object.assign(new Error("timed out"), { name: "TimeoutError" }))).toEqual({ ok: false, failure: "timeout" });
    expect(await answer(new TypeError("network down"))).toEqual({ ok: false, failure: "network" });
  });
});
