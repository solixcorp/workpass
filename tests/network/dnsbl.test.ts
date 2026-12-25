import { describe, expect, test } from "bun:test";
import { judgeList, judgeLists } from "../../src/network/dnsbl";
import { parseDnsbl, type DnsblEntry } from "../../src/network/ip-intel-source";

const entry = (zone: string, status: string, codes: string[] = [], listed = codes.length > 0): DnsblEntry =>
  ({ engine: zone, zone, category: "Spam", listed, codes, status, ms: 10 });

describe("what a blocklist answer means", () => {
  test("the owner's home address: Spamhaus PBL is a policy list, two lists could not be checked, nothing is a danger", async () => {
    const raw = JSON.parse(await Bun.file(new URL("../fixtures/ip-net-coffee/dnsbl-1.2.3.162.json", import.meta.url)).text());
    const parsed = parseDnsbl(raw, "1.2.3.162");
    if (!parsed?.supported) throw new Error("expected lists");
    const { lists, counts } = judgeLists(parsed.results);
    expect(counts).toEqual({ clear: 9, listed: 0, policy: 1, good: 0, mixed: 0, unchecked: 2 });
    expect(lists.find((list) => list.zone === "zen.spamhaus.org")).toMatchObject({ state: "policy", reasons: [{ key: "spamhaus_pbl", code: "127.0.0.11" }] });
    // SERVFAIL (rcode2) is "could not check", never "not listed".
    expect(lists.filter((list) => list.state === "unchecked").map((list) => list.zone).sort()).toEqual(["bl.spamcop.net", "db.wpbl.info"]);
  });

  test("every Spamhaus code by its meaning, and its error codes as a refused query", () => {
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.2"])).state).toBe("listed");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.3"])).reasons).toEqual([{ key: "spamhaus_css", code: "127.0.0.3" }]);
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.4"])).reasons[0]!.key).toBe("spamhaus_xbl");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.9", "127.0.0.2"])).state).toBe("listed");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.30"])).reasons[0]!.key).toBe("spamhaus_bcl");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.10", "127.0.0.11"])).state).toBe("policy");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.0.0.2", "127.0.0.11"])).state).toBe("listed");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.255.255.254"]))).toMatchObject({ state: "unchecked", reasons: [{ key: "spamhaus_public_resolver" }] });
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.255.255.255"])).reasons[0]!.key).toBe("spamhaus_too_many");
    expect(judgeList(entry("zen.spamhaus.org", "ok", ["127.255.255.252"])).reasons[0]!.key).toBe("spamhaus_typo");
  });

  test("other lists: listings, good reputation, could-not-check and answers that are no answer", () => {
    expect(judgeList(entry("bl.spamcop.net", "nxdomain")).state).toBe("clear");
    for (const status of ["rcode2", "rcode5", "timeout", "error", "servfail"]) expect(judgeList(entry("bl.spamcop.net", status)).state).toBe("unchecked");
    expect(judgeList(entry("bl.spamcop.net", "ok", ["127.0.0.2"]))).toMatchObject({ state: "listed", reasons: [{ key: "listed" }] });
    expect(judgeList(entry("hostkarma.junkemailfilter.com", "ok", ["127.0.0.1"])).state).toBe("good");
    expect(judgeList(entry("hostkarma.junkemailfilter.com", "ok", ["127.0.0.5", "127.0.1.1"])).state).toBe("good");
    expect(judgeList(entry("hostkarma.junkemailfilter.com", "ok", ["127.0.0.3"])).state).toBe("mixed");
    expect(judgeList(entry("hostkarma.junkemailfilter.com", "ok", ["127.0.0.4"])).state).toBe("listed");
    expect(judgeList(entry("dnsbl.dronebl.org", "ok", ["127.0.0.19"])).reasons).toEqual([{ key: "dronebl_19", code: "127.0.0.19" }]);
    expect(judgeList(entry("db.wpbl.info", "ok", ["10.0.0.1"])).state).toBe("unchecked");
    expect(judgeList(entry("ix.manitu.net", "ok", ["127.0.0.7"])).reasons[0]!.key).toBe("unknown");
  });
});
