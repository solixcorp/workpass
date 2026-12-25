import { describe, expect, test } from "bun:test";
import { checkPublicAddress, formatIpv6 } from "../../src/network/ip-address";
import { sourcePath } from "../../src/network/ip-intel-source";

describe("which addresses leave for the outside service", () => {
  test("public addresses are kept in one spelling", () => {
    expect(checkPublicAddress("1.2.3.162")).toMatchObject({ ok: true, address: "1.2.3.162", version: 4 });
    expect(checkPublicAddress("2606:4700:4700:0:0:0:0:1111")).toMatchObject({ ok: true, address: "2606:4700:4700::1111", version: 6 });
    expect(checkPublicAddress("2606:4700:4700::1111".toUpperCase())).toMatchObject({ ok: true, address: "2606:4700:4700::1111" });
    // IPv4-mapped IPv6 is the IPv4 address it carries.
    expect(checkPublicAddress("::ffff:8.8.8.8")).toMatchObject({ ok: true, address: "8.8.8.8", version: 4 });
    expect(checkPublicAddress("::ffff:10.0.0.1")).toEqual({ ok: false, reason: "private" });
    expect(formatIpv6(0x20010db8000000000000000000000001n)).toBe("2001:db8::1");
    expect(formatIpv6(0x20010db8000100000001000000000001n)).toBe("2001:db8:1:0:1::1");
  });

  test("private, loopback, link-local, CGNAT, documentation, ULA and the rest are refused", () => {
    const refused: Array<[string, string]> = [
      ["10.1.2.3", "private"], ["172.16.0.1", "private"], ["172.31.255.255", "private"], ["192.168.1.1", "private"],
      ["127.0.0.1", "loopback"], ["::1", "loopback"], ["0.0.0.0", "unspecified"], ["::", "unspecified"],
      ["169.254.1.1", "link_local"], ["fe80::1", "link_local"], ["100.64.0.1", "shared"], ["100.127.255.254", "shared"],
      ["192.0.2.7", "documentation"], ["198.51.100.7", "documentation"], ["203.0.113.10", "documentation"], ["2001:db8::1", "documentation"],
      ["3fff::1", "documentation"], ["198.18.0.1", "benchmark"], ["224.0.0.1", "multicast"], ["ff02::1", "multicast"],
      ["240.1.1.7", "reserved"], ["255.255.255.255", "reserved"], ["fc00::1", "unique_local"], ["fd12:3456::1", "unique_local"],
      ["2002:c000:0204::1", "special"], ["2001:0:4136:e378::1", "special"], ["192.0.0.8", "special"], ["64:ff9b::808:808", "reserved"],
    ];
    for (const [address, reason] of refused) expect([address, checkPublicAddress(address)]).toEqual([address, { ok: false, reason }]);
    expect(checkPublicAddress("100.63.255.255").ok).toBe(true);
    expect(checkPublicAddress("172.32.0.1").ok).toBe(true);
  });

  test("anything that is not one plain address is invalid, and no path is built from it", () => {
    for (const raw of ["", "abc", "1.2.3", "01.2.3.4", "1.2.3.4/24", "1.2.3.4 ", "fe80::1%eth0", "8.8.8.8?x=1", "../8.8.8.8", "8.8.8.8#", "a".repeat(80), 42, null]) {
      expect(checkPublicAddress(raw).ok).toBe(false);
    }
    expect(sourcePath("lookup", "8.8.8.8")).toBe("/api/ip/lookup/8.8.8.8");
    expect(sourcePath("lookup", "10.0.0.1")).toBeNull();
    expect(sourcePath("lookup", "2606:4700:4700:0::1111")).toBeNull();
    expect(sourcePath("radar", "AS4766")).toBe("/api/ipv2/radar/4766");
    expect(sourcePath("radar", "AS4766/../x")).toBeNull();
    expect(sourcePath("ping", "1.2.3.162")).toBe("/api/ping/global?host=1.2.3.162&node=n01&node=n02&node=n03&node=n04&node=n09&node=n11&node=n13&node=n15");
  });
});
