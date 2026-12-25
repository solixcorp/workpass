import { describe, expect, test } from "bun:test";
import {
  firstAnswer, HEAT_MODE, listsSentence, looksPublic, reasonText, shortSummary, tri, typeLabel, trustTone, verdictText, verdictTone, withYeyo,
} from "../../web/src/features/network/labels";
import type { AddressSnapshot } from "../../web/src/features/network/types";

const home: AddressSnapshot = {
  type: "residential", provider: "KT", asn: 4766, asOrganization: "Korea Telecom", countryCode: "KR", region: "Gyeonggi-do", city: "Yongin",
  flags: { vpn: false, proxy: false, tor: false, datacenter: false, abuser: false, mobile: false }, trustScore: 100,
};

describe("how the IP information reads", () => {
  test("the first answer and the sign-in row say it in one line", () => {
    expect(firstAnswer(home)).toBe("대한민국 KT 가정용 인터넷이에요. VPN이나 프록시 흔적이 없어요.");
    expect(shortSummary(home)).toBe("가정용 · KT");
    const vpn = { ...home, type: "datacenter" as const, provider: "Amazon", countryCode: "US", flags: { ...home.flags, vpn: true, datacenter: true } };
    expect(firstAnswer(vpn, 2)).toBe("미국 Amazon 데이터센터예요. VPN으로 보여요. 차단 목록 2곳에 올라 있어요.");
    expect(shortSummary(vpn)).toBe("VPN 의심 · 데이터센터 · Amazon");
    expect(firstAnswer({ ...home, flags: { ...home.flags, vpn: null } })).toContain("확인하지 못했어요");
    expect(tri(true)).toBe("예");
    expect(tri(false)).toBe("아니요");
    expect(tri(null)).toBe("확인 못 함");
    expect(withYeyo("공용 서비스")).toBe("공용 서비스예요");
  });

  test("Spamhaus PBL reads as normal for a home address, a list that did not answer is never clean", () => {
    expect(reasonText("spamhaus_pbl", "127.0.0.11")).toContain("위험 신호가 아니에요");
    expect(reasonText("spamhaus_sbl", "127.0.0.2")).toContain("스팸 발송지");
    expect(reasonText("dronebl_19", "127.0.0.19")).toBe("악용된 VPN 서비스로 올라 있어요");
    expect(reasonText("unknown", "127.0.0.99")).toBe("목록에 올라 있어요 (코드 127.0.0.99)");
    const sentence = listsSentence({ clear: 9, listed: 0, policy: 1, good: 0, mixed: 0, unchecked: 2 });
    expect(sentence).toBe("확인한 10곳 중 위험 목록에 올린 곳은 없어요. 가정용 주소 정책 목록(PBL)에 있는데, 가정용 인터넷이면 보통 그래요. 2곳은 답이 없어 확인하지 못했어요.");
    expect(listsSentence({ clear: 0, listed: 0, policy: 0, good: 0, mixed: 0, unchecked: 12 })).toBe("12곳은 답이 없어 확인하지 못했어요.");
  });

  test("scores and verdicts have a colour, enums are Korean and unknown ones are left out", () => {
    expect([100, 63, 49, 24].map(trustTone)).toEqual(["ok", "ok", "warn", "danger"]);
    expect(["Clean residential", "Hosting", "VPN", "公共 DNS 任播", null].map(verdictTone)).toEqual(["ok", "warn", "danger", "plain", "plain"]);
    expect(HEAT_MODE["冷门"]!.label).toBe("조용함");
    for (const mode of ["热门", "活跃", "正常"]) expect(HEAT_MODE[mode]).toBeDefined();
    expect(HEAT_MODE["未知"]).toBeUndefined();
    expect(typeLabel("residential")).toBe("가정용 인터넷");
    expect(typeLabel("satellite")).toBeNull();
    expect(verdictText("Clean residential")).toBe("깨끗한 가정용");
    expect(verdictText("Something else")).toBeNull();
  });

  test("only public-looking addresses become buttons", () => {
    for (const ip of ["1.2.3.162", "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"]) expect([ip, looksPublic(ip)]).toEqual([ip, true]);
    for (const ip of ["127.0.0.1", "10.1.1.1", "192.168.0.1", "100.64.1.1", "169.254.0.1", "203.0.113.5", "fe80::1", "fd00::1", "::1", "2001:db8::1", "nope"]) {
      expect([ip, looksPublic(ip)]).toEqual([ip, false]);
    }
  });
});
