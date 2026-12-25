/** What a phone is told when it has no install window to put up (web/src/lib/install.ts). */
import { describe, expect, test } from "bun:test";
import { thisBrowser } from "../../web/src/lib/approval-place";
import { installSteps } from "../../web/src/lib/install";

const iphone = (version: string, system = "18_7") => `Mozilla/5.0 (iPhone; CPU iPhone OS ${system} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${version} Mobile/15E148 Safari/604.1`;
const GALAXY = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36";
const CHROME = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36";
const KAKAO = "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 KAKAOTALK 10.8.5";

const steps = (userAgent: string) => installSteps(thisBrowser({ userAgent, touchPoints: 5, standalone: false }), userAgent).join(" ");

describe("installing by hand", () => {
  test("Safari's share button is where that iOS keeps it", () => {
    expect(steps(iphone("18.5"))).toContain("아래쪽의 공유 버튼");
    expect(steps(iphone("26.4"))).toContain("⋯ 버튼");
    expect(steps(iphone("27.0"))).toContain("주소창 왼쪽의 메뉴 버튼");
  });

  test("each Android browser by its own menu", () => {
    expect(steps(GALAXY)).toContain("현재 페이지 추가");
    expect(steps(CHROME)).toContain("앱 설치");
  });

  test("an app's own browser is left first", () => {
    expect(steps(KAKAO)).toBe("카카오톡 안에서는 설치할 수 없어요. Chrome에서 WorkPass를 여세요.");
  });
});
