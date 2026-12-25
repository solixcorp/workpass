import { describe, expect, test } from "bun:test";
import { daySection, endsInConsonant, groupNotices, noticeTime, noticeWords, pageDays, panelSections, withParticle } from "../../web/src/features/notifications/notice";

let count = 0;
const notice = (kind: string, title: string, body: string, at: Date, read = false) => ({
  id: `n${++count}`, kind, title, body, link: "/", createdAt: at.toISOString(), readAt: read ? at.toISOString() : null,
});
// Local times, so the tests say the same in every time zone. A Wednesday.
const at = (day: number, hour = 12, minute = 0, second = 0) => new Date(2026, 11, day, hour, minute, second);
const now = at(23, 23, 24).getTime();
const newApp = (name: string, when: Date, read = false) => notice("app_assigned", "새 앱을 사용할 수 있습니다", `${name}을(를) 이제 열 수 있습니다.`, when, read);
const blocked = (when: Date, read = false) => notice("security_location", "허용되지 않은 위치에서 로그인이 시도되었습니다", "로그인 활동을 확인하세요.", when, read);
const said = (kind: string, title: string, body: string) => {
  const { title: sentence, detail } = noticeWords({ kind, title, body });
  return [sentence, detail];
};

describe("particles", () => {
  test("Hangul follows the final consonant", () => {
    expect(["채널웍스", "시프티", "잔디", "사내 위키", "메일", "인사"].map((word) => withParticle(word, "을"))).toEqual(["채널웍스를", "시프티를", "잔디를", "사내 위키를", "메일을", "인사를"]);
    expect(withParticle("급여명세", "이")).toBe("급여명세가");
    expect(withParticle("결재함", "이")).toBe("결재함이");
  });

  test("Latin names follow how they are read in Korean", () => {
    const closed = ["Vercel", "v0 by Vercel", "Gmail", "Zoom", "Notion", "Google", "Chrome", "Slack", "HubSpot", "Outlook", "Notebook", "GitLab", "Datadog", "Docusign", "WhatsApp", "Basic", "HR"];
    const open = ["Stripe", "Zendesk", "GitHub", "Jira", "Figma", "Google Drive", "Google Calendar", "Microsoft Teams", "Confluence", "Salesforce", "SAP Concur", "SAP", "AWS", "Workday", "flex", "Miro", "Linear", "PagerDuty", "Grafana", "Meet", "Dropbox"];
    expect(closed.filter((name) => !endsInConsonant(name))).toEqual([]);
    expect(open.filter(endsInConsonant)).toEqual([]);
  });

  test("digits are read out, closing marks are passed over, odd names do not break it", () => {
    expect(["Office 365", "Web3", "Studio 1", "Figma (개발)", "Notion!"].map((word) => withParticle(word, "을"))).toEqual(["Office 365를", "Web3을", "Studio 1을", "Figma (개발)을", "Notion!을"]);
    expect(["", "!!", "日本"].map(endsInConsonant)).toEqual([false, false, false]);
  });
});

describe("notice words", () => {
  test("the server's app notices name the app first", () => {
    expect(noticeWords(newApp("Stripe", at(23)))).toEqual({ title: "Stripe를 쓸 수 있어요", detail: null, mark: "app", app: "Stripe", attention: false });
    expect(said("app_assigned", "새 앱이 할당되었습니다", "Slack을(를) 이제 열 수 있습니다.")).toEqual(["Slack을 쓸 수 있어요", null]);
  });

  test("requests say which app, who asks and the reviewer's note", () => {
    expect(said("access_request", "새 접근 요청", "GitHub 접근을 요청했습니다.")).toEqual(["GitHub 접근 요청이 왔어요", null]);
    expect(said("access_request", "접근 요청이 승인되었습니다", "GitHub · 금요일까지 · 연장 가능")).toEqual(["GitHub 접근 요청이 승인됐어요", "금요일까지 · 연장 가능"]);
    expect(said("access_request", "접근 요청이 거절되었습니다", "Jira")).toEqual(["Jira 접근 요청이 거절됐어요", null]);
    expect(said("access_request", "접근 권한이 회수되었습니다", "Jira")).toEqual(["Jira 접근 권한이 회수됐어요", null]);
    expect(said("app_request", "앱 접근 요청: Figma", "김서윤(a@example.com): 검토에\n필요해요")).toEqual(["김서윤님이 Figma를 요청했어요", "검토에\n필요해요"]);
    expect(said("app_request", "앱 접근 요청", "김서윤(a@example.com): 디자인 도구")).toEqual(["김서윤님이 앱을 요청했어요", "디자인 도구"]);
  });

  test("security notices are in the screen's words, and those that may be someone else ask for attention", () => {
    expect(noticeWords(blocked(at(23)))).toMatchObject({ title: "허용되지 않은 위치에서 로그인을 시도했어요", attention: true });
    expect(noticeWords({ kind: "security_password", title: "비밀번호가 변경되었습니다", body: "" }).attention).toBe(true);
    expect(noticeWords({ kind: "security_mfa", title: "2차 인증 수단이 등록되었습니다", body: "" }).attention).toBe(false);
    expect(said("security_new_device", "새 기기에서 로그인했습니다", "Mac OS X Chrome · KR")).toEqual(["새 기기에서 로그인했어요", "macOS Chrome · 대한민국"]);
    expect(said("security_new_device", "새 기기에서 로그인했습니다", "Windows Edge · 위치 알 수 없음")).toEqual(["새 기기에서 로그인했어요", "Windows Edge"]);
    expect(said("risky_login_blocked", "위험한 네트워크의 로그인 시도를 차단했습니다", "Frankfurt, Germany · 203.0.113.7 · MacOS, Chrome에서 위험 네트워크 로그인을 차단했습니다.")).toEqual(["위험한 네트워크에서 온 로그인을 막았어요", "Frankfurt, Germany · macOS Chrome"]);
    expect(said("suspicious_report", "의심스러운 활동 신고", "박지민(b@example.com)님이 로그인을 의심스럽다고 신고했습니다.")).toEqual(["박지민님이 의심스러운 로그인을 신고했어요", null]);
  });

  test("an app that waits for its number is named, asks for attention and stands for itself", () => {
    const asked = () => notice("sign_in_request", "매장 단말기 로그인 승인 요청", "승인 기기에서 앱 화면에 보이는 숫자를 누르면 승인돼요.", at(23));
    expect(noticeWords(asked())).toEqual({ title: "매장 단말기가 로그인 승인을 요청했어요", detail: "5분 안에 승인 기기에서 앱 화면과 같은 숫자를 누르세요. 내가 시작하지 않았다면 거절하세요.", mark: "request", app: "매장 단말기", attention: true });
    expect(groupNotices([asked(), asked()]).map(({ notices }) => notices.length)).toEqual([1, 1]);
    expect(noticeWords({ kind: "sign_in_request", title: "새 제목", body: "새 양식" })).toEqual({ title: "새 제목", detail: "새 양식", mark: "request", app: null, attention: true });
  });

  test("a trusted device that was added reads like its neighbours", () => {
    expect(noticeWords({ kind: "security_account", title: "신뢰 기기가 등록되었습니다", body: "보안 설정에서 계정 상태를 확인하세요." })).toEqual({ title: "신뢰하는 기기가 추가됐어요", detail: "직접 추가한 게 아니라면 관리자에게 알려 주세요.", mark: "device", app: null, attention: false });
  });

  test("risky sign-ins: the server's title as it is, then the place and the device", () => {
    const from = "Seoul, Korea · 203.0.113.24 (AS4766, Korea Telecom) · 등록되지 않은 기기 · Windows Chrome에서";
    const detail = "Seoul, Korea · 등록되지 않은 기기 · Windows Chrome";
    const causes = [["봇 의심", "봇으로 의심되는 로그인을 막았어요", "봇으로 의심되는 로그인 시도가 있어요", "봇으로 의심되는 로그인이 성공했어요"], ["위험 네트워크", "위험한 네트워크의 로그인을 막았어요", "위험한 네트워크에서 내 계정에 로그인을 시도했어요", "위험한 네트워크에서 내 계정에 로그인했어요"], ["먼 위치", "너무 먼 곳의 로그인을 막았어요", "너무 먼 곳에서 내 계정에 로그인을 시도했어요", "너무 먼 곳에서 내 계정에 로그인했어요"], ["서버 네트워크", "서버용 네트워크의 로그인을 막았어요", "서버용 네트워크에서 내 계정에 로그인을 시도했어요", "서버용 네트워크에서 내 계정에 로그인했어요"]];
    for (const [cause, stopped, waiting, succeeded] of causes) {
      expect(noticeWords({ kind: "risky_login_blocked", title: stopped!, body: `${from} ${cause} 로그인을 막았어요.` })).toEqual({ title: stopped!, detail, mark: "warning", app: null, attention: true });
      expect(noticeWords({ kind: "risky_login_blocked", title: waiting!, body: `${from} ${cause} 로그인을 감지했어요.` })).toEqual({ title: waiting!, detail, mark: "warning", app: null, attention: true });
      expect(noticeWords({ kind: "risky_login_succeeded", title: succeeded!, body: `${from} ${cause} 로그인이 성공했어요.` })).toEqual({ title: succeeded!, detail, mark: "warning", app: null, attention: true });
    }
  });

  test("the place and the device of a risky sign-in are found whatever stands around them", () => {
    const detail = (body: string) => noticeWords({ kind: "risky_login_succeeded", title: "너무 먼 곳에서 내 계정에 로그인했어요", body }).detail;
    expect(detail("Seoul, Korea · 2001:db8::1 · 등록된 기기 · 서윤의 맥북에서 먼 위치 로그인이 성공했어요.")).toBe("Seoul, Korea · 등록된 기기 · 서윤의 맥북");
    expect(detail("알 수 없음 · 알 수 없음 · MacOS, Chrome에서 먼 위치 로그인이 성공했어요.")).toBe("macOS Chrome");
    expect(detail("알 수 없음 · 203.0.113.24 · 등록되지 않은 기기 · 알 수 없음에서 먼 위치 로그인이 성공했어요.")).toBe("등록되지 않은 기기");
    expect(detail("Paris, France · 203.0.113.24 (AS64500, Example (EU) Ltd.) · 등록된 기기 · 회사에서 쓰는, 큰 맥북에서 먼 위치 로그인이 성공했어요.")).toBe("Paris, France · 등록된 기기 · 회사에서 쓰는, 큰 맥북");
  });

  test("risky sign-ins stored before, and titles added later, are warnings too", () => {
    const old = "KR · 203.0.113.7 · Windows, Edge에서 봇 의심 로그인을 감지했습니다.";
    expect(noticeWords({ kind: "risky_login_blocked", title: "봇으로 의심되는 로그인 시도를 감지했습니다", body: old })).toEqual({ title: "봇으로 보이는 로그인이 있었어요", detail: "KR · Windows Edge", mark: "warning", app: null, attention: true });
    for (const kind of ["risky_login_blocked", "risky_login_succeeded"]) {
      expect(noticeWords({ kind, title: "새로운 이유의 로그인이 있었어요", body: "Seoul, Korea · 203.0.113.7 · Windows, Edge에서 새 이유 로그인을 확인했어요." })).toEqual({ title: "새로운 이유의 로그인이 있었어요", detail: "Seoul, Korea · Windows Edge", mark: "warning", app: null, attention: true });
      expect(noticeWords({ kind, title: "새 제목", body: "새 양식" })).toMatchObject({ title: "새 제목", detail: "새 양식", mark: "warning", attention: true });
      expect(noticeWords({ kind, title: "새 제목", body: "새 제목" }).detail).toBeNull();
    }
  });

  test("a text it does not know stays as the server wrote it", () => {
    expect(said("backup_done", "백업이 끝났습니다", "보관했습니다.")).toEqual(["백업이 끝났습니다", "보관했습니다."]);
    expect(said("app_assigned", "앱 안내", "새 양식입니다.")).toEqual(["앱 안내", "새 양식입니다."]);
    expect(said("app_request", "앱 접근 요청: Figma", "새 양식")).toEqual(["앱 접근 요청: Figma", "새 양식"]);
  });
});

describe("notice time", () => {
  test("is short, and shorter under a day's heading", () => {
    const time = (when: Date, underHeading = false) => noticeTime(when.toISOString(), now, underHeading);
    expect(time(at(23, 23, 23, 30))).toBe("방금");
    expect(time(at(23, 23, 40))).toBe("방금"); // the server's clock runs ahead
    expect(time(at(23, 23, 12))).toBe("12분 전");
    expect(time(at(23, 15, 20))).toBe("오후 3:20");
    expect(time(at(22, 15, 20))).toBe("어제 오후 3:20");
    expect(time(at(22, 15, 20), true)).toBe("오후 3:20");
    expect(time(at(21, 9))).toBe("월요일");
    expect(time(at(3, 9))).toBe("12월 3일");
    expect(time(new Date(2025, 10, 30))).toBe("2025. 11. 30.");
    expect(noticeTime("nonsense", now)).toBe("");
  });

  test("days are calendar days and the week starts on Monday", () => {
    expect([at(23, 0, 0), at(22, 23, 59), at(21, 0, 0), at(20, 23, 59)].map((when) => daySection(when.toISOString(), now))).toEqual(["today", "yesterday", "week", "earlier"]);
    // On a Monday, Sunday is yesterday and not this week's.
    expect([at(20), at(19)].map((when) => daySection(when.toISOString(), at(21).getTime()))).toEqual(["yesterday", "earlier"]);
  });
});

describe("grouping", () => {
  test("apps handed out together are one entry, each app once, with every notice in it", () => {
    const many = ["Stripe", "채널웍스", "Zendesk", "HubSpot", "Stripe"].map((name, index) => newApp(name, at(23, 23, 12, 40 - index), index === 1));
    const [entry, ...others] = groupNotices(many);
    expect(others).toEqual([]);
    expect(entry).toMatchObject({ title: "앱 4개를 새로 쓸 수 있어요", apps: ["Stripe", "채널웍스", "Zendesk", "HubSpot"], createdAt: many[0]!.createdAt, id: many[4]!.id });
    expect(entry!.unread).toEqual([many[0]!, many[2]!, many[3]!, many[4]!].map(({ id }) => id));
  });

  test("two apps are named one by one, one app twice is one", () => {
    expect(groupNotices([newApp("Slack", at(23, 10, 2)), newApp("Stripe", at(23, 10, 1)), newApp("Slack", at(23, 10))]).map(({ title, notices }) => [title, notices.length])).toEqual([["Slack을 쓸 수 있어요", 2], ["Stripe를 쓸 수 있어요", 1]]);
    expect(groupNotices([newApp("Slack", at(23, 10, 1)), newApp("Slack", at(23, 10))]).map(({ title, apps, unread }) => [title, apps, unread.length])).toEqual([["Slack을 쓸 수 있어요", null, 2]]);
  });

  test("another day or a long gap starts a new entry; other notices in between do not", () => {
    const three = (hour: number, minute = 0) => ["A", "B", "C"].map((name) => newApp(name, at(23, hour, minute)));
    const [a, b, c] = three(15);
    const entries = groupNotices([a!, blocked(at(23, 14, 50)), b!, c!, ...three(9), ...three(0, 10), newApp("D", at(22, 23, 50))]);
    expect(entries.map(({ notices }) => notices.length)).toEqual([3, 1, 3, 3, 1]);
  });

  test("the same warning again on one day is counted, requests are not merged", () => {
    const [warning, ...others] = groupNotices([blocked(at(23, 10)), blocked(at(23, 9)), blocked(at(22, 9))]);
    expect(warning).toMatchObject({ detail: "2번 · 로그인 활동을 확인해 주세요." });
    expect(others).toHaveLength(1);
    const asked = () => notice("access_request", "새 접근 요청", "Jira 접근을 요청했습니다.", at(23));
    expect(groupNotices([asked(), asked()])).toHaveLength(2);
  });

  test("unread warnings come first, read ones stay in their day", () => {
    const sections = panelSections(groupNotices([newApp("Slack", at(23)), blocked(at(22)), blocked(at(3), true)]), now);
    expect(sections.map(({ label, entries }) => [label, entries.length])).toEqual([["확인이 필요해요", 1], ["오늘", 1], ["이전", 1]]);
    expect(panelSections([], now)).toEqual([]);
  });

  test("the page keeps every notice, in order, and only runs of three or more apps stand together", () => {
    const list = [newApp("A", at(23, 12, 3)), newApp("B", at(23, 12, 2)), newApp("C", at(23, 12, 1)), blocked(at(23, 12)), newApp("D", at(23, 11, 59)), newApp("E", at(23, 11, 58)), newApp("F", at(22))];
    const days = pageDays(list, now);
    expect(days.map(({ label, blocks }) => [label, blocks.map(({ apps, notices }) => (apps ? notices.length : 0))])).toEqual([["오늘", [3, 0, 0, 0]], ["어제", [0]]]);
    expect(days.flatMap(({ blocks }) => blocks.flatMap(({ notices }) => notices))).toEqual(list);
  });
});
