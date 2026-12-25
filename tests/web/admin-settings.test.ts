import { describe, expect, test } from "bun:test";
import {
  durationChoices, durationText, isOn, onDay, passwordSentence, percentToShare, sectionOf, settingHarm, settingsSearch, settingText, shareToPercent, stepChoices, storedDuration, withParticle, withRo,
  type SettingEntry,
} from "../../web/src/lib/admin-settings";
import { channelState, codeState, fieldsOf, prepareDelivery, startValues, testTarget, withSecurity, type KindView } from "../../web/src/features/delivery/rules";
import { coversIp, inForce, isPublicIp, lastPlaces, narrowsSignal, ownConnection, parseCoordinates, placeDraft, placeLoss, preparePlace, rangeWarning } from "../../web/src/features/location/rules";
import type { LocationView, Place } from "../../web/src/features/location/types";
import { CATALOG, COMMON_FIELDS } from "../../src/delivery/catalog";
import { SETTINGS } from "../../src/settings/registry";

const entry = (over: Partial<SettingEntry>): SettingEntry => ({ key: "x", group: "g", label: "값", description: "", type: "int", default: "900", value: "900", source: "default", updatedAt: null, ...over });

describe("settings", () => {
  test("every setting of the server has a section of its own", () => {
    for (const { key } of SETTINGS) expect([key, sectionOf(key)?.value ?? null]).not.toEqual([key, null]);
  });

  test("the address opens a known section, and only that", () => {
    expect(settingsSearch({ section: "mfa" })).toEqual({ section: "mfa" });
    for (const search of [{}, { section: "general" }, { section: "nope" }, { section: 3 }]) expect(settingsSearch(search)).toEqual({});
  });

  test("times read in hours and go back exactly", () => {
    expect([durationText("900", "초"), durationText("5400", "초"), durationText("90", "초"), durationText("1440", "분"), durationText("4320", "분"), durationText("0", "분")]).toEqual(["15분", "1시간 30분", "1분 30초", "24시간", "3일", "0분"]);
    // What is no whole number is shown as stored.
    expect(durationText("1.5", "초")).toBe("1.5");
    const limits = { min: 60, max: 3600 };
    expect(storedDuration("15", "분", limits, "초")).toEqual({ error: null, value: "900" });
    expect(storedDuration("24", "시간", { min: 5, max: 10080 }, "분")).toEqual({ error: null, value: "1440" });
    for (const typed of ["", "x", "1.5", "0", "61"]) expect(storedDuration(typed, "분", limits, "초").error).toBe("1분에서 1시간 사이로 입력해 주세요.");
  });

  test("a stored time that is none of the usual ones stays choosable", () => {
    expect(durationChoices({ value: "420", min: 300, max: 1800 }, "초")).toEqual(["300", "420", "600", "900", "1800"]);
    expect(durationChoices({ value: "600", min: 300, max: 1800 }, "초")).toEqual(["300", "600", "900", "1800"]);
  });

  test("a share is typed in percent without losing a digit", () => {
    for (const [share, percent] of [["0.7", "70"], ["0.725", "72.5"], ["1", "100"], ["0", "0"], ["0.07", "7"], ["0.29", "29"]] as const) {
      expect(shareToPercent(share)).toBe(percent);
      expect(percentToShare(percent)).toEqual({ error: null, value: share });
    }
    for (const typed of ["", "-1", "101", "x"]) expect(percentToShare(typed).error).not.toBeNull();
  });

  test("a share with named steps is chosen by name, and another stored one stays choosable", () => {
    const definition = SETTINGS.find(({ key }) => key === "fingerprint.min_confidence")!;
    const confidence = (value: string) => entry({ type: "number", min: 0, max: 1, options: definition.options, value });
    for (const { value, label } of definition.options!) expect(settingText(confidence(value))).toBe(label);
    expect(definition.options!.some(({ value }) => value === definition.default)).toBe(true);
    expect(stepChoices(confidence("0.7"))).toEqual(definition.options!);
    expect(stepChoices(confidence("0.70")).map(({ value }) => value)).toEqual(["0.95", "0.70", "0.5"]);
    expect(stepChoices(confidence("0.8")).map(({ value }) => value)).toEqual(["0.95", "0.8", "0.7", "0.5"]);
    expect(settingText(confidence("0.8"))).toBe("직접 정한 값 80%");
  });

  test("on and off read as the server reads them", () => {
    expect(isOn({ key: "mfa.allow_totp", default: "on", value: "true" })).toBe(true);
    expect(isOn({ key: "login.allow_sms_code", default: "off", value: "true" })).toBe(false);
    expect(settingText(entry({ type: "enum", value: "on", options: [{ value: "on", label: "a" }, { value: "off", label: "b" }] }))).toBe("켜짐");
    expect(settingText(entry({ unit: "초", value: "5400" }))).toBe("1시간 30분");
  });

  test("only a change that can keep people out is asked about", () => {
    expect(settingHarm("mfa.require", "everyone")?.affected).toBe("noFactor");
    expect(settingHarm("login.allow_passkey", "off")?.affected).toBe("noPassword");
    expect(settingHarm("mfa.allow_hotp", "off")).not.toBeNull();
    for (const [key, next] of [["mfa.require", "admins"], ["mfa.require", "off"], ["login.allow_passkey", "on"], ["login.allow_keep_signed_in", "off"], ["profile.self_edit_name", "off"]] as const) expect(settingHarm(key, next)).toBeNull();
  });

  test("words take the right particle", () => {
    expect([withParticle("이름", "을", "를"), withParticle("사진", "은", "는"), withParticle("번호", "을", "를")]).toEqual(["이름을", "사진은", "번호를"]);
    expect([withRo("15분"), withRo("1시간"), withRo("3일"), withRo("번호")]).toEqual(["15분으로", "1시간으로", "3일로", "번호로"]);
    expect([onDay("오늘"), onDay("12월 23일")]).toEqual(["오늘", "12월 23일에"]);
  });

  test("password rules read as a sentence", () => {
    const rules = { minLength: 12, minUpper: 1, minLower: 1, minDigit: 1, minSymbol: 0 };
    expect(passwordSentence(rules)).toBe("12자 이상이고, 대문자, 소문자, 숫자를 각각 1개 이상 넣어야 해요.");
    expect(passwordSentence({ ...rules, minDigit: 2 })).toBe("12자 이상이고, 대문자 1개, 소문자 1개, 숫자 2개 이상을 넣어야 해요.");
    expect(passwordSentence({ minLength: 8, minUpper: 0, minLower: 0, minDigit: 0, minSymbol: 0 })).toBe("8자 이상이면 돼요.");
  });
});

describe("message delivery", () => {
  const catalog = { ...CATALOG, common: COMMON_FIELDS };
  const none: KindView = { source: "none", provider: null, values: {}, secretsSet: {}, available: false, updatedAt: null };
  const smtp: KindView = { source: "console", provider: "smtp", values: { host: "smtp.a.example", from: "no-reply@a.example" }, secretsSet: { password: true }, available: true, updatedAt: null };
  const hook: KindView = { source: "console", provider: "webhook", values: { url: "https://sms.a.example/send" }, secretsSet: { token: true }, available: true, updatedAt: null };
  const send = (kind: "email" | "sms", view: KindView, values: Record<string, string>, secrets: Record<string, string | null> = {}) =>
    prepareDelivery(view.provider!, fieldsOf(kind, view.provider!, catalog), { values, secrets }, view);

  test("one line says where a channel sends and whether it can", () => {
    expect(channelState("email", none).trouble).toBe("unset");
    expect(channelState("email", { ...none, available: true })).toEqual({ text: "개발용 메일함으로 보내요.", trouble: null });
    expect(channelState("email", { ...smtp, available: false }).trouble).toBe("broken");
    expect(channelState("email", smtp).text).toBe("no-reply@a.example에서 SMTP 서버로 보내요.");
    expect(channelState("sms", hook).text).toBe("sms.a.example 웹훅으로 보내요.");
    expect(channelState("sms", { ...none, source: "deployment", provider: "webhook", available: true }).text).toBe("웹훅으로 보내요.");
  });

  test("codes by text have a line of their own only when another service sends them", () => {
    expect(codeState({ provider: "delivery", available: true })).toBeNull();
    expect(codeState({ provider: "koreaaitel", available: true })).toEqual({ text: "한국AI통신으로 보내요.", trouble: null });
    expect(codeState({ provider: "koreaaitel", available: false })?.trouble).toBe("broken");
    expect(codeState({ provider: "koreaaitel", available: true }, { provider: "koreaaitel", available: true })).toBeNull();
    expect(codeState({ provider: "koreaaitel", available: true }, { provider: "solapi", available: true })?.trouble).toBeNull();
    expect(codeState({ provider: null, available: false })?.trouble).toBe("broken");
  });

  test("a stored secret that is left alone is not sent", () => {
    expect(send("email", smtp, startValues("smtp", smtp)).body).toEqual({ provider: "smtp", values: { host: "smtp.a.example", port: "587", security: "starttls", from: "no-reply@a.example" }, secrets: {} });
    // Neither is it when only the sender changes, or the address is written another way.
    expect(send("email", smtp, { ...startValues("smtp", smtp), fromName: "새 이름" }).body?.secrets).toEqual({});
    expect(send("sms", hook, { url: "https://SMS.a.example/send" }).body?.secrets).toEqual({});
  });

  test("another target needs the secret again, or without it", () => {
    const moved = { ...startValues("smtp", smtp), host: "smtp.b.example" };
    expect(send("email", smtp, moved).problem?.field).toBe("password");
    expect(send("email", smtp, moved, { password: "new" }).body?.secrets).toEqual({ password: "new" });
    expect(send("email", smtp, moved, { password: null }).body?.secrets).toEqual({ password: null });
    for (const url of ["https://sms.b.example/send", "https://sms.a.example/other"]) expect(send("sms", hook, { url }).problem?.field).toBe("token");
    for (const security of ["implicit_tls", "off"]) expect(send("email", smtp, withSecurity(startValues("smtp", smtp), security)).problem?.field).toBe("password");
  });

  test("a stored secret of another service is not taken for this one", () => {
    const fields = fieldsOf("email", "resend", catalog);
    expect(prepareDelivery("resend", fields, { values: { from: "a@a.example" }, secrets: {} }, { ...smtp, secretsSet: { apiKey: true } }).problem?.field).toBe("apiKey");
  });

  test("the first thing to put right is named", () => {
    const fields = fieldsOf("email", "smtp", catalog);
    const values = { host: "smtp.a.example", port: "587", from: "a@a.example" };
    const problem = (over: Record<string, string>) => prepareDelivery("smtp", fields, { values: { ...values, ...over }, secrets: {} }, none).problem?.field ?? null;
    expect([problem({}), problem({ host: "" }), problem({ port: "6379" }), problem({ from: "nope" }), problem({ replyTo: "nope" })]).toEqual([null, "host", "port", "from", "replyTo"]);
    expect(send("sms", hook, { url: "http://sms.a.example/send" }).problem?.field).toBe("url");
    // The sender of a text message is a number, not a mailbox.
    expect(prepareDelivery("solapi", fieldsOf("sms", "solapi", catalog), { values: { apiKey: "k", from: "0212345678" }, secrets: { apiSecret: "s" } }, none).problem).toBeNull();
  });

  test("the port follows the encryption until somebody chose another", () => {
    expect(startValues("smtp", none)).toEqual({ security: "starttls", port: "587" });
    // Stored before ports were always written: where the server sends it today.
    const old = (security: string) => startValues("smtp", { ...smtp, values: { ...smtp.values, security } }).port;
    expect([old("starttls"), old("implicit_tls"), old("off")]).toEqual(["587", "465", "465"]);
    expect(withSecurity({ security: "starttls", port: "587" }, "implicit_tls").port).toBe("465");
    expect(withSecurity({ security: "starttls", port: "2525" }, "implicit_tls").port).toBe("2525");
  });

  test("a test goes to an address or number the server takes", () => {
    expect([testTarget("sms", "010-1234-5678"), testTarget("sms", "02-123-4567"), testTarget("email", " a@a.example "), testTarget("email", "a")]).toEqual(["01012345678", null, "a@a.example", null]);
  });
});

describe("sign-in places", () => {
  const place = (id: string, enabled = true): Place => ({ id, name: id, latitude: 37.5, longitude: 127, radiusM: 500, enabled, allowedCidrs: [], allowedAsns: [] });
  const view = (over: Partial<LocationView> = {}, mode: LocationView["policy"]["mode"] = "enforce"): LocationView => ({
    policy: { mode, signal: "network_or_browser", networkMarginKm: 30, maxAccuracyM: 1000, corroborationKm: 40, exemptGroups: [] },
    places: [place("본사"), place("공장"), place("창고", false)], groups: [], edge: { available: false, country: null, city: null },
    self: { allowed: true, pass: true, mode, method: "off", needsBrowser: false, reason: "ok", placeName: null, distanceM: null }, groupRules: [], appRules: [], applications: [], ...over,
  });
  const app = (placeIds: string[], mode: "observe" | "enforce" = "enforce") => ({ subject: "oidc:a", applicationName: "급여", applicationSlug: "a", placeIds, mode });

  test("what is in force is said, with the apps that have places of their own", () => {
    expect(inForce(view())?.text).toBe("지금은 본사, 공장에서만 로그인할 수 있어요.");
    // The chosen mode says it itself.
    expect([inForce(view({}, "off")), inForce(view({}, "observe"))]).toEqual([null, null]);
    expect(inForce(view({ appRules: [app(["본사"]), app(["본사"], "observe")] }, "off"))).toEqual({ text: "앱 1개는 정한 장소에서만 열려요.", warn: false });
    expect(inForce(view({ places: [place("창고", false)] }))?.warn).toBe(true);
  });

  test("turning off or deleting a place says who it keeps out", () => {
    expect(placeLoss(view({}, "off"), ["본사"], "off")).toEqual([]);
    expect(placeLoss(view({}, "observe"), ["본사"], "delete")).toEqual([]);
    expect(placeLoss(view(), ["창고"], "delete")).toEqual([]);
    expect(placeLoss(view(), ["본사"], "off")).toEqual(["이곳에서는 더 이상 로그인할 수 없어요."]);
    // The last one that is on stays while places are in force, as on the server.
    expect(lastPlaces(view(), ["본사", "공장"])).toContain("하나는 있어야 해요");
    expect([lastPlaces(view(), ["본사"]), lastPlaces(view(), ["창고"]), lastPlaces(view({}, "off"), ["본사", "공장"]), lastPlaces(view({ places: [place("창고", false)] }), ["창고"])]).toEqual([null, null, null, null]);
    const group = { groupId: "g", groupName: "재무", placeIds: ["본사"] };
    expect(placeLoss(view({ groupRules: [group] }), ["본사"], "off")).toContain("이 그룹은 로그인할 수 없게 돼요: 재무");
    // Deleting its only place deletes the rule, so the group is not shut out.
    expect(placeLoss(view({ groupRules: [group] }), ["본사"], "delete").join()).not.toContain("로그인할 수 없게 돼요: 재무");
    expect(placeLoss(view({ groupRules: [{ ...group, placeIds: ["본사", "창고"] }] }), ["본사"], "delete")).toContain("이 그룹은 로그인할 수 없게 돼요: 재무");
    // An app's rule is in force whatever the organization's own mode is.
    expect(placeLoss(view({ appRules: [app(["본사"])] }, "off"), ["본사"], "off")).toEqual(["이 앱은 아무 데서도 열 수 없게 돼요: 급여"]);
    expect(placeLoss(view({ appRules: [app(["본사"], "observe")] }, "off"), ["본사"], "off")).toEqual([]);
  });

  test("only a narrower way of finding the position is asked about, and only while enforcing", () => {
    expect(narrowsSignal(view().policy, "network")).toBe(true);
    expect(narrowsSignal(view({}, "observe").policy, "network")).toBe(false);
    expect(narrowsSignal({ ...view().policy, signal: "network" }, "network_or_browser")).toBe(false);
  });

  test("the own connection is judged only while something is checked", () => {
    expect(ownConnection(view().self)).toBeNull();
    expect(ownConnection({ ...view().self, pass: false, method: "none", reason: "outside", placeName: "본사", distanceM: 52_340 })).toEqual({ good: false, text: "허용한 장소 밖에서 접속 중이에요. 본사에서 52.3km 떨어져 있어요." });
  });

  test("coordinates are taken as maps give them", () => {
    const seoul = { latitude: 37.5665, longitude: 126.978 };
    for (const text of ["37.5665, 126.978", "37.5665 126.978", "(37.5665, 126.978)", "https://www.google.com/maps/place/x/@37.5665,126.978,17z", "https://www.openstreetmap.org/#map=15/37.5665/126.978", "https://maps.google.com/?q=37.5665,126.978"]) expect(parseCoordinates(text)).toEqual(seoul);
    for (const text of ["", "서울", "37.5665", "91, 10", "10, 181"]) expect(parseCoordinates(text)).toBeNull();
  });

  test("addresses that can match nobody, or too many, are pointed out", () => {
    expect(rangeWarning("203.0.113.10, 198.51.100.0/24")).toBeNull();
    expect(rangeWarning("192.168.0.0/24")).toContain("사내에서만");
    expect(rangeWarning("203.0.0.0/16")).toContain("65,536개");
    expect([isPublicIp("203.0.113.9"), isPublicIp("127.0.0.1"), isPublicIp("10.0.0.1"), isPublicIp("fd00::1"), isPublicIp("2001:db8::1"), isPublicIp(null)]).toEqual([true, false, false, false, true, false]);
    expect([coversIp("203.0.113.0/24", "203.0.113.9"), coversIp("203.0.113.0/25", "203.0.113.200"), coversIp("203.0.113.9", "203.0.113.9"), coversIp("", "203.0.113.9")]).toEqual([true, false, true, false]);
  });

  test("a place that was opened and saved again stays the same", () => {
    const stored: Place = { ...place("본사", false), latitude: -37.123456, radiusM: 321, allowedCidrs: ["203.0.113.0/24", "2001:db8:0:0:0:0:0:0/32"], allowedAsns: [64496] };
    const { id: _id, ...body } = stored;
    expect(preparePlace(placeDraft(stored), stored).body).toEqual(body);
  });

  test("a place names what has to be put right", () => {
    const draft = { ...placeDraft(place("본사")) };
    const field = (over: Partial<typeof draft>) => preparePlace({ ...draft, ...over }, null).problem?.field ?? null;
    expect([field({}), field({ name: " " }), field({ position: "서울" }), field({ radiusM: "49" }), field({ cidrs: "203.0.113.0/33" }), field({ asns: "KT" })]).toEqual([null, "name", "position", "radiusM", "cidrs", "asns"]);
    expect(preparePlace({ ...draft, asns: "AS64496 64497" }, null).body?.allowedAsns).toEqual([64496, 64497]);
  });
});
