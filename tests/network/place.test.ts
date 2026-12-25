import { expect, test } from "bun:test";
import { parseLookup, type GeoSource } from "../../src/network/ip-intel-source";
import { mergePlace } from "../../src/network/place";

const fixture = async (name: string) => Bun.file(new URL(`../fixtures/ip-net-coffee/lookup-${name}.json`, import.meta.url)).json();
const at = (countryCode: string | null, region: string | null, city: string | null, accuracyKm: number | null = null): GeoSource =>
  ({ src: "g1", countryCode, country: null, region, city, lat: null, lon: null, accuracyKm });
const merge = (...geo: GeoSource[]) => mergePlace({ geo, countryCode: "KR", region: "Seoul", city: "Seoul" });

test("the sources become one place: the city most of them name", async () => {
  expect(mergePlace(parseLookup(await fixture("1.2.3.162"), "1.2.3.162")!))
    .toEqual({ countryCode: "KR", region: "Gyeonggi-do", city: "Suwon-si", accuracyKm: 5, unsure: false });
});

test("no closer than they agree: level cities leave the region or the country, level countries nothing", async () => {
  expect(mergePlace(parseLookup(await fixture("8.8.8.8"), "8.8.8.8")!)).toEqual({ countryCode: "US", region: null, city: null, accuracyKm: null, unsure: true });
  expect(merge(at("KR", "Gyeonggi-do", "Yongin"), at("KR", "Gyeonggi", "Suwon-si"))).toEqual({ countryCode: "KR", region: "Gyeonggi-do", city: null, accuracyKm: null, unsure: true });
  expect(merge(at("KR", "Seoul", "Seoul"), at("JP", "Tokyo", "Tokyo"))).toEqual({ countryCode: null, region: null, city: null, accuracyKm: null, unsure: true });
  // A city of the outvoted country has no say.
  expect(merge(at("JP", "Tokyo", "Tokyo"), at("KR", null, null), at("KR", null, null))).toMatchObject({ countryCode: "KR", city: null, unsure: false });
  expect(merge()).toEqual({ countryCode: "KR", region: "Seoul", city: "Seoul", accuracyKm: null, unsure: false });
});
