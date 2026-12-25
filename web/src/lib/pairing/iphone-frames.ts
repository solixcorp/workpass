type Size = readonly [width: number, height: number]
type Box = readonly [left: number, top: number, right: number, bottom: number]
type Frame = { size: Size; body: Box; screen: Box }

/** Measurements supplied with the permitted mobileview.app artwork. Coordinates are in source PNG pixels. */
export const IPHONE_FRAMES = {
  iphone8: { size: [456, 915], body: [4, 4, 452, 911], screen: [35, 115, 421, 800] },
  iphone8plus: { size: [523, 1049], body: [4, 4, 519, 1045], screen: [38, 128, 485, 921] },
  iphonex: { size: [858, 1720], body: [0, 0, 858, 1720], screen: [54, 97, 804, 1672] },
  iphonexr: { size: [980, 1936], body: [1, 1, 980, 1935], screen: [76, 128, 904, 1864] },
  iphonexsmax: { size: [942, 1896], body: [0, 0, 942, 1896], screen: [58, 86, 885, 1844] },
  iphonese2: { size: [456, 915], body: [4, 4, 452, 911], screen: [35, 115, 421, 800] },
  iphone11: { size: [468, 925], body: [0, 0, 468, 925], screen: [35, 61, 432, 892] },
  iphone11pro: { size: [866, 1750], body: [1, 0, 865, 1737], screen: [58, 103, 808, 1675] },
  iphone11promax: { size: [942, 1896], body: [1, 1, 942, 1896], screen: [58, 79, 886, 1844] },
  iphone12: { size: [876, 1772], body: [0, 0, 876, 1772], screen: [48, 93, 828, 1730] },
  iphone12mini: { size: [814, 1640], body: [0, 0, 813, 1640], screen: [46, 105, 766, 1600] },
  iphone12pro: { size: [876, 1772], body: [0, 0, 876, 1772], screen: [48, 92, 828, 1730] },
  iphone12promax: { size: [956, 1936], body: [0, 0, 956, 1935], screen: [50, 44, 906, 1894] },
  iphone13: { size: [882, 1776], body: [2, 2, 880, 1775], screen: [52, 44, 832, 1732] },
  iphone13mini: { size: [844, 1702], body: [1, 0, 843, 1702], screen: [48, 38, 798, 1662] },
  iphone13pro: { size: [443, 898], body: [0, 0, 443, 898], screen: [24, 19, 422, 879] },
  iphone13promax: { size: [966, 1948], body: [0, 2, 964, 1946], screen: [56, 48, 912, 1900] },
  iphone14: { size: [870, 1772], body: [1, 1, 870, 1766], screen: [46, 40, 826, 1728] },
  iphone14plus: { size: [956, 1936], body: [3, 1, 956, 1935], screen: [52, 42, 908, 1894] },
  iphone14pro: { size: [870, 1772], body: [0, 3, 870, 1770], screen: [46, 42, 826, 1730] },
  iphone14promax: { size: [956, 1946], body: [1, 3, 956, 1944], screen: [52, 46, 908, 1902] },
  iphone15: { size: [868, 1772], body: [0, 0, 868, 1772], screen: [42, 34, 828, 1738] },
  iphone15plus: { size: [950, 1936], body: [0, 0, 950, 1936], screen: [46, 36, 906, 1900] },
  iphone15pro: { size: [864, 1768], body: [1, 0, 864, 1767], screen: [40, 32, 826, 1736] },
  iphone15promax: { size: [938, 1926], body: [1, 1, 937, 1926], screen: [38, 32, 898, 1896] },
  iphone16: { size: [878, 1786], body: [0, 0, 878, 1785], screen: [46, 40, 832, 1744] },
  iphone16plus: { size: [962, 1954], body: [0, 0, 960, 1953], screen: [50, 44, 910, 1908] },
  iphone16pro: { size: [872, 1806], body: [0, 0, 872, 1806], screen: [34, 30, 838, 1776] },
  iphone16promax: { size: [962, 1982], body: [3, 2, 961, 1982], screen: [42, 36, 922, 1948] },
  iphone17: { size: [876, 1808], body: [1, 1, 874, 1807], screen: [36, 30, 840, 1778] },
  iphone17pro: { size: [878, 1806], body: [1, 0, 878, 1806], screen: [38, 30, 842, 1776] },
  iphone17promax: { size: [910, 1886], body: [0, 0, 910, 1886], screen: [35, 30, 875, 1857] },
  iphone18pro: { size: [878, 1806], body: [1, 0, 878, 1806], screen: [38, 30, 842, 1776] },
  iphone18promax: { size: [962, 1978], body: [1, 1, 961, 1978], screen: [42, 34, 922, 1946] },
  iphoneair: { size: [914, 1886], body: [0, 0, 914, 1886], screen: [37, 31, 877, 1855] },
} as const satisfies Record<string, Frame>

export type IphoneFrameKey = keyof typeof IPHONE_FRAMES

export function iphoneFrameKey(model: string): IphoneFrameKey | null {
  // SE 2 and SE 3 have the same exterior. Other models need a matching asset.
  const key = /^iPhone SE \([23]세대\)$/i.test(model) ? 'iphonese2' : model.toLowerCase().replace(/\s+/g, '')
  return Object.hasOwn(IPHONE_FRAMES, key) ? key as IphoneFrameKey : null
}
