/** How long to wait, in words: seconds, minutes, or hours and minutes for a daily cap. */
export function waitText(seconds: number): string {
  if (seconds < 60) return `${seconds}초`
  if (seconds < 3600) {
    const rest = seconds % 60
    return rest ? `${Math.floor(seconds / 60)}분 ${rest}초` : `${Math.floor(seconds / 60)}분`
  }
  // A daily cap can be many hours away: whole minutes, rounded up, are precise enough.
  const minutes = Math.ceil(seconds / 60)
  const hours = Math.floor(minutes / 60)
  return minutes % 60 ? `${hours}시간 ${minutes % 60}분` : `${hours}시간`
}
