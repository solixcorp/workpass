import type { PairingFailure, PairingStatus } from '@/lib/pairing/api'
import type { CameraFailure } from '@/lib/pairing/camera'

/** What a failed request means to the person, on either side. `offline`, `interrupted` and `unknown` come from pairingFailure(). */
export type Failure = PairingFailure | 'offline' | 'interrupted' | 'unknown'
export type Said = { title: string; text: string }

const AGAIN = '컴퓨터에서 보안 > 승인 기기를 열고 ‘내 기기 등록하기’를 다시 누르세요.'

/** The end of a pairing, the same words on both sides. */
export const ENDED: Record<'cancelled' | 'failed' | 'expired', { pc: Said; phone: Said }> = {
  cancelled: {
    pc: { title: '등록을 취소했어요', text: '휴대폰은 등록되지 않았어요. 다시 하려면 새로 시작하세요.' },
    phone: { title: '등록을 취소했어요', text: `휴대폰은 등록되지 않았어요. 다시 하려면 ${AGAIN}` },
  },
  failed: {
    pc: { title: '시도 횟수를 모두 썼어요', text: '휴대폰은 등록되지 않았어요. 화면 밝기를 높이고 카메라를 틀에 바짝 붙여서 새로 시작하세요.' },
    phone: { title: '시도 횟수를 모두 썼어요', text: `휴대폰은 등록되지 않았어요. 화면 밝기를 높이고 ${AGAIN}` },
  },
  expired: {
    pc: { title: '등록 시간이 지났어요', text: '15분 안에 마치지 못해서 등록되지 않았어요. 새로 시작하세요.' },
    phone: { title: '등록 시간이 지났어요', text: `15분 안에 마치지 못해서 등록되지 않았어요. ${AGAIN}` },
  },
}

/** Why the attempt starts over: the heading of the placing step on both sides, and what to do. */
export const RETRY: Record<NonNullable<PairingStatus['reason']>, Said> = {
  moved: { title: '다시 위치를 맞춰 주세요', text: '휴대폰이 틀에서 움직였어요. 뒷면 카메라를 동그라미에 다시 대면 처음부터 다시 읽어요.' },
  wrong_colours: { title: '색상을 다르게 읽었어요', text: '휴대폰을 다시 대고 끝날 때까지 움직이지 마세요.' },
  round_expired: { title: '시간 안에 다 읽지 못했어요', text: '휴대폰을 다시 대면 처음부터 다시 읽어요.' },
  unreadable: { title: '색상이 잘 보이지 않았어요', text: '카메라를 화면에 바짝 붙이고 화면 밝기를 높여 보세요.' },
}

/** Said only near the end: "마지막 시도예요", "남은 시도 2번". */
export function attemptsLeft(attempt: number, attempts: number): string | null {
  const left = attempts - attempt + 1
  return left <= 1 ? '마지막 시도예요' : left === 2 ? '남은 시도 2번' : null
}

export function pcFailure(reason: Failure): Said {
  switch (reason) {
    case 'offline': return { title: '인터넷에 연결되지 않았어요', text: '연결을 확인하고 다시 시도하세요.' }
    case 'mfa_required': return { title: '본인 확인이 다시 필요해요', text: '비밀번호와 2차 인증을 다시 확인한 뒤 시작할 수 있어요.' }
    case 'computer_only': return { title: '여기서는 시작할 수 없어요', text: '휴대폰 등록은 컴퓨터의 브라우저에서 시작해요.' }
    case 'limit': return { title: '잠시 뒤 다시 시도하세요', text: '짧은 시간에 너무 많이 시작했어요.' }
    case 'device_limit': return { title: '승인 기기가 10대 있어요', text: '쓰지 않는 기기를 먼저 해제하세요.' }
    case 'not_found': case 'expired': return ENDED.expired.pc
    case 'cancelled': return ENDED.cancelled.pc
    case 'attempts_exhausted': return ENDED.failed.pc
    case 'live_pairing': return { title: '다른 창에서 시작한 등록이 있어요', text: '그 창에서 등록을 마치거나 취소하세요. 창이 없으면 15분 뒤 다시 시작할 수 있어요.' }
    case 'invalid_origin': case 'unauthorized': return { title: '다시 로그인하세요', text: '로그인이 끝났거나 다른 주소에서 열었어요. 페이지를 새로 고친 뒤 다시 시작하세요.' }
    default: return { title: '등록을 시작하지 못했어요', text: '잠시 뒤 다시 시도하세요.' }
  }
}

export function phoneFailure(reason: Failure): Said {
  switch (reason) {
    case 'offline': return { title: '인터넷에 연결되지 않았어요', text: '연결되면 이어서 할 수 있어요. 와이파이나 모바일 데이터를 확인하세요.' }
    case 'unauthorized': return { title: '로그인이 필요해요', text: '컴퓨터에서 쓰는 WorkPass 계정으로 로그인하세요.' }
    case 'wrong_account': return { title: '다른 계정으로 로그인했어요', text: '컴퓨터와 이 휴대폰에서 같은 계정으로 로그인하세요.' }
    case 'phone_only': return { title: '휴대폰에서 열어야 해요', text: '휴대폰이나 태블릿에 설치한 WorkPass 앱에서 하세요.' }
    case 'standalone_required': return { title: '홈 화면의 WorkPass에서 이어서 하세요', text: '브라우저가 아니라 홈 화면에 추가한 WorkPass 아이콘을 눌러 여세요.' }
    case 'invalid_request': return { title: '등록을 이어서 하지 못했어요', text: AGAIN }
    case 'wrong_session': case 'wrong_device': case 'invalid_signature':
      return { title: '다른 휴대폰이나 앱에서 이어지고 있어요', text: `먼저 시작한 휴대폰에서 이어서 하세요. 아니라면 컴퓨터에서 취소하고 ${AGAIN}` }
    case 'not_found': case 'expired': return ENDED.expired.phone
    case 'cancelled': return ENDED.cancelled.phone
    case 'attempts_exhausted': return ENDED.failed.phone
    case 'invalid_qr': return { title: '이 QR 코드는 맞지 않아요', text: '컴퓨터 화면에 지금 보이는 QR 코드를 스캔하세요. 안 보이면 컴퓨터에서 다시 시작하세요.' }
    case 'pairing_required': return { title: '등록이 끝나지 않았어요', text: AGAIN }
    case 'notifications_required': return { title: '알림을 허용해야 등록돼요', text: '승인 요청은 알림으로 와요. 아래 버튼을 다시 누르고 알림을 허용하세요.' }
    case 'device_limit': return { title: '승인 기기가 10대 있어요', text: '컴퓨터에서 쓰지 않는 기기를 먼저 해제한 뒤 다시 시작하세요.' }
    case 'device_key_exists': case 'reused': return { title: '이미 등록에 쓴 휴대폰 키예요', text: `컴퓨터에서 승인 기기 목록을 확인하세요. 없으면 ${AGAIN}` }
    case 'limit': return { title: '잠시 뒤 다시 시도하세요', text: '짧은 시간에 너무 많이 시도했어요.' }
    default: return { title: '잠시 문제가 생겼어요', text: '잠시 뒤 다시 시도하세요. 계속 안 되면 컴퓨터에서 새로 시작하세요.' }
  }
}

/** What a scan that is not the one wanted says; the phone goes on scanning. */
export const SCANNED = {
  foreign: 'WorkPass 등록용 QR 코드가 아니에요. 컴퓨터 화면의 QR 코드를 비춰 주세요.',
  stale: '지난 등록의 QR 코드예요. 컴퓨터 화면에 지금 보이는 코드를 비춰 주세요.',
  invalid: '이 QR 코드는 맞지 않아요. 컴퓨터 화면에 지금 보이는 코드를 비춰 주세요.',
} as const

/** The camera on the phone: why it is not reading, and what to do. */
export function cameraText(reason: CameraFailure, ios: boolean): Said {
  switch (reason) {
    case 'denied': return {
      title: '카메라를 쓸 수 없어요',
      text: ios
        ? '카메라 허용을 거절했어요. 설정 > 앱 > Safari > 카메라에서 ‘묻기’나 ‘허용’으로 바꾼 뒤 다시 누르세요.'
        : '카메라 허용을 거절했어요. 주소창 옆 사이트 설정이나 휴대폰 설정에서 WorkPass의 카메라를 허용한 뒤 다시 누르세요.',
    }
    case 'no_camera': return { title: '뒷면 카메라를 찾지 못했어요', text: '앞면 카메라로도 할 수 있어요. 그때는 휴대폰 화면을 컴퓨터 쪽으로 대세요.' }
    case 'busy': return { title: '다른 앱이 카메라를 쓰고 있어요', text: '영상 통화나 카메라 앱을 닫고 다시 누르세요.' }
    case 'unsupported': return { title: '여기서는 카메라를 열 수 없어요', text: '휴대폰의 시스템을 업데이트한 뒤 다시 해 보세요.' }
    case 'unavailable': return { title: '카메라를 열지 못했어요', text: '다시 누르세요. 계속 안 되면 휴대폰을 다시 켜 보세요.' }
    case 'changed': return { title: '카메라가 바뀌었어요', text: '처음부터 다시 맞춰요. 카메라를 다시 켜세요.' }
    default: return { title: '카메라가 멈췄어요', text: '화면을 켜 둔 채로 카메라를 다시 켜세요.' }
  }
}

/** The camera when it is to scan a QR code: what differs from reading colours. */
export function qrCameraText(reason: CameraFailure, ios: boolean): Said {
  if (reason === 'no_camera') return { title: '카메라를 찾지 못했어요', text: '이 휴대폰에서는 QR 코드를 스캔할 수 없어요. 카메라가 있는 휴대폰이나 태블릿에서 등록하세요.' }
  return cameraText(reason, ios)
}

/** "14분" while a pairing is open: minutes left, rounded up, from the server's clock. */
export function minutesLeft(status: PairingStatus, receivedAt: number, now: number): number {
  return Math.max(0, Math.ceil((status.expiresAt - status.now - (now - receivedAt)) / 60_000))
}
