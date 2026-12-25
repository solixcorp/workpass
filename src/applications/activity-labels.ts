const labels: Record<string, string> = {
  sub: "사용자 식별자", nameid: "사용자 식별자", nameidentifier: "사용자 식별자",
  id: "외부 시스템 식별자", externalid: "사용자 식별자", username: "사용자 이름",
  preferred_username: "사용자 이름", name: "전체 이름", displayname: "표시 이름", given_name: "이름", family_name: "성",
  nickname: "별명", email: "이메일", emails: "이메일", emailaddress: "이메일", email_verified: "이메일 확인 여부",
  groups: "그룹", group: "그룹", memberid: "그룹에 등록된 사용자 식별자", memberdisplay: "그룹에 표시되는 이름",
  employeenumber: "사번", employee_number: "사번", employeeid: "사번", department: "부서", company: "회사",
  picture: "프로필 사진", profile: "프로필 주소", gender: "성별", birthdate: "생년월일", locale: "언어",
  zoneinfo: "시간대", website: "웹사이트", phone_number: "전화번호", phone_number_verified: "전화번호 확인 여부",
  account: "활성 계정", entitlements: "앱 권한", phone: "전화번호", "givenname": "이름", surname: "성",
  active: "계정 활성 상태", autofill: "자동 입력에 전달한 로그인 정보", updated_at: "프로필 수정 시간",
  "x-remote-user": "사용자 식별자", "x-remote-email": "이메일", "x-remote-name": "전체 이름", "x-remote-groups": "그룹",
};

export function fieldLabel(name: string): string {
  const key = (name.split(/[/:.#]/).at(-1) ?? name).toLowerCase();
  return Object.hasOwn(labels, key) ? labels[key]! : "추가 항목";
}
