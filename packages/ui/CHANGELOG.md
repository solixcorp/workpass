# Changelog

이 패키지의 변경 기록입니다. 버전은 [Semantic Versioning](https://semver.org/lang/ko/)을 따릅니다. 컴포넌트의 props나 모습이 바뀌면 여기에 적고 `package.json`의 `version`을 올립니다.

## 0.6.0 — 2026-12-18

- 색: 의미 색 4종과 프로젝트 색 10종을 채도가 높은 선명한 색으로 바꿈. 잉크는 바탕 위에서 3:1 이상(amber만 조금 낮음), 태그 글자는 태그 바탕 위에서 4.5:1 이상. 다크는 흐린 파스텔 대신 밝고 선명한 색. 태그 바탕(`-bg`)과 옅은 바탕(`-soft`, 의미 색의 `-soft`)을 조금 진하게 해 흰·검은 바탕 위에서도 보이게 함. `--danger-solid`는 `#e0162f`, `--selection`은 새 파랑. 무채색 잉크·면·선과 주 색은 그대로
- 커서: `base.css`가 누르면 동작하는 것(버튼, 링크, 탭, 옵션, 메뉴 항목, 스위치, 체크박스·라디오와 그 라벨, select, range)에 pointer, 끌어 옮기는 것(`draggable`)에 grab/grabbing, 지금 쓸 수 없는 컨트롤에 not-allowed, `aria-busy`에 progress를 줌. pointer 규칙은 명시도가 0이라 컴포넌트의 커서가 늘 이김
- Button·IconButton: 비활성(`disabled`)이면 커서가 not-allowed (전에는 `pointer-events: none`이라 뒤의 커서가 보였음). `aria-disabled`는 전처럼 누름을 막음
- Timeline: 막대를 끄는 동안 커서가 다른 막대나 손잡이 위를 지나도 바뀌지 않음(옮기기 grabbing, 길이 바꾸기 ew-resize). 확대 버튼, QuickAdd 보내기, PhotoEditor 확대 막대의 비활성 커서는 not-allowed
- SegmentedControl·Tabs: 고른 칸의 흰 바탕이 하나의 손잡이가 되어 새로 고른 칸으로 미끄러짐. 고른 칸을 누르는 동안 살짝 작아짐. 고른 상태는 전처럼 `aria-pressed`·`aria-selected`·`aria-checked`·`data-active` 중 하나로 정함 (`aria-checked`도 이제 고른 칸으로 그림)
- TabPanel: 탭을 바꿨을 때 새 패널이 옅게 나타나며 4px 올라옴. 처음 그려질 때는 움직이지 않음
- Radio: 고르면 테두리선이 안쪽으로 두꺼워져 가운데 작은 구멍만 남는 모양으로 바뀜(전에는 테두리 안의 점). 누르는 동안 살짝 작아짐
- Checkbox(작업): 완료하면 잉크가 가장자리에서 가운데로 차오른 뒤 체크가 그려짐
- Combobox: 고른 항목의 체크가 작게 시작해 자리를 잡음. MenuItem은 누르는 동안 한 단계 진한 바탕. DatePicker 날짜 칸은 누르는 동안 살짝 작아짐

## 0.5.0 — 2026-12-11

- Tabs · TabList · Tab · TabPanel: 패널을 바꿔 보이는 탭. 모습은 SegmentedControl과 같고, 역할과 id(`aria-controls`, `aria-labelledby`)를 저절로 잇고, ← → Home End로 옮기며 Tab 키는 고른 탭에서 바로 패널로 감. `activation="manual"`이면 Enter나 Space로 골라야 바뀜. 숨긴 패널은 안을 그리지 않고, `keepMounted`면 숨기기만 함
- DropdownMenu: 버튼에 붙은 메뉴. ContextMenu를 버튼 아래에 여는 것이라 항목·키·하위 메뉴가 같음. 버튼에 `aria-haspopup`·`aria-expanded`·`aria-controls`를 붙이고, 키보드로 열면 첫 항목(↑는 마지막)에 포커스, 닫히면 포커스가 버튼으로 돌아감
- ContextMenu: 점 대신 요소 아래에 여는 `anchor`·`align`, 처음 포커스를 정하는 `initialFocus`, `id`. `x`·`y`는 이제 선택 (기존 쓰임은 그대로)
- Segmented: "탭으로" 스토리를 빼고 Tabs를 쓰라고 안내
- SettingRow: 설정 목록의 한 줄. 제목과 설명이 왼쪽, 컨트롤 하나가 오른쪽(좁으면 아래로). 컨트롤에 제목으로 이름을, 설명으로 설명을 붙이고, 글자가 곧 동작인 버튼은 `controlName="own"`으로 제 이름을 지킴. 줄 사이는 테두리선
- RadioGroup · Radio: 브라우저 기본 라디오에 18px 둥근 표시. 선택지마다 한 줄 설명, 줄 전체가 눌림, `inline`, `name`·`required`로 폼에서도 동작
- Combobox: 검색해서 고르는 칸. 검색 칸이 위에 있는 목록을 열고 ↑↓ Enter로 고름. 초성 검색(`ㅈㅍ` → 제품 런칭), `keywords`, 하나 또는 `multiple`, 없으면 만드는 `onCreate`, 상자 대신 쓰는 자식 버튼, 폼용 `name`
- Popover: 패널의 `id`와 `aria-label`, 자리를 잡고 보이는 즉시 포커스를 줄 `initialFocus`

## 0.4.0 — 2026-11-28

- 이름을 정함: 디자인 시스템은 **Noon**, 패키지는 `obelisk-ui` → `noon-ui`. import와 CSS 경로(`noon-ui/styles.css` 등)를 바꿔야 함
- 빌드된 CSS의 클래스 접두사 `ob-` → `noon-`
- Storybook 이름과 로고를 Noon으로

## 0.3.0 — 2026-11-28

- TaskRow 완료: 제목 글자 위로 선이 왼쪽부터 그어지고(여러 줄이면 줄마다 이어서), 이어서 제목과 메타가 서서히 회색이 됨. 완료·취소 상태의 줄도 같은 선(배경으로 그린 1px)이라 끝날 때 튀지 않음. 앱이 기다릴 시간은 `TASK_ROW_COMPLETE_MS`(600ms)
- `dissolve(elements)`: 요소를 지금 보이는 그대로(글자, 배경, 테두리, 아이콘, 줄) 다시 그려 2px 먼지로 쪼갠 뒤 왼쪽부터 흩날리게 하고, 자리를 접은 다음 끝남. 휴지통의 영구 삭제(하나, 여러 개, 비우기)에 씀. 움직임 줄이기에서는 옅어지며 접히기만 함
- 하우스 룰: 위 두 순간만 일부러 화려하게 둔다고 적음

## 0.2.0 — 2026-11-28

- TaskRow: 앱만의 메타를 넣는 `metaStart`·`metaEnd`와 `TaskRowMetaItem`, 체크박스 대신 상태 표시를 두는 `leading`, 열기 버튼의 `openLabel`·`openIcon`, 동작 칸의 `actionsClassName`. `onOpen`이 없으면 열기 버튼을 그리지 않음
- TaskGroup: 개수 뒤의 짧은 안내 `hint`
- 모아보기·휴지통 화면도 TaskRow·TaskGroup으로 그림 (웹에 따로 있던 행·그룹 스타일 삭제)
- Modal: 열리면 포커스가 안으로 들어가고(autoFocus 입력칸 우선), Tab이 안에서만 돌며, 닫으면 연 자리로 돌아감
- HelpText: 잘못된 입력 아래 문구용 `tone="danger"`
- Switch, Segment: `disabled`일 때 흐려지고 커서가 바뀜
- Select: 화살표가 테마의 `--text-3` 색을 따름 (전에는 두 테마 모두 #71717a)
- Skeleton: 깜빡이지 않음. 되풀이되는 움직임은 Spinner 하나라는 하우스 룰에 맞춤
- Avatar, AvatarStack: 스크린 리더용 이름 `label`. Progress: 이름(`label`·`aria-labelledby`)이 없으면 장식으로 숨김

## 0.1.0 — 2026-11-25

처음 나눈 버전입니다. 웹 앱에 있던 디자인을 그대로 옮겼고, 화면은 바뀌지 않았습니다.

- 토큰과 기본 스타일: `web/src/app/globals.css`에서 `tokens.css`·`base.css`로 옮김
- 기본 컴포넌트: `primitives.tsx`와 `ui.module.css`(클래스 이름을 직접 쓰던 방식)를 컴포넌트별 폴더로 나누고, 클래스로만 쓰던 것(Input, Select, Field, Menu, SegmentedControl, Table, Alert, Heading 등)에 컴포넌트를 만듦. `asChild`로 링크에도 버튼 모양을 씌울 수 있음
- 작업 화면 컴포넌트: TaskRow, Timeline, DatePicker, QuickAdd, Page, Toast, SelectionBar, ContextMenu, ImpactView, 신호 배지(OddsBadge 등), WorkspaceMark, PhotoEditor, CodeBlock을 스토어와 API에서 떼어 props와 콜백만 받게 함
- Storybook 10: 개요, 하우스 룰, 토큰 페이지와 모든 컴포넌트의 스토리. 라이트/다크 전환, 접근성 검사
- 빌드: Vite 라이브러리 모드로 ESM, 타입, `styles.css`·`tokens.css`·`base.css`
