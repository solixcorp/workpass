# Noon

Obelisk의 디자인 시스템입니다. 패키지 이름은 `noon-ui`예요.

이름은 정오에서 왔어요. 오벨리스크는 해시계의 기둥이기도 한데, 정오에는 그림자가 가장 짧아져요. 가만히 있는 면에는 그림자 대신 테두리선을 쓰는 이 디자인의 원칙과 같아요.

 토큰, 기본 컴포넌트, 작업 화면 컴포넌트(TaskRow, Timeline, DatePicker, QuickAdd 등)와 그 Storybook이 들어 있습니다.

> 내부 전용 패키지입니다 (`"private": true`, `UNLICENSED`). 공개 npm 레지스트리에 올리지 않습니다.

## 쓰는 법

```tsx
import 'noon-ui/styles.css'; // 토큰 + 기본 스타일 + 모든 컴포넌트 CSS
import { Button, Modal, TaskRow, TooltipLayer } from 'noon-ui';

export function App() {
  return (
    <>
      <Button variant="outline" size="sm">
        취소
      </Button>
      <TooltipLayer /> {/* tip()을 쓰는 화면이면 루트에 한 번 */}
    </>
  );
}
```

- 토큰만 필요하면 `noon-ui/tokens.css`, 리셋까지 필요하면 `noon-ui/base.css`를 가져옵니다.
- 테마는 시스템 설정을 따르고, `<html data-theme="light">` 또는 `"dark"`로 고정할 수 있습니다.
- React 19 이상이 필요합니다 (`peerDependencies`).
- 작업 화면 컴포넌트는 데이터를 직접 가져오지 않습니다. 이미 만들어 둔 문구와 톤(`'14일 지남'`, `tone: 'danger'`)을 props로 받고, 사용자가 한 일은 콜백(`onToggle`, `onMove`)으로 알려 줍니다. 앱(Obelisk의 `web/`)이 스토어와 API를 연결합니다.

## 무엇이 있나

| 묶음 | 내용 |
| --- | --- |
| 토큰 (`src/styles/tokens.css`) | 순수 `#fff`/`#000` 바탕, 글자 10단계, 컨트롤 높이, 모서리, 그림자, 움직임, 의미 색 4종, 프로젝트 색 10종. 모두 `light-dark()` 쌍 |
| 기본 컴포넌트 (`src/components`) | Button · IconButton · TextLink · Input · Select · Combobox · Textarea · AutoTextarea · Field · Label · HelpText · SettingRow · Checkbox · RadioGroup · Radio · Switch · SegmentedControl · Tabs · TabList · Tab · TabPanel · Popover · Menu · Modal · ConfirmModal · Card · Badge · Chip · Dot · Avatar · AvatarStack · Progress · Skeleton · Spinner · Separator · Kbd · Table · Alert · Heading · Truncate · Stat · tip/TooltipLayer · Icon · Logo |
| 작업 화면 (`src/domain`) | TaskRow · TaskRowMetaItem · Timeline · DatePickerPanel · TimePickerPanel · QuickAdd · Page · PageHeader · TaskGroup · EmptyState · Toast · SelectionBar · ContextMenu · DropdownMenu · ImpactView · OddsBadge · PriorityPill · Confidence · JevMark · WorkspaceMark · PhotoEditor · CodeBlock · CopyField |
| 도우미 (`src/lib`) | `dissolve`(먼지로 사라지기), `cx`, `Slot`(asChild), `isEnter`(한글 입력 중 Enter 무시), `useDisclosure`, `markDismissPress`, 날짜 함수 |

전체 목록과 상태별 모습은 Storybook에서 봅니다.

## 명령

```bash
bun run storybook
```

http://localhost:6006 에서 열립니다. 상단 도구 막대에서 라이트/다크를 바꿉니다.

```bash
bun run build
```

`dist/`에 ESM(`index.js`와 파일별 모듈), 타입(`.d.ts`), `styles.css`·`tokens.css`·`base.css`를 만듭니다.

```bash
bun run build-storybook
```

정적 Storybook을 `storybook-static/`에 만듭니다. 아무 정적 호스팅에 올리면 됩니다.

```bash
bun run typecheck
```

## 레포와 Obelisk

원본은 비공개 레포 [luvxxxu/noon](https://github.com/luvxxxu/noon)입니다. Obelisk 레포에는 같은 내용이 `packages/ui`에 git subtree로 들어 있어요. 그래서 공개된 Obelisk는 지금처럼 누구나 토큰 없이 빌드할 수 있습니다.

- **Noon에서 고친 것을 Obelisk로 가져오기:** Obelisk 루트에서 `bun run noon:pull`
- **Obelisk에서 고친 것을 Noon으로 보내기:** Obelisk 루트에서 `bun run noon:push`

Obelisk의 `web/`은 이 패키지를 **소스 그대로** 씁니다 (`web/tsconfig.json`의 `paths`와 `next.config.ts`의 `transpilePackages`). 그래서 컴포넌트를 고치면 `next dev`에 바로 반영되고, 빌드 없이도 웹이 돌아갑니다. `dist/`는 다른 프로젝트가 설치할 때 쓰는 결과물입니다.

다른 내부 프로젝트에서 쓰려면 `bun run build` 후 `npm pack`으로 만든 `.tgz`를 설치하거나, 비공개 레지스트리(GitHub Packages 등)에 올립니다. 이때 `"private": true`를 지우고 레지스트리를 `publishConfig`에 지정해야 합니다.

## 규칙

새 컴포넌트를 만들거나 고치기 전에 [CONTRIBUTING.md](./CONTRIBUTING.md)를 읽어 주세요. 요약:

- 값은 토큰에서만 고릅니다. 색은 의미가 있을 때만 씁니다.
- 그라디언트, 글로우, 유리 효과, 보라색 "AI" 강조, 반짝이 아이콘, 카드 가장자리 색 띠, 점 달린 알약 칩을 쓰지 않습니다.
- 가만히 있는 면은 테두리선으로 나누고, 그림자는 떠 있는 것에만 씁니다.
- 움직임은 변화를 설명하고 멈춥니다. 스프링, 튕김, 숫자 올라가기, 호버 들림은 쓰지 않습니다.
- 문구는 쉽고 구체적으로 씁니다. 느낌표와 이모지는 쓰지 않습니다.
