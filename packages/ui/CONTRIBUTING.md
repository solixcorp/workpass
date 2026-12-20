# Working on noon-ui

How the package is laid out, the rules every component follows, and how the web app moved from
`ui.*` class names to components. Read this before adding or changing anything here.

## Layout

```
packages/ui/
  src/
    styles/tokens.css      design tokens + house rules (the source of truth for every value)
    styles/base.css        reset, element defaults, scrollbars, <kbd>, .sr-only
    lib/                   cx, Slot (asChild), isEnter, dismiss, useDisclosure, dates
    icons/Icon.tsx         Icon, Logo, ICON_NAMES
    components/<Name>/     base components: <Name>.tsx · <Name>.module.css · <Name>.stories.tsx
    domain/<Name>/         task-planning components (TaskRow, Timeline, DatePicker …) + index.ts
    index.ts               the public entry
  docs/                    Storybook pages (MDX): overview, house rules, tokens
  .storybook/              Storybook config and Obelisk theme for its chrome
```

`bun run storybook` (port 6006), `bun run build` (dist: ESM + .d.ts + styles.css/tokens.css/base.css),
`bun run typecheck`. Obelisk's web app reads the **source** through tsconfig paths, so edits show up
in `next dev` at once; the built `dist/` is what other projects install.

**Where the code lives.** The source of truth is the private repo `luvxxxu/noon`. Obelisk keeps the same
files at `packages/ui` as a git subtree: `bun run noon:pull` (in Obelisk) brings Noon's `main` in,
`bun run noon:push` sends Obelisk's changes to it. Keep the two in step: change one side, sync, then
work on.

## Rules for every component

- **Tokens only.** Type, radius, motion, control heights and insets come from the scales at the top of
  `tokens.css` (`--fs-*`, `--radius-*`, `--dur-*`, `--control-*`, `--inset-*`). Spacing stays on the
  2px grid below 16 and the 4px grid above. No raw colours: ink, surfaces and lines are tokens; colour
  only for meaning (`danger` `warn` `ok` `info`) or a project hue (`--c-<name>`).
- **House rules** (the "no slop" list in `tokens.css`): no gradients, glows, glass/blur, violet "AI"
  accents or sparkle icons; no coloured edge stripes; no pill + dot chips; no icon tiles or giant icons;
  resting surfaces get a hairline, never a shadow; motion explains a change and stops (no springs,
  bounces, count-ups, hover lifts; a spinner is the one loop).
- **Copy** is Korean, plain and specific: no exclamation marks, no emoji. Same in stories.
- **API shape.** Accept `className` and the native props of the element you render (spread `...rest`).
  When the element can vary (a link styled as a button), support `asChild` with `Slot`. Default
  `<button>`s to `type="button"`. Variants are props (`variant`, `size`, `tone`), rendered as classes
  or `data-*` attributes the CSS module reads.
- **Client boundary.** Put `'use client'` at the top of any file that uses hooks, effects, portals or
  attaches its own event handlers. Pure markup components leave it out.
- **No app knowledge.** Nothing in `src/` imports from `web/`, `@obelisk/core`, a store, `fetch`, the
  router or `localStorage`. Domain components take **view-model props** (labels already formatted,
  tones already decided, ids as strings) and report through callbacks (`onToggle`, `onOpen`,
  `onMove(id, from, to)`). Date maths uses `src/lib/dates.ts` (a copy of core's helpers).
  Things the app decides at runtime (the clock, what "today" is, which row is picked) come in as props.
- **CSS Modules**, one per component folder. Selectors only reference classes in the same file; to
  borrow another component's look, render that component (`<Badge asChild><button/></Badge>`).
  Use `:global(...)` only for document state: `:root[data-theme]` theming and page-level flags such as
  `body[data-dock]` (a selection bar is up) or `html[data-dragging]`.

## Stories

- One `<Name>.stories.tsx` next to the component. Titles: `컴포넌트/<Name>` for base components,
  `작업 화면/<Name>` for domain components. Story names may be Korean.
- `satisfies Meta<typeof X>`, `args` with `fn()` (from `storybook/test`) for callbacks, a
  `parameters.docs.description.component` in Korean saying what it is for and when not to use it.
- Show the real states: default, every variant/tone, empty, loading, disabled, long Korean text,
  many items. Sample data reads like Obelisk (프로젝트 "제품 런칭", 작업 "디자인 시안", dates in
  November 2026). Fixed dates, never `new Date()`, so stories render the same every day.
- The theme toolbar switches light/dark; check both.

## From `ui.*` classes to components (web migration, done 2026-11-25)

The app used to write `className={cx(ui.btn, ui.outline, ui.sm, s.foo)}`. Each pattern maps to a
component that renders **exactly the same classes**, so the screen does not change:

| before | after |
| --- | --- |
| `<button className={cx(ui.btn, ui.outline, ui.sm, s.x)}>` | `<Button variant="outline" size="sm" className={s.x}>` |
| `ui.btn` + `ui.primary` / `secondary` / `ghost` / `danger` / `dangerGhost` / `link` | `variant="primary"` … (`ui.btn` alone = `variant="plain"`) |
| `ui.xs` / `ui.sm` / `ui.lg` on a button | `size="xs"` / `"sm"` / `"lg"` |
| `ui.icon` / `ui.block` on a button | `icon` / `block` |
| `buttonClass({...})` on a `<Link>` / `<a>` | `<Button asChild …><Link …/></Button>` (or keep `buttonClass`) |
| `ui.iconBtn` (+ `data-active`) | `<IconButton active={…}>` |
| `<a className={ui.link}>` | `<TextLink>` (or `asChild` around `<Link>`) |
| `<input className={ui.input}>` / `<select>` / `<textarea>` | `<Input>` / `<Select>` / `<Textarea>` |
| `<textarea className={cx(ui.input, ui.textarea)}>` | `<Textarea bare>` |
| `aria-invalid` on a field | `invalid` (or keep `aria-invalid`) |
| `ui.field` / `ui.label` / `ui.help` | `<Field>` / `<Label>` / `<HelpText>` (`asChild` when the element was not div/label/p) |
| `ui.menuItem` (+ `data-active` / `data-selected` / `data-tone="danger"`) | `<MenuItem active selected tone="danger">` |
| `ui.menuHint` / `ui.menuSep` / `ui.menuTitle` | `<MenuHint>` / `<MenuSeparator>` / `<MenuLabel>` |
| `ui.popover` on a self-placed panel | `<PopoverSurface>` |
| `ui.overlay` / `ui.modal` on a custom dialog | `<ModalOverlay>` / `<ModalSurface>` |
| `ui.segmented` (+ `data-size`, `data-full`) / `ui.segment` | `<SegmentedControl size full>` / `<Segment>` (keep its `aria-pressed` / `aria-selected` / `role`) |
| `ui.alert` (+ `data-tone`) / `ui.alertTitle` / `ui.alertDescription` | `<Alert tone>` / `<AlertTitle>` / `<AlertDescription>` |
| `ui.tableWrap` / `ui.table` / `ui.tr` / `ui.th` / `ui.td` | `<TableWrap>` / `<Table>` / `<TableRow>` / `<TableHead>` / `<TableCell>` |
| `ui.badge` (+ `data-tone`) / `ui.chip` | `<Badge tone>` / `<Chip>` |
| `<span className={ui.dot} style={{ background: \`var(--c-${c})\` }}>` | `<Dot project={c} />`; `data-tone` → `<Dot tone>`; other colours → `<Dot color={…} />` |
| `ui.spinner` / `ui.skeleton` / `ui.progress` | `<Spinner>` / `<Skeleton>` / `<Progress>` |
| `ui.pageSection` on an `<h2>` | `<Heading>` (`size="section"` for `sectionTitle`; `asChild` for another tag) |
| `ui.truncate` on a `<span>` | `<Truncate>` |
| `ui.separator` | `<Separator>` |

Rules while migrating:

- **Keep the element and every attribute.** Same tag (use `asChild` when the component's default tag
  differs), same `id`, `role`, `aria-*`, `data-*`, `style`, `ref`, handlers, `autoFocus`, `disabled`.
- **Mind `type`.** A raw `<button>` with no `type` inside a `<form>` submitted it. `<Button>`,
  `<IconButton>`, `<MenuItem>` and `<Segment>` default to `type="button"`, so add `type="submit"` where
  the old button submitted a form. Buttons outside forms need nothing.
- **Keep extra classes** in `className` in the same order after the component's own.
- Import components from `'noon-ui'`. (The old `@/components/primitives` and `ui.module.css` are gone.)
