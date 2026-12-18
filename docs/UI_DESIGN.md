# SentinelGuard UI design system

SentinelGuard uses a restrained terminal-inspired visual language for dense SOC
work. The interface is dark by default, with green/cyan system accents and
amber/red severity states. The existing light theme remains available for
bright-room use.

## Foundations

- **Canvas:** near-black blue-green background; panels are only slightly
  lighter so hierarchy comes from borders and spacing, not large gradients.
- **Accent:** `--terminal-green` marks active controls and analyst actions.
  `--terminal-cyan` marks navigation, focus, and telemetry.
- **Severity:** `--severity-critical`, `--severity-high`,
  `--severity-medium`, and `--severity-low` are the single source of truth for
  badges, progress meters, and charts.
- **Typography:** prose uses the system UI stack. Evidence, timestamps,
  hashes, and code use the platform monospace stack; no remote fonts or CDN
  assets are required.

## Components

- **Panels and cards:** use `.panel` for a bordered surface with a compact
  radius and consistent shadow. Dashboard cards may add a page-specific class,
  but should preserve the shared border and padding.
- **Buttons:** use the primary `button`/`.button` style for mutations and
  `.secondary` for navigation or lower-risk actions. Destructive actions must
  retain explicit text.
- **Tables:** wrap dense tables in `.table-scroll`; sticky headers and
  row-hover states must not be the only indication of focus.
- **Badges:** `.severity` communicates risk; `.state` communicates workflow
  state. Always include the text label, not color alone.
- **Dialogs:** use native `<dialog>` with a labelled heading, a close control,
  and focusable content.
- **Saved views:** `.saved-view` pills represent private, user-owned filters;
  deletion remains a CSRF-protected form action.
- **Live feed:** `.live-event` rows are bounded and text-only. Pause controls
  must expose their state with `aria-pressed`.

## Interaction and accessibility

- **Focus states:** every interactive control uses a visible `:focus-visible`
  outline with a cyan halo. Never remove the browser focus indicator.
- Keyboard shortcuts are optional accelerators, never the only route to an
  action. Shortcuts do not submit mutations automatically.
- Layouts collapse at 850px and 640px. Tables remain horizontally scrollable
  rather than hiding evidence.
- `prefers-reduced-motion: reduce` disables transitions and animations. New
  effects must follow this rule and must not obscure severity or focus.

Changes to shared tokens belong in `app/static/style.css`; page-specific
exceptions should be documented with the component that needs them.
