# Readability and contrast (WCAG 2.1 AA)

Target: normal text ≥ 4.5:1, large text (≥ 18.66px bold / 24px) and icons ≥ 3:1,
measured against `canvas`, `panel`, `soft`, `selected`, `table-head`, and alert surfaces
in both light and dark appearances.

Tokens live in `packages/contracts/src/pilot-theme.ts` (antd) and
`packages/contracts/src/pilot-appearance.css` (`--kp-*`). Portal and console
stylesheets must use `var(--kp-*)` for text instead of hardcoded greys.

## Current palette (Indigo-Violet SaaS, aligned with internal workbench)

| Token | Light | Dark |
|---|---|---|
| canvas | `#F6F7FB` | `#0F1420` |
| panel / surface | `#FFFFFF` | `#171E2E` |
| soft / tag | `#F1F3F9` | `#1F273B` |
| selected | `#EEF0FF` | `#232A4A` |
| text | `#0F1729` | `#EEF1F8` |
| body | `#475069` | `#CCD2E0` |
| muted / secondary | `#5A637D` | `#A2ABC0` |
| primary / link | `#4F46E5` (gradient end `#6554F0`) | `#9AA3FF` |
| nav-active / tag-indigo | `#4338CA` | `#B8BFFF` |
| success | `#0B7A3D` | `#5FD196` |
| warning | `#8D5B08` | `#E6B95C` |
| danger | `#B42318` | `#F49797` |

Both gradient endpoints on primary buttons (`#4F46E5` and `#6554F0`) meet WCAG AA
≥ 4.5:1 contrast with white text (`#FFFFFF`). In dark mode, primary buttons use
solid `#9AA3FF` with `#0F1420` text.

Re-check with `python3 scripts/verification/contrast-check.py` (all 192 pairs must report `OK`, 0 `FAIL`).
