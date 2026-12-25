# Wardori brand

The name comes from "ward", to guard. The mark is a standing stone that protects
the place around it, seen as two flat faces, with a ward line cut across it from edge
to edge. The line is a W. The crown is off centre because a real standing stone is.

| File | Use |
|---|---|
| `mark.svg` | The mark in colour, for light and dark backgrounds |
| `mark-mono.svg` | One colour (`currentColor`); the W is empty space |
| `logo-light.svg` | Mark and wordmark for light backgrounds |
| `logo-dark.svg` | Mark and wordmark for dark backgrounds |
| `mark-512.png` | 512 px, transparent background |
| `preview.png` | Sizes, backgrounds and lockups on one sheet |
| `../../web/public/favicon.svg` | Small cut: wider stone, heavier line, one face |

## Palette

| Name | Hex | Use |
|---|---|---|
| Bluestone | `#12343D` | Wordmark, shaded face, dashboard sidebar |
| Bluestone lit | `#1F5260` | Lit face on light backgrounds |
| Bluestone high | `#4B8593` / `#346876` | The two faces on dark backgrounds |
| Lichen | `#D3E66A` | Ward line on dark backgrounds, accent in the dark theme |
| Lichen deep | `#C3D94E` | Ward line on light backgrounds |
| Chalk | `#EAF0EC` | Wordmark on dark backgrounds |

Lichen on white is too pale for text (about 1.5:1). Use it on Bluestone only.
Severity colours belong to the dashboard, not to the brand.

## Clear space and size

- Keep a quarter of the mark's height free on every side.
- Logo with wordmark: 20 px high or more. Mark: 20 px or more. Below that, use `favicon.svg`.
- The mark is drawn on a 64-unit grid and stands on its base; do not rotate it.
- Do not add gradients, outlines, shadows or a container shape, and do not recolour the faces separately. When colour is limited, use `mark-mono.svg`.

## Font licence

The wordmark is outlined from Instrument Sans Bold, © 2022 The Instrument Sans
Project Authors, SIL Open Font License 1.1. The SVG files need no font. The
dashboard bundles Instrument Sans under the same licence:
`web/src/assets/instrument-sans-OFL.txt`.
