---
name: FLOCK (Flock Notes)
description: Crisp Clinical Utility native Windows Win32/GDI+ folder & file vault system combining Linear clarity, 1Password security trust, and Flock Notes stealth.
colors:
  mineral-bg: "#F4F7FA"
  mineral-bg-deep: "#EBF0F6"
  surface: "#FFFFFF"
  surface-subtle: "#EFF4F9"
  surface-hover: "#F6FBF8"
  border-hairline: "#D7E1EC"
  border-strong: "#BAC8D8"
  ink: "#0F172A"
  ink-muted: "#334155"
  ink-subtle: "#475569"
  ink-placeholder: "#526277"
  primary-emerald: "#059669"
  primary-emerald-deep: "#047857"
  primary-emerald-tint: "#ECFDF5"
  sealed-cobalt: "#0284C7"
  sealed-cobalt-deep: "#0369A1"
  sealed-cobalt-tint: "#EFF6FF"
  warning-amber: "#B45309"
  warning-amber-border: "#D97706"
  warning-amber-tint: "#FEF3C7"
  danger-rose: "#BE123C"
  danger-rose-border: "#E11D48"
  danger-rose-tint: "#FFF1F2"
  white: "#FFFFFF"
typography:
  display:
    fontFamily: "Segoe UI"
    fontSize: "22px"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "normal"
  title:
    fontFamily: "Segoe UI"
    fontSize: "17px"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "normal"
  body:
    fontFamily: "Segoe UI"
    fontSize: "13.5px"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "normal"
  label:
    fontFamily: "Segoe UI"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "0.02em"
  mono:
    fontFamily: "Consolas"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "normal"
rounded:
  sm: "8px"
  md: "12px"
  lg: "16px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
components:
  button-primary:
    backgroundColor: "{colors.primary-emerald}"
    textColor: "{colors.white}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    height: "42px"
    padding: "0 16px"
  button-sealed:
    backgroundColor: "{colors.sealed-cobalt}"
    textColor: "{colors.white}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    height: "42px"
    padding: "0 16px"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    height: "42px"
    padding: "0 14px"
  input-pin:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.title}"
    rounded: "{rounded.md}"
    height: "46px"
    padding: "0 14px"
  card-item:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "12px 14px"
  pill-badge:
    backgroundColor: "{colors.surface-subtle}"
    textColor: "{colors.ink-muted}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    height: "24px"
    padding: "0 10px"
---

# Design System: FLOCK (Flock Notes)

## 1. Overview

**Creative North Star: "The Clinical Vault Instrument"**

FLOCK brings the quiet discipline of a precision laboratory security instrument to native Windows desktop workflows (`ui.rs`, `gfx.rs`, `hud.rs`, `overlay.rs`). Built atop GDI+ layered rendering at **480 × 696 px** default window geometry (`4px/8px` grid), it replaces decorative frost, graph-paper background noise, and triple-nested boxes with sharp mineral white planes (`#FFFFFF`), a calm atmospheric backdrop (`#F4F7FA` → `#EBF0F6`), and unambiguous state-driven accent color.

The design balances **1Password** cryptographic seriousness with **Flock Notes** stealth: lock screens and Decoy profiles present serene notebook ergonomics (`"Flock Notes"`), while Main Vault sessions (`Directories`, `Files`, `Settings`, `About`), `Ctrl+Space` HUD pills, and Explorer Overlays speak one unified, zero-clutter visual language.

This specification explicitly rejects **bloated consumer antivirus nagware**, **neon sci-fi hacker aesthetics**, **ghost-cards & triple-nested containers**, and **truncated micro-controls** (`Lock All Ite...`, `Hard Enc: O...`).

**Key Characteristics:**
- Pure white flat structural cards (`12–16px` radius) separated directly on the cool mineral canvas (`0` outer list wrapper nesting).
- Full-saturation two-stop vertical gradients ONLY on primary/sealed CTAs (`>= 4.6:1` white-on-emerald and white-on-cobalt contrast), eliminating pale-bottom washouts.
- Strict non-overlapping responsive slots with concise active copy so labels never clip with ellipses (`...`) at default window dimensions.
- Harmonized iconography and color semantics across Main Window, Floating HUD, and File Explorer Overlay.

## 2. Colors

A restrained, cool mineral neutral foundation occupies ~85% of every screen so functional state colors (**Emerald** for open/ready/primary action, **Cobalt** for encrypted/sealed at rest, **Amber** for active work/warning, **Rose** for strict denial/destructive confirm) read instantaneously without rainbow clutter.

### Primary
- **Signal Emerald** (`#059669` → `#047857`): Primary workspace CTA fills (`+ Protect Directory`, `Open Workspace`, `Lock Now`, active tab), active state dots, and unlocked confirmation pills (`4.7–5.4:1` contrast with crisp white text).
- **Emerald Wash** (`#ECFDF5`): Subtle state fill for unlocked badges and active toggle tracks.

### Secondary
- **Sealed Cobalt** (`#0284C7` → `#0369A1`): Encrypted/sealed state indicators (`Locked`, `Encrypted`), `Unlock` / `Unlock All` / `Unlock File` action buttons (`4.6–5.8:1` white-text contrast — never blended toward gray/white).
- **Cobalt Wash** (`#EFF6FF`): Sealed status badge surface behind `#0369A1` text.

### Tertiary
- **Precision Amber** (`#B45309`, border `#D97706`, tint `#FEF3C7`): Active progress sweeps, batch `Lock` outline buttons, `Random` scrambled keypad indicator, and countdown rings.
- **Crimson Rose** (`#BE123C`, border `#E11D48`, tint `#FFF1F2`): Strict OS `No Access` state, inline auth errors, `Missing` file state, and `Remove` / `Sign Out` hover emphasis.

### Neutral
- **Mineral Canvas** (`#F4F7FA` → `#EBF0F6`): Subtle atmospheric window backdrop with gentle mint/sky luminance (no CAD background grid).
- **Pure White Surface** (`#FFFFFF`): Elevated primary panels, flat Directory/File rows, PIN keypad keys, and PIN input fields.
- **Inset Control Surface** (`#EFF4F9`): Unselected secondary buttons (`15s`..`5m`, `Manual`, `Back`), combined strip container, and modal footer strips.
- **Hairline Border** (`#D7E1EC` default, `#BAC8D8` emphasis): Crisp `1px` card & control containment.
- **Slate Ink Ramp**: `#0F172A` primary headings & titles; `#334155` secondary labels & descriptions; `#475569` metadata/captions; `#526277` placeholder hints (`> 5.5:1` minimum readable contrast across all muted copy).

### Named Rules
- **The Full-Fill Contrast Rule.** Never transition a saturated button fill (`#059669`, `#0284C7`, `#D97706`) down into pale inset gray (`#EFF4F9`). Saturated CTAs transition solely to their deeper shade (`#047857`, `#0369A1`).
- **The Zero-Dim-Text Rule.** Sub-`4.5:1` slate grays (`#94A3B8`) are prohibited for any readable label, placeholder, or shortcut hint (`Enter submits · Esc cancels` must use `#475569` or darker).

## 3. Typography

**Display & UI Font:** `Segoe UI` (system ClearType grid-fit)
**Monospace Font:** `Consolas` (secure note editor, hex inspector, binary hashes)

**Character:** Single-family Windows precision. Tightly stepped ClearType sizes rely on crisp weight contrast (`700 Bold` vs `400 Regular`) and high-contrast slate values rather than theatrical sizing jumps or faux-monospace chrome.

### Hierarchy
- **Display** (`700 Bold`, `22px`, line-height `1.2`): App lock-screen brand wordmark (`Flock Notes`, `Flock Setup`).
- **Headline / Title** (`600 Semibold/Bold`, `17px`, line-height `1.25`): Header bar brand, Explorer target folder title, masked PIN dots (`● ● ● ●`).
- **Subhead / Section Title** (`700 Bold`, `13.5px`, line-height `1.3`): Item names (`Downloads`, `Tax_Return_2026.pdf`), action button labels, panel headings (`ABOUT FLOCK`, `IDLE AUTO-LOCK`).
- **Body** (`400 Regular`, `13.5px`, line-height `1.45`): Status messages, helper hints, empty states (`45–65ch` measure inside `480px` shell).
- **Label / Metadata** (`600/400`, `12px`, letter-spacing `0.02em` on section kickers): Pill badges (`Locked`, `Unlocked`, `No Access`), path/size summaries, pagination captions (`>= 12px` floor across all UI copy).

### Named Rules
- **The Zero-Ellipsis Rule.** Primary action pills, status rows, and toggle subtitles must fit comfortably inside their bounds at default `480 × 696` dimensions without clipping into `...`.
- **The Floor Rule.** No user-facing text anywhere in Main Window, HUD, or Explorer Overlay may drop below `12px` (`UnitPixel` ClearType).

## 4. Elevation

FLOCK uses **Clean Plane Separation + Crisp `1px` Borders** rather than heavy drop-shadow soup or layered translucency stacks. Depth is communicated cleanly by background-to-surface step (`#EFF4F9`/`#F4F7FA` canvas behind pure `#FFFFFF` planes).

### Shadow Vocabulary
- **Flat-By-Default Surfaces** (directories, files, toggles, keypad keys, nav tabs): Zero drop shadow; crisp `1px` perimeter (`#D7E1EC` or semantic accent) + subtle `1px` top specular highlight (`#FFFFFF`).
- **Floating Chromeless Shells** (`hud.rs` layered `WS_EX_LAYERED` pill & top-level Lock Screen card): Soft ambient shadow halo (`max spread 12px`, `peak alpha 36`, `#0F172A`) anchoring the floating overlay cleanly over bright Explorer windows or wallpapers.

### Named Rules
- **The Flat-List Rule.** Outer shell frames around item lists are prohibited when item rows themselves are cards. List items sit directly on the mineral canvas with generous `8px` vertical rhythm.

## 5. Components

Tactile, predictable Windows controls sharing one coherent vocabulary across Main UI (`ui.rs`), Floating HUD (`hud.rs`), and Explorer Overlay (`overlay.rs`).

### Buttons
- **Shape:** `12px` corner radius (`10px` on dense compact strips), minimum `40–42px` height for primary bars and `32–34px` for compact row actions.
- **Primary (`+ Protect Directory`, `Open Workspace`, `Lock Now`):** Two-stop vertical emerald (`#059669` → `#047857`), `#047857` 1px border, `#FFFFFF` `700 Bold` text; hover lifts to `#059669` bright highlight.
- **Sealed Action (`Unlock All`, `Unlock`, `Unlock File`):** Cohesive two-stop cobalt (`#0284C7` → `#0369A1`), `#0369A1` 1px border, `#FFFFFF` text (zero bottom fade-out).
- **Secondary / Outline (`Lock Dirs`, `Open Dir`, `Settings` presets):** `#FFFFFF` or `#EFF4F9` fill, `1px` `#D7E1EC` or semantic accent border (`#D97706` amber / `#047857` emerald); hover shifts smoothly to `#F6FBF8` tint with emerald border.
- **Quiet Danger (`Sign Out`, `Remove`, `Quit FLOCK`):** Pure `#FFFFFF` fill, `#D7E1EC` border, `#BE123C` rose label (`#FFF1F2` tint + `#E11D48` border on hover) — never shouting passively alongside primary CTAs.

### Chips & Status Badges
- **Style:** Full pill (`height: 24px`, corner radius `12px`), tinted semantic background (`#ECFDF5` / `#EFF6FF` / `#FEF3C7` / `#FFF1F2`) paired with matching high-contrast ink (`#047857` / `#0369A1` / `#B45309` / `#BE123C`) and `1px` border.

### Cards / Rows
- **Directory & File Rows:** Direct `#FFFFFF` panels (`14px` radius, `14px` internal horizontal padding, `90px` fixed height) separated by `8px` gaps directly on the mineral canvas (no outer glass card wrapper). Strict OS-denied items display a `1px` `#E11D48` perimeter and crimson `"No Access"` pill.

### Inputs & PIN Pad
- **PIN / Passphrase Field:** `#FFFFFF` surface, `12px` radius, `46px` height (`42px` HUD/Overlay), `1px` border (`#D7E1EC` idle, `#059669` emerald typing, `#BE123C` error). Unclipped high-contrast placeholder (`#526277`), integrated `Text`/`PIN` mode toggle button inside right gutter.
- **Tactile Keypad:** `3×4` digit keys (`#FFFFFF`, `12px` radius) with `#B45309` `Clear` and `#BE123C` `⌫` muted-surface controls (`#EFF4F9`).

### Navigation & Floating HUD
- **Bottom Navigation Bar:** Clean white pill dock (`#FFFFFF`, `14px` radius, `1px` `#D7E1EC` border) with 3 equal segments (`Directories`, `Files`, `Settings`, or `All Notes`, `Snippets`, `Preferences` in Decoy). Active tab takes crisp Signal Emerald fill (`#059669` → `#047857`); inactive tabs stay clean `#EFF4F9` with `#0F172A` ink.
- **Signature Component — Ctrl+Space HUD Pill:** Dynamic `UpdateLayeredWindow` morphing instrument unifying Sealed Cobalt lock iconography at rest/unlock prompt, Precision Amber→Emerald progress sweeps (`% (done/total)`), and Signal Emerald unlock confirmation rings (`Enter submits · Esc cancels` rendered in `#475569`).

## 6. Do's and Don'ts

Grounded directly in `PRODUCT.md` anti-references and live GDI+ rendering guarantees:

### Do:
- **Do** enforce **Full-Fill Contrast** (`#059669` → `#047857` and `#0284C7` → `#0369A1`) on all white-label CTAs (`>= 4.6:1`).
- **Do** lay Directory and File item cards directly on the mineral canvas (`0` outer list container wrapping item cards) so lists gain horizontal room and zero-nest clarity.
- **Do** validate every static label, dynamic badge, and About/Settings subtitle against `480 × 696` width with zero `...` ellipsis clipping.
- **Do** keep locked/tray/decoy screens consistently branded as **"Flock Notes"** with notebook iconography and neutral copy.
- **Do** harmonize padlock states across Main App, `Ctrl+Space` HUD, and Explorer Overlay (Cobalt = sealed at rest, Amber = processing, Emerald = open/ready, Rose = blocked/error).

### Don't:
- **Don't** pair fuzzy outer drop shadows with triple-nested bordered containers ("ghost-cards & triple-nested containers").
- **Don't** ship washed-out gradients fading saturated button tops into `#EFF4F9` (`Unlock` wash-out) or render readable hints in low-contrast `#94A3B8` (`~2.4:1`).
- **Don't** draw CAD/graph-paper grid lines behind the UI canvas or add bloated antivirus shields / neon cyberpunk accents ("bloated consumer antivirus nagware", "neon sci-fi hacker aesthetics").
- **Don't** ship clipped toolbar buttons or subtitles (`Lock All Ite...`, `Hard Enc: O...`, `ACL only · weaker...`).
- **Don't** use `border-left` / `border-right` > `1px` colored stripes as decorative accents; use clean `1px` perimeters, leading dots, or semantic pill badges.
