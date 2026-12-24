# Product

## Register

product

## Users

Security-conscious Windows developers, technical founders, and everyday PC users who lock sensitive project directories (`.env`, `.git`, client codebases, tax/legal folders) and individual files throughout their daily workday — using the desktop window, global `Ctrl+Space ×5` Floating HUD, or File Explorer View Overlay under bright office/laptop ambient lighting.

## Product Purpose

FLOCK is an instant, zero-bloat native Windows folder and file security instrument written in Rust (`flock-rs`). It combines hardware-accelerated `AES-256-GCM + X25519` asymmetric sealing, Smart Hybrid O(1) dependency-cache quarantine (`node_modules`, `.venv`, Cargo `target`), and in-process Win32 `advapi32` NTFS ACL gates inside a discreet dual-PIN **"Flock Notes"** shell for plausible deniability.

## Brand Personality

- **Crisp Clinical Utility** — **Clinical, Tactile, Unobtrusive**.
- Designed in the lineage of **Linear** (quiet density, disciplined spacing, unmistakable state hierarchy) and **1Password** (calm, high-trust security instrumentation), while preserving the neutral **"Flock Notes"** cover identity across locked/tray/decoy workflows.

## Anti-references

- **Bloated consumer antivirus nagware**: gratuitous shields, upsell banners, noisy radial gauges, alarmist red alerts at rest.
- **Neon sci-fi hacker aesthetics**: pitch-black terminals, matrix green text, glowing cyberpunk frames.
- **Ghost-cards & triple-nested containers**: fuzzily shadowed outer boxes enclosing bordered inner boxes enclosing pill buttons, or low-contrast pale-blue-to-white gradients behind white labels (`Unlock` wash-out).
- **Truncated micro-controls**: tiny clipped toolbar labels (`Lock All Ite...`, `Hard Enc: O...`, `ACL only · weaker...`).

## Design Principles

1. **Instrument Precision over Chrome**: Color encodes live operational state (`Locked`, `Unlocked`, `Busy/Encrypting`, `Strict Block`), never decorative background bling.
2. **Legibility Above All**: Every body label, placeholder, helper hint, and button exceeds **WCAG 2.1 AA (`>= 4.5:1`)** contrast; saturated buttons use rich depth stops (`>= 4.6:1`) so white labels stay razor-sharp.
3. **Flat Structural Hierarchy**: Eliminate triple-nested card wrappers; establish clear foreground grouping through `4px/8px` spatial rhythm, crisp `1px` structural borders, and max 1 primary CTA per visual region.
4. **Stealth Disguise Integrity**: Sign-in screens, system tray tooltips, and Decoy sessions retain the clean **"Flock Notes"** notebook identity with zero crypto terminology leakage.
5. **Cross-Surface Continuity**: Main Window (`ui.rs`), `Ctrl+Space` HUD (`hud.rs`), and Explorer Overlay (`overlay.rs`) share one unified token system, semantic color map, padlock vector geometry, and restrained transition cadence (`150–250ms` ease-out).

## Accessibility & Inclusion

- **WCAG 2.1 AA floor** (`>= 4.5:1` for text `< 18px`, `>= 3:1` for interactive outlines and icons). Replace low-contrast `#94A3B8` helpers (`~2.4:1`) with high-legibility `#475569` / `#526277` (`>= 5.5:1`).
- **Color-plus-shape redundancy**: Locked, Unlocked, Busy, and Strict No-Access states pair color with unmistakable badge text and distinct padlock/indicator geometry (accessible to red-green colorblind users).
- **Comfortably sized interactive targets**: Primary buttons `40–44px` height, keypad keys `42–58px`, icon actions `>= 32–36px`, clear hover & focus emphasis.
- **Per-Monitor DPI Awareness v2** (`WM_DPICHANGED` clean scaling, zero bitmap blur, ClearType font rendering).
