use std::ffi::c_void;
use std::ptr;
use windows_sys::Win32::Foundation::{GlobalFree, HWND, POINT, RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, AC_SRC_ALPHA,
    AC_SRC_OVER, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, BLENDFUNCTION, DIB_RGB_COLORS, HBITMAP,
    HDC, HGDIOBJ,
};
use windows_sys::Win32::Graphics::GdiPlus::{
    GdipAddPathArc, GdipAddPathEllipse, GdipAddPathLine, GdipClosePathFigure,
    GdipCreateBitmapFromScan0, GdipCreateFont, GdipCreateFontFamilyFromName, GdipCreateFromHDC,
    GdipCreateLineBrush, GdipCreatePath, GdipCreatePathGradientFromPath, GdipCreatePen1,
    GdipCreateSolidFill, GdipCreateStringFormat, GdipDeleteBrush, GdipDeleteFont,
    GdipDeleteFontFamily, GdipDeleteGraphics, GdipDeletePath, GdipDeletePen,
    GdipDeleteStringFormat, GdipDisposeImage, GdipDrawArc, GdipDrawEllipse, GdipDrawImageRectI,
    GdipDrawLine, GdipDrawLineI, GdipDrawPath, GdipDrawString, GdipFillEllipse, GdipFillPath,
    GdipGetImageGraphicsContext, GdipGetImageHeight, GdipGetImageWidth, GdipGraphicsClear,
    GdipLoadImageFromStream, GdipResetClip, GdipSetClipPath, GdipSetPathGradientCenterColor,
    GdipSetPathGradientSurroundColorsWithCount, GdipSetPenEndCap, GdipSetPenLineJoin,
    GdipSetPenStartCap, GdipSetSmoothingMode, GdipSetStringFormatAlign,
    GdipSetStringFormatLineAlign, GdipSetStringFormatTrimming, GdipSetTextRenderingHint,
    GdiplusShutdown, GdiplusStartup, GdiplusStartupInput, GpBitmap, GpFont, GpFontFamily,
    GpGraphics, GpImage, GpPath, GpStringFormat, PointF, RectF, StringTrimmingEllipsisCharacter,
};
use windows_sys::Win32::System::Com::StructuredStorage::CreateStreamOnHGlobal;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::WindowsAndMessaging::{UpdateLayeredWindow, ULW_ALPHA};

const PIXEL_FORMAT_32BPP_PARGB: i32 = 0x000E_200B;

pub const fn argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

// Crisp Clinical Utility Palette (Mineral Canvas + Signal Emerald + Sealed Cobalt)
pub const COL_BG: u32 = argb(255, 244, 247, 250);
pub const COL_BG_BOT: u32 = argb(255, 235, 240, 246);
pub const COL_CARD_TOP: u32 = argb(255, 255, 255, 255);
pub const COL_CARD_BOT: u32 = argb(255, 251, 253, 255);
pub const COL_INSET_TOP: u32 = argb(255, 239, 244, 249);
pub const COL_INSET_BOT: u32 = argb(255, 234, 240, 247);
pub const COL_HOVER_TOP: u32 = argb(255, 255, 255, 255);
pub const COL_HOVER_BOT: u32 = argb(255, 240, 253, 247);
pub const COL_BORDER: u32 = argb(255, 215, 225, 236);
pub const COL_BORDER_STRONG: u32 = argb(255, 186, 200, 216);
pub const COL_HIGHLIGHT: u32 = argb(245, 255, 255, 255);
pub const COL_EMERALD: u32 = argb(255, 4, 120, 87);
pub const COL_EMERALD_GLOW: u32 = argb(255, 236, 253, 245);
pub const COL_EMERALD_FILL_TOP: u32 = argb(255, 5, 150, 105);
pub const COL_EMERALD_FILL_BOT: u32 = argb(255, 4, 120, 87);
pub const COL_SKY: u32 = argb(255, 2, 132, 199);
pub const COL_SEALED_INK: u32 = argb(255, 3, 105, 161);
pub const COL_SEALED_GLOW: u32 = argb(255, 239, 246, 255);
pub const COL_AMBER: u32 = argb(255, 180, 83, 9);
pub const COL_AMBER_BORDER: u32 = argb(255, 217, 119, 6);
pub const COL_AMBER_GLOW: u32 = argb(255, 254, 243, 199);
pub const COL_ROSE: u32 = argb(255, 190, 18, 60);
pub const COL_ROSE_BORDER: u32 = argb(255, 225, 29, 72);
pub const COL_ROSE_GLOW: u32 = argb(255, 255, 241, 242);
pub const COL_TEXT: u32 = argb(255, 15, 23, 42);
pub const COL_MUTED: u32 = argb(255, 51, 65, 85);
pub const COL_DIM: u32 = argb(255, 71, 85, 105);
pub const COL_SUBTLE: u32 = argb(255, 82, 98, 119);
pub const COL_WHITE: u32 = argb(255, 255, 255, 255);

pub struct GdipSession {
    token: usize,
}

impl GdipSession {
    pub fn start() -> Option<Self> {
        let mut token: usize = 0;
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            DebugEventCallback: 0,
            SuppressBackgroundThread: 0,
            SuppressExternalCodecs: 0,
        };
        let status = unsafe { GdiplusStartup(&mut token, &input, ptr::null_mut()) };
        if status == 0 {
            Some(Self { token })
        } else {
            None
        }
    }
}

impl Drop for GdipSession {
    fn drop(&mut self) {
        unsafe { GdiplusShutdown(self.token) };
    }
}

pub struct FontPack {
    family: *mut GpFontFamily,
    mono_family: *mut GpFontFamily,
    pub f_hero: *mut GpFont,
    pub f_title: *mut GpFont,
    pub f_bold: *mut GpFont,
    pub f_ui: *mut GpFont,
    pub f_small: *mut GpFont,
    pub f_mono: *mut GpFont,
}

impl FontPack {
    pub fn new() -> Self {
        let mut family: *mut GpFontFamily = ptr::null_mut();
        let mut mono_family: *mut GpFontFamily = ptr::null_mut();
        let ui_name = wide("Segoe UI");
        let mono_name = wide("Consolas");
        unsafe {
            GdipCreateFontFamilyFromName(ui_name.as_ptr(), ptr::null_mut(), &mut family);
            GdipCreateFontFamilyFromName(mono_name.as_ptr(), ptr::null_mut(), &mut mono_family);
        }
        let mk = |fam: *mut GpFontFamily, px: f32, style: i32| -> *mut GpFont {
            let mut f: *mut GpFont = ptr::null_mut();
            if !fam.is_null() {
                unsafe { GdipCreateFont(fam, px, style, 2 /* UnitPixel */, &mut f) };
            }
            f
        };
        Self {
            family,
            mono_family,
            f_hero: mk(family, 22.0, 1),
            f_title: mk(family, 17.0, 1),
            f_bold: mk(family, 13.5, 1),
            f_ui: mk(family, 13.5, 0),
            f_small: mk(family, 12.0, 0),
            f_mono: mk(mono_family, 12.5, 0),
        }
    }
}

impl Drop for FontPack {
    fn drop(&mut self) {
        unsafe {
            for f in [
                self.f_hero,
                self.f_title,
                self.f_bold,
                self.f_ui,
                self.f_small,
                self.f_mono,
            ] {
                if !f.is_null() {
                    GdipDeleteFont(f);
                }
            }
            if !self.family.is_null() {
                GdipDeleteFontFamily(self.family);
            }
            if !self.mono_family.is_null() {
                GdipDeleteFontFamily(self.mono_family);
            }
        }
    }
}

pub struct Canvas {
    g: *mut GpGraphics,
}

impl Canvas {
    pub fn from_hdc(hdc: HDC) -> Option<Self> {
        let mut g: *mut GpGraphics = ptr::null_mut();
        let st = unsafe { GdipCreateFromHDC(hdc, &mut g) };
        if st != 0 || g.is_null() {
            return None;
        }
        unsafe {
            GdipSetSmoothingMode(g, 4); // SmoothingModeAntiAlias
            GdipSetTextRenderingHint(g, 5); // TextRenderingHintClearTypeGridFit
        }
        Some(Self { g })
    }

    pub fn gfx_handle(&self) -> *mut GpGraphics {
        self.g
    }

    pub fn draw_liquid_background_phase(&self, w: i32, h: i32, phase: f32) {
        let fw = w as f32;
        let fh = h as f32;
        self.fill_rect_grad(0.0, 0.0, fw, fh, COL_BG, COL_BG_BOT);

        let dx = phase.sin() * (fw * 0.04);
        let dy = phase.cos() * (fh * 0.03);

        // Quiet mineral top-left light wash & subtle cool bottom luminance (zero noisy grid lines)
        self.fill_radial_bloom(
            -fw * 0.12 + dx,
            -fh * 0.18 + dy,
            fw * 0.85,
            fh * 0.78,
            argb(16, 5, 150, 105),
            argb(0, 244, 247, 250),
        );
        self.fill_radial_bloom(
            fw * 0.36 - dx,
            fh * 0.34 - dy,
            fw * 0.82,
            fh * 0.78,
            argb(14, 2, 132, 199),
            argb(0, 235, 240, 246),
        );
    }

    pub fn fill_rect_solid(&self, x: f32, y: f32, w: f32, h: f32, color: u32) {
        let p = make_round_path(x, y, w, h, 0.0);
        if p.is_null() {
            return;
        }
        unsafe {
            let mut br = ptr::null_mut();
            if GdipCreateSolidFill(color, &mut br) == 0 {
                GdipFillPath(self.g, br as *mut _, p);
                GdipDeleteBrush(br as *mut _);
            }
            GdipDeletePath(p);
        }
    }

    pub fn fill_rect_grad(&self, x: f32, y: f32, w: f32, h: f32, top: u32, bot: u32) {
        let p = make_round_path(x, y, w, h, 0.0);
        if p.is_null() {
            return;
        }
        unsafe {
            let p1 = PointF { X: x, Y: y };
            let p2 = PointF { X: x, Y: y + h.max(1.0) };
            let mut br = ptr::null_mut();
            if GdipCreateLineBrush(&p1, &p2, top, bot, 0, &mut br) == 0 {
                GdipFillPath(self.g, br as *mut _, p);
                GdipDeleteBrush(br as *mut _);
            }
            GdipDeletePath(p);
        }
    }

    pub fn fill_radial_bloom(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        center_argb: u32,
        edge_argb: u32,
    ) {
        unsafe {
            let mut path: *mut GpPath = ptr::null_mut();
            if GdipCreatePath(0, &mut path) != 0 || path.is_null() {
                return;
            }
            GdipAddPathEllipse(path, x, y, w, h);
            let mut pgb = ptr::null_mut();
            if GdipCreatePathGradientFromPath(path, &mut pgb) == 0 && !pgb.is_null() {
                GdipSetPathGradientCenterColor(pgb, center_argb);
                let mut sur = [edge_argb];
                let mut cnt = 1i32;
                GdipSetPathGradientSurroundColorsWithCount(pgb, sur.as_mut_ptr(), &mut cnt);
                GdipFillPath(self.g, pgb as *mut _, path);
                GdipDeleteBrush(pgb as *mut _);
            }
            GdipDeletePath(path);
        }
    }

    pub fn draw_glass_card(
        &self,
        rc: RECT,
        radius: f32,
        top_col: u32,
        bot_col: u32,
        border_col: u32,
        specular: bool,
    ) {
        let x = rc.left as f32;
        let y = rc.top as f32;
        let w = (rc.right - rc.left).max(1) as f32;
        let h = (rc.bottom - rc.top).max(1) as f32;

        let path = make_round_path(x, y, w, h, radius);
        if path.is_null() {
            return;
        }
        unsafe {
            let p1 = PointF { X: x, Y: y };
            let p2 = PointF { X: x, Y: y + h };
            let mut br = ptr::null_mut();
            if GdipCreateLineBrush(&p1, &p2, top_col, bot_col, 0 /* WrapModeTile */, &mut br) == 0 {
                GdipFillPath(self.g, br as *mut _, path);
                GdipDeleteBrush(br as *mut _);
            }
            let mut pen = ptr::null_mut();
            if GdipCreatePen1(border_col, 1.0, 2, &mut pen) == 0 {
                GdipDrawPath(self.g, pen, path);
                GdipDeletePen(pen);
            }
            if specular && w > radius * 2.0 + 6.0 {
                let mut spen = ptr::null_mut();
                if GdipCreatePen1(COL_HIGHLIGHT, 1.0, 2, &mut spen) == 0 {
                    GdipDrawLineI(
                        self.g,
                        spen,
                        (x + radius) as i32,
                        (y + 1.0) as i32,
                        (x + w - radius) as i32,
                        (y + 1.0) as i32,
                    );
                    GdipDeletePen(spen);
                }
            }
            GdipDeletePath(path);
        }
    }

    pub fn draw_progress_bar(
        &self,
        rc: RECT,
        radius: f32,
        frac: f32,
        elapsed_ms: u32,
        top_col: u32,
        bot_col: u32,
        border_col: u32,
    ) {
        self.draw_glass_card(rc, radius, COL_INSET_TOP, COL_INSET_BOT, COL_BORDER, false);
        let total_w = (rc.right - rc.left).max(1);
        let h = (rc.bottom - rc.top).max(2) as f32;
        let min_w = (radius * 2.0).ceil().max(6.0) as i32;
        let fill_w = (((total_w as f32) * frac.clamp(0.02, 1.0)).round() as i32)
            .max(min_w)
            .min(total_w);
        let fill_rc = RECT {
            left: rc.left,
            top: rc.top,
            right: rc.left + fill_w,
            bottom: rc.bottom,
        };
        self.draw_glass_card(fill_rc, radius, top_col, bot_col, border_col, false);

        if frac < 0.999 && fill_w >= 12 {
            let clip_p = make_round_path(
                fill_rc.left as f32,
                fill_rc.top as f32,
                fill_w as f32,
                h,
                radius,
            );
            if !clip_p.is_null() {
                unsafe {
                    if GdipSetClipPath(self.g, clip_p, 0 /* CombineModeReplace */) == 0 {
                        let cycle = ((elapsed_ms % 1050) as f32) / 1050.0;
                        let glow_w = (total_w as f32 * 0.28).clamp(24.0, 72.0);
                        let travel = (fill_w as f32) + glow_w;
                        let cx = (fill_rc.left as f32) - (glow_w * 0.5) + travel * cycle;
                        self.fill_radial_bloom(
                            cx - glow_w * 0.5,
                            fill_rc.top as f32 - 3.0,
                            glow_w,
                            h + 6.0,
                            argb(145, 255, 255, 255),
                            argb(0, 255, 255, 255),
                        );
                        // Crisp glowing leading tip while actively moving
                        self.fill_radial_bloom(
                            (fill_rc.right as f32) - 8.0,
                            fill_rc.top as f32 - 2.0,
                            14.0,
                            h + 4.0,
                            argb(120, 255, 255, 255),
                            argb(0, 255, 255, 255),
                        );
                        GdipResetClip(self.g);
                    }
                    GdipDeletePath(clip_p);
                }
            }
        }
    }

    pub fn draw_pill_badge(&self, rc: RECT, font: *mut GpFont, text: &str, fg: u32, bg: u32, border: u32) {
        let h = ((rc.bottom - rc.top) as f32 * 0.48).clamp(8.0, 14.0);
        self.draw_glass_card(rc, h, bg, bg, border, false);
        self.draw_text(font, fg, rc, text, 1, 1, true);
    }

    pub fn draw_toggle_switch(&self, rc: RECT, on: bool) {
        let w = (rc.right - rc.left).max(36) as f32;
        let h = (rc.bottom - rc.top).max(20) as f32;
        let r = h * 0.5;
        let (top, bot, brd) = if on {
            (COL_EMERALD_FILL_TOP, COL_EMERALD_FILL_BOT, COL_EMERALD)
        } else {
            (COL_INSET_TOP, COL_INSET_BOT, COL_BORDER)
        };
        self.draw_glass_card(rc, r, top, bot, brd, false);
        let pad = 3.0;
        let knob_r = (h - pad * 2.0) * 0.5;
        let kx = if on {
            rc.right as f32 - pad - knob_r
        } else {
            rc.left as f32 + pad + knob_r
        };
        let ky = rc.top as f32 + r;
        self.draw_dot(kx, ky + 1.0, knob_r, argb(30, 15, 23, 42));
        self.draw_dot(kx, ky, knob_r, COL_WHITE);
        let _ = w;
    }

    pub fn draw_dot(&self, cx: f32, cy: f32, r: f32, col: u32) {
        unsafe {
            let mut br = ptr::null_mut();
            if GdipCreateSolidFill(col, &mut br) == 0 {
                GdipFillEllipse(self.g, br as *mut _, cx - r, cy - r, r * 2.0, r * 2.0);
                GdipDeleteBrush(br as *mut _);
            }
        }
    }

    /// Draws a crisp antialiased vector backspace icon (avoids missing U+232B glyph boxes in Segoe UI).
    pub fn draw_backspace_icon(&self, rc: RECT, color: u32) {
        let cx = ((rc.left + rc.right) as f32) * 0.5;
        let cy = ((rc.top + rc.bottom) as f32) * 0.5;
        let h = ((rc.bottom - rc.top) as f32).max(16.0);
        let half_h = (h * 0.165).clamp(5.0, 6.8);
        let half_w = half_h * 1.48;
        let tip_w = half_h * 0.72;
        let x_left = cx - half_w;
        let x_mid = x_left + tip_w;
        let x_right = cx + half_w * 0.88;
        let y_top = cy - half_h;
        let y_bot = cy + half_h;

        unsafe {
            let mut pen = ptr::null_mut();
            if GdipCreatePen1(color, 1.75, 2 /* UnitPixel */, &mut pen) != 0 || pen.is_null() {
                return;
            }
            GdipSetPenLineJoin(pen, 2 /* LineJoinRound */);
            GdipSetPenStartCap(pen, 2 /* LineCapRound */);
            GdipSetPenEndCap(pen, 2 /* LineCapRound */);

            let mut path: *mut GpPath = ptr::null_mut();
            if GdipCreatePath(0, &mut path) == 0 && !path.is_null() {
                GdipAddPathLine(path, x_left, cy, x_mid, y_top);
                GdipAddPathLine(path, x_mid, y_top, x_right, y_top);
                GdipAddPathLine(path, x_right, y_top, x_right, y_bot);
                GdipAddPathLine(path, x_right, y_bot, x_mid, y_bot);
                GdipClosePathFigure(path);
                GdipDrawPath(self.g, pen, path);
                GdipDeletePath(path);
            }

            let x_cx = (x_mid + x_right) * 0.5;
            let xr = (half_h * 0.44).max(2.3);
            GdipDrawLine(self.g, pen, x_cx - xr, cy - xr, x_cx + xr, cy + xr);
            GdipDrawLine(self.g, pen, x_cx - xr, cy + xr, x_cx + xr, cy - xr);

            GdipDeletePen(pen);
        }
    }

    pub fn draw_ring(&self, cx: f32, cy: f32, r: f32, thickness: f32, frac: f32, fg: u32, track: u32) {
        self.draw_arc_sweep(cx, cy, r, thickness, -90.0, (frac.clamp(0.0, 1.0)) * 360.0, fg, track);
    }

    pub fn draw_arc_sweep(
        &self,
        cx: f32,
        cy: f32,
        r: f32,
        thickness: f32,
        start_deg: f32,
        sweep_deg: f32,
        fg: u32,
        track: u32,
    ) {
        unsafe {
            let mut pen_t = ptr::null_mut();
            if GdipCreatePen1(track, thickness, 2, &mut pen_t) == 0 {
                GdipDrawEllipse(self.g, pen_t, cx - r, cy - r, r * 2.0, r * 2.0);
                GdipDeletePen(pen_t);
            }
            let sweep = sweep_deg.clamp(-360.0, 360.0);
            if sweep.abs() > 1.0 {
                let mut pen_f = ptr::null_mut();
                if GdipCreatePen1(fg, thickness, 2, &mut pen_f) == 0 {
                    GdipDrawArc(self.g, pen_f, cx - r, cy - r, r * 2.0, r * 2.0, start_deg, sweep);
                    GdipDeletePen(pen_f);
                }
            }
        }
    }

    pub fn draw_soft_shadow(&self, rc: RECT, radius: f32, max_spread: i32, peak_alpha: u8) {
        let x = rc.left as f32;
        let y = rc.top as f32;
        let w = (rc.right - rc.left).max(1) as f32;
        let h = (rc.bottom - rc.top).max(1) as f32;
        let layers = [(max_spread, 0.22f32, 4.0f32), ((max_spread * 2) / 3, 0.42, 2.5), (max_spread / 3, 0.72, 1.2)];
        for (sp, k, dy) in layers {
            if sp <= 0 {
                continue;
            }
            let sf = sp as f32;
            let p = make_round_path(x - sf, y - sf * 0.5 + dy, w + sf * 2.0, h + sf * 1.6, radius + sf * 0.65);
            if !p.is_null() {
                unsafe {
                    let mut br = ptr::null_mut();
                    let a = ((peak_alpha as f32) * k).clamp(1.0, 255.0) as u8;
                    if GdipCreateSolidFill(argb(a, 15, 23, 42), &mut br) == 0 {
                        GdipFillPath(self.g, br as *mut _, p);
                        GdipDeleteBrush(br as *mut _);
                    }
                    GdipDeletePath(p);
                }
            }
        }
    }

    /// Draws a clean geometric Notebook / Workspace emblem (zero lock visual cues).
    pub fn draw_workspace_emblem(&self, cx: f32, cy: f32, scale: f32, active: bool, pulse: f32) {
        let glow_alpha = (38.0 + pulse.clamp(0.0, 1.0) * 34.0) as u8;
        self.fill_radial_bloom(
            cx - 34.0 * scale,
            cy - 34.0 * scale,
            68.0 * scale,
            68.0 * scale,
            argb(glow_alpha, 16, 185, 129),
            argb(0, 2, 132, 199),
        );
        // Back subtle sheet card
        let back_rc = RECT {
            left: (cx - 12.0 * scale) as i32,
            top: (cy - 18.0 * scale) as i32,
            right: (cx + 18.0 * scale) as i32,
            bottom: (cy + 14.0 * scale) as i32,
        };
        self.draw_glass_card(back_rc, 6.0 * scale, argb(220, 203, 213, 225), argb(220, 148, 163, 184), argb(180, 255, 255, 255), false);
        // Primary frosted emerald/sky notebook card
        let card_rc = RECT {
            left: (cx - 16.0 * scale) as i32,
            top: (cy - 14.0 * scale) as i32,
            right: (cx + 14.0 * scale) as i32,
            bottom: (cy + 18.0 * scale) as i32,
        };
        self.draw_glass_card(
            card_rc,
            6.5 * scale,
            argb(255, 16, 185, 129),
            argb(255, 2, 132, 199),
            argb(220, 255, 255, 255),
            true,
        );
        // Crisp notebook text strokes
        self.fill_rect_solid(cx - 9.0 * scale, cy - 5.5 * scale, 16.0 * scale, 2.5 * scale, COL_WHITE);
        self.fill_rect_solid(cx - 9.0 * scale, cy + 0.5 * scale, 13.0 * scale, 2.5 * scale, COL_WHITE);
        self.fill_rect_solid(cx - 9.0 * scale, cy + 6.5 * scale, 9.5 * scale, 2.5 * scale, COL_WHITE);
        if active {
            self.draw_dot(cx + 12.0 * scale, cy - 12.0 * scale, 4.0 * scale, argb(255, 52, 211, 153));
        }
    }

    pub fn draw_padlock_pulse(&self, cx: f32, cy: f32, scale: f32, unlocked: bool, pulse: f32) {
        let (fill_top, fill_bot, glow_rgb) = if unlocked {
            (COL_EMERALD_FILL_TOP, COL_EMERALD_FILL_BOT, (5u8, 150u8, 105u8))
        } else {
            (COL_SKY, COL_SEALED_INK, (2u8, 132u8, 199u8))
        };
        let glow_alpha = (30.0 + pulse.clamp(0.0, 1.0) * 28.0) as u8;
        self.fill_radial_bloom(
            cx - 32.0 * scale,
            cy - 32.0 * scale,
            64.0 * scale,
            64.0 * scale,
            argb(glow_alpha, glow_rgb.0, glow_rgb.1, glow_rgb.2),
            argb(0, glow_rgb.0, glow_rgb.1, glow_rgb.2),
        );
        unsafe {
            // Shackle
            let mut pen = ptr::null_mut();
            if GdipCreatePen1(COL_MUTED, 3.6 * scale, 2, &mut pen) == 0 {
                let offset_y = if unlocked { -3.5 * scale } else { 0.0 };
                let sweep = if unlocked { 150.0 } else { 180.0 };
                GdipDrawArc(
                    self.g,
                    pen,
                    cx - 9.0 * scale,
                    cy - 20.0 * scale + offset_y,
                    18.0 * scale,
                    22.0 * scale,
                    180.0,
                    sweep,
                );
                GdipDeletePen(pen);
            }
        }
        // Body
        let body_rc = RECT {
            left: (cx - 15.0 * scale) as i32,
            top: (cy - 4.0 * scale) as i32,
            right: (cx + 15.0 * scale) as i32,
            bottom: (cy + 18.0 * scale) as i32,
        };
        self.draw_glass_card(
            body_rc,
            6.5 * scale,
            fill_top,
            fill_bot,
            argb(210, 255, 255, 255),
            true,
        );
        // Keyhole in crisp pearl white
        self.draw_dot(cx, cy + 4.5 * scale, 2.7 * scale, argb(245, 255, 255, 255));
        self.fill_rect_solid(
            cx - 1.2 * scale,
            cy + 5.5 * scale,
            2.4 * scale,
            6.0 * scale,
            argb(245, 255, 255, 255),
        );
    }

    /// Align: 0=Near, 1=Center, 2=Far
    pub fn draw_text(
        &self,
        font: *mut GpFont,
        color: u32,
        rc: RECT,
        text: &str,
        h_align: i32,
        v_align: i32,
        single_line: bool,
    ) {
        if font.is_null() || text.is_empty() {
            return;
        }
        let w = wide(text);
        let rf = RectF {
            X: rc.left as f32,
            Y: rc.top as f32,
            Width: (rc.right - rc.left).max(1) as f32,
            Height: (rc.bottom - rc.top).max(1) as f32,
        };
        unsafe {
            let mut fmt: *mut GpStringFormat = ptr::null_mut();
            let flags = if single_line { 0x1000 /* StringFormatFlagsNoWrap */ } else { 0 };
            if GdipCreateStringFormat(flags, 0, &mut fmt) == 0 && !fmt.is_null() {
                GdipSetStringFormatAlign(fmt, h_align);
                GdipSetStringFormatLineAlign(fmt, v_align);
                if single_line {
                    GdipSetStringFormatTrimming(fmt, StringTrimmingEllipsisCharacter);
                }
                let mut br = ptr::null_mut();
                if GdipCreateSolidFill(color, &mut br) == 0 {
                    GdipDrawString(
                        self.g,
                        w.as_ptr(),
                        -1,
                        font,
                        &rf,
                        fmt,
                        br as *const _,
                    );
                    GdipDeleteBrush(br as *mut _);
                }
                GdipDeleteStringFormat(fmt);
            }
        }
    }

    /// Renders an encrypted PNG/JPG/BMP straight from PinnedBuffer RAM without touching disk.
    pub fn draw_image_bytes(&self, bytes: &[u8], rc: RECT) -> bool {
        if bytes.is_empty() {
            return false;
        }
        unsafe {
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
            if hmem.is_null() {
                return false;
            }
            let ptr = GlobalLock(hmem) as *mut u8;
            if ptr.is_null() {
                let _ = GlobalFree(hmem);
                return false;
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            GlobalUnlock(hmem);

            let mut stream: *mut c_void = ptr::null_mut();
            if CreateStreamOnHGlobal(hmem, 1, &mut stream) != 0 || stream.is_null() {
                let _ = GlobalFree(hmem);
                return false;
            }
            let mut img: *mut GpImage = ptr::null_mut();
            let ok = GdipLoadImageFromStream(stream, &mut img) == 0 && !img.is_null();
            if ok {
                let mut iw = 0u32;
                let mut ih = 0u32;
                GdipGetImageWidth(img, &mut iw);
                GdipGetImageHeight(img, &mut ih);
                if iw > 0 && ih > 0 {
                    let avail_w = (rc.right - rc.left).max(1) as f32;
                    let avail_h = (rc.bottom - rc.top).max(1) as f32;
                    let scale = (avail_w / iw as f32).min(avail_h / ih as f32).min(1.0);
                    let dw = (iw as f32 * scale) as i32;
                    let dh = (ih as f32 * scale) as i32;
                    let dx = rc.left + ((rc.right - rc.left - dw) / 2);
                    let dy = rc.top + ((rc.bottom - rc.top - dh) / 2);
                    GdipDrawImageRectI(self.g, img, dx, dy, dw, dh);
                }
                GdipDisposeImage(img);
            }
            let vtbl = *(stream as *const *const usize);
            let release_fn: extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(*vtbl.add(2));
            release_fn(stream);
            ok
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            if !self.g.is_null() {
                GdipDeleteGraphics(self.g);
            }
        }
    }
}

/// Premultiplied 32-bit ARGB offscreen canvas for `UpdateLayeredWindow` (`ULW_ALPHA`)
/// with crisp grayscale-antialiased text and true translucent outer drop shadows.
pub struct LayeredCanvas {
    pub canvas: Canvas,
    gp_bmp: *mut GpBitmap,
    mem_dc: HDC,
    dib: HBITMAP,
    old_obj: HGDIOBJ,
    pub width: i32,
    pub height: i32,
}

impl LayeredCanvas {
    pub fn new(w: i32, h: i32) -> Option<Self> {
        let width = w.max(2);
        let height = h.max(2);
        unsafe {
            let mem_dc = CreateCompatibleDC(ptr::null_mut());
            if mem_dc.is_null() {
                return None;
            }
            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = width;
            bmi.bmiHeader.biHeight = -height; // top-down
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            let mut bits: *mut c_void = ptr::null_mut();
            let dib = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
            if dib.is_null() || bits.is_null() {
                if !dib.is_null() {
                    DeleteObject(dib as _);
                }
                DeleteDC(mem_dc);
                return None;
            }
            let old_obj = SelectObject(mem_dc, dib as _);

            let mut gp_bmp: *mut GpBitmap = ptr::null_mut();
            if GdipCreateBitmapFromScan0(
                width,
                height,
                width * 4,
                PIXEL_FORMAT_32BPP_PARGB,
                bits as *const u8,
                &mut gp_bmp,
            ) != 0
                || gp_bmp.is_null()
            {
                SelectObject(mem_dc, old_obj);
                DeleteObject(dib as _);
                DeleteDC(mem_dc);
                return None;
            }

            let mut gp_gfx: *mut GpGraphics = ptr::null_mut();
            if GdipGetImageGraphicsContext(gp_bmp as *mut GpImage, &mut gp_gfx) != 0 || gp_gfx.is_null() {
                GdipDisposeImage(gp_bmp as *mut GpImage);
                SelectObject(mem_dc, old_obj);
                DeleteObject(dib as _);
                DeleteDC(mem_dc);
                return None;
            }
            GdipSetSmoothingMode(gp_gfx, 4); // AntiAlias
            GdipSetTextRenderingHint(gp_gfx, 4); // AntiAlias (zero ClearType fringes on transparent ARGB)
            GdipGraphicsClear(gp_gfx, 0);

            Some(Self {
                canvas: Canvas { g: gp_gfx },
                gp_bmp,
                mem_dc,
                dib,
                old_obj,
                width,
                height,
            })
        }
    }

    pub fn present_to_window(&self, hwnd: HWND, x: i32, y: i32, master_alpha: u8) -> bool {
        let pt_dst = POINT { x, y };
        let sz = SIZE {
            cx: self.width,
            cy: self.height,
        };
        let pt_src = POINT { x: 0, y: 0 };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: master_alpha,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        unsafe {
            UpdateLayeredWindow(
                hwnd,
                ptr::null_mut(),
                &pt_dst,
                &sz,
                self.mem_dc,
                &pt_src,
                0,
                &blend,
                ULW_ALPHA,
            ) != 0
        }
    }

    #[cfg(test)]
    pub fn composite_onto_png(&self, path: &std::path::Path, bg_argb: u32) -> bool {
        use windows_sys::Win32::Graphics::Gdi::{CreateCompatibleBitmap, GdiAlphaBlend};
        unsafe {
            let screen = windows_sys::Win32::Graphics::Gdi::GetDC(ptr::null_mut());
            let dst_dc = CreateCompatibleDC(screen);
            let dst_bmp = CreateCompatibleBitmap(screen, self.width, self.height);
            let old = SelectObject(dst_dc, dst_bmp as _);
            if let Some(bg) = Canvas::from_hdc(dst_dc) {
                bg.fill_rect_solid(0.0, 0.0, self.width as f32, self.height as f32, bg_argb);
            }
            let blend = BLENDFUNCTION {
                BlendOp: AC_SRC_OVER as u8,
                BlendFlags: 0,
                SourceConstantAlpha: 255,
                AlphaFormat: AC_SRC_ALPHA as u8,
            };
            GdiAlphaBlend(
                dst_dc,
                0,
                0,
                self.width,
                self.height,
                self.mem_dc,
                0,
                0,
                self.width,
                self.height,
                blend,
            );
            SelectObject(dst_dc, old);
            let ok = save_hbitmap_png(dst_bmp, path);
            DeleteObject(dst_bmp as _);
            DeleteDC(dst_dc);
            windows_sys::Win32::Graphics::Gdi::ReleaseDC(ptr::null_mut(), screen);
            ok
        }
    }
}

impl Drop for LayeredCanvas {
    fn drop(&mut self) {
        unsafe {
            // Canvas drops first only after manual drop or if we zero its ptr; delete gp_gfx explicitly first:
            if !self.canvas.g.is_null() {
                GdipDeleteGraphics(self.canvas.g);
                self.canvas.g = ptr::null_mut();
            }
            if !self.gp_bmp.is_null() {
                GdipDisposeImage(self.gp_bmp as *mut GpImage);
            }
            SelectObject(self.mem_dc, self.old_obj);
            DeleteObject(self.dib as _);
            DeleteDC(self.mem_dc);
        }
    }
}

fn make_round_path(x: f32, y: f32, w: f32, h: f32, r: f32) -> *mut GpPath {
    let mut path: *mut GpPath = ptr::null_mut();
    unsafe {
        if GdipCreatePath(0, &mut path) != 0 || path.is_null() {
            return ptr::null_mut();
        }
        let d = (r * 2.0).min(w).min(h);
        if d <= 0.5 {
            GdipAddPathArc(path, x, y, 0.1, 0.1, 180.0, 90.0);
            GdipAddPathArc(path, x + w - 0.1, y, 0.1, 0.1, 270.0, 90.0);
            GdipAddPathArc(path, x + w - 0.1, y + h - 0.1, 0.1, 0.1, 0.0, 90.0);
            GdipAddPathArc(path, x, y + h - 0.1, 0.1, 0.1, 90.0, 90.0);
        } else {
            GdipAddPathArc(path, x, y, d, d, 180.0, 90.0);
            GdipAddPathArc(path, x + w - d, y, d, d, 270.0, 90.0);
            GdipAddPathArc(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
            GdipAddPathArc(path, x, y + h - d, d, d, 90.0, 90.0);
        }
        GdipClosePathFigure(path);
    }
    path
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn format_eta_compact(secs: u32) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Test-only helper to render an HBITMAP directly to PNG for visual inspection without relaxing
/// WDA_EXCLUDEFROMCAPTURE in the shipping executable.
#[cfg(test)]
pub fn save_hbitmap_png(hbm: windows_sys::Win32::Graphics::Gdi::HBITMAP, path: &std::path::Path) -> bool {
    use windows_sys::Win32::Graphics::GdiPlus::{
        GdipCreateBitmapFromHBITMAP, GdipGetImageEncoders, GdipGetImageEncodersSize,
        GdipSaveImageToFile, ImageCodecInfo,
    };
    let mut gp_bmp = ptr::null_mut();
    unsafe {
        if GdipCreateBitmapFromHBITMAP(hbm, ptr::null_mut(), &mut gp_bmp) != 0 || gp_bmp.is_null() {
            return false;
        }
        let mut num = 0u32;
        let mut size = 0u32;
        GdipGetImageEncodersSize(&mut num, &mut size);
        if size == 0 {
            GdipDisposeImage(gp_bmp as *mut _);
            return false;
        }
        let mut buf = vec![0u8; size as usize];
        let codecs = buf.as_mut_ptr() as *mut ImageCodecInfo;
        let mut ok = false;
        if GdipGetImageEncoders(num, size, codecs) == 0 {
            for i in 0..(num as usize) {
                let info = &*codecs.add(i);
                if !info.MimeType.is_null() {
                    let mut len = 0usize;
                    while *info.MimeType.add(len) != 0 {
                        len += 1;
                    }
                    let mime = String::from_utf16_lossy(std::slice::from_raw_parts(info.MimeType, len));
                    if mime == "image/png" {
                        let wpath = wide(&path.to_string_lossy());
                        ok = GdipSaveImageToFile(
                            gp_bmp as *mut _,
                            wpath.as_ptr(),
                            &info.Clsid,
                            ptr::null(),
                        ) == 0;
                        break;
                    }
                }
            }
        }
        GdipDisposeImage(gp_bmp as *mut _);
        ok
    }
}
