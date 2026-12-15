//! The notification-area icon and its menu, drawn by Windows. No GUI
//! library: a hidden window, Shell_NotifyIconW and a popup menu.
//! Experiment 016's, with the commands now going to the service.

use std::sync::{
    atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering},
    mpsc::Sender,
    Arc, Mutex, OnceLock,
};

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::{LibraryLoader::GetModuleHandleW, Threading::GetCurrentThreadId},
    UI::{
        Shell::{
            ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD,
            NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        },
        WindowsAndMessaging::*,
    },
};

use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, DrawTextW, FillRect, GetDC, GetSysColor, GetSysColorBrush, GetTextExtentPoint32W,
    CreateSolidBrush, ExcludeClipRect, GetStockObject, GetTextMetricsW, ReleaseDC, RoundRect, SelectObject, SetBkMode,
    SetTextColor, DT_CENTER, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, HDC, LOGFONTW, NULL_PEN, TEXTMETRICW,
    TRANSPARENT,
};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_CHECKED, ODS_GRAYED, ODS_SELECTED, ODT_MENU};

use crate::{net::Target, Command, Phase, Shared};

// Windows' system colour numbers.
const COLOR_MENU: i32 = 4;
const COLOR_MENUTEXT: i32 = 7;
const COLOR_HIGHLIGHTTEXT: i32 = 14;
const COLOR_GRAYTEXT: i32 = 17;
const COLOR_MENUHILIGHT: i32 = 29;

/// Off (decided 2026-11-26): seen on screen, the squeezed names look
/// worse than a wide column. The code stays until something replaces it;
/// see docs/dev/design/place-picker.md.
const CONDENSE: bool = false;

/// Narrowest a name may be drawn, as a share of its normal width
/// (decided 2026-11-26).
const NARROWEST: f32 = 0.8;

/// A row we draw ourselves: its text, its width in the menu font, and
/// the width it is given. Narrower than natural means a condensed font.
struct Row {
    text: Vec<u16>,
    natural: i32,
    given: i32,
    /// Opens another menu: we draw the arrow.
    opens: bool,
}

/// Whether the menu now open is drawn dark: Windows lets us, and the
/// user's app mode is dark. Set each time the menu opens.
static DARK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Windows 11's dark menu, read off the screen: we draw the menus split
// into columns ourselves (Windows draws those in its older, light style)
// and they should not stand out from the ones Windows draws.
const fn colour(r: u32, g: u32, b: u32) -> u32 {
    r | g << 8 | b << 16
}
const DARK_BACK: u32 = colour(43, 43, 43);
const DARK_HOVER: u32 = colour(61, 61, 61);
const DARK_TEXT: u32 = colour(255, 255, 255);
const DARK_GREY: u32 = colour(109, 109, 109);

/// A brush made once and kept.
fn kept_brush(slot: &AtomicUsize, rgb: u32) -> *mut core::ffi::c_void {
    if slot.load(Ordering::Relaxed) == 0 {
        // SAFETY: plain creation; never deleted, there are two.
        slot.store(unsafe { CreateSolidBrush(rgb) } as usize, Ordering::Relaxed);
    }
    slot.load(Ordering::Relaxed) as *mut core::ffi::c_void
}
static BACK_BRUSH: AtomicUsize = AtomicUsize::new(0);
static HOVER_BRUSH: AtomicUsize = AtomicUsize::new(0);

/// Rows of the menu now open, indexed by each item's data; and the menu
/// font with its line height and average character width.
static ROWS: Mutex<Vec<Row>> = Mutex::new(Vec::new());
static MENU_FONT: Mutex<Option<(LOGFONTW, i32, i32)>> = Mutex::new(None);

fn text_width(dc: HDC, text: &[u16]) -> i32 {
    let mut size = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
    // SAFETY: the slice is valid for its length; plain out-parameter.
    unsafe { GetTextExtentPoint32W(dc, text.as_ptr(), text.len() as i32, &mut size) };
    size.cx
}

/// Space left of the text, where the tick goes.
fn gutter() -> i32 {
    // SAFETY: plain query.
    unsafe { GetSystemMetrics(SM_CXMENUCHECK) + 8 }
}

/// Take over the drawing of every row of a menu that is split into
/// columns, so that a name much longer than its neighbours can be drawn
/// narrower and stop setting the width of the whole column.
///
/// Each column is as wide as its third-longest name, or 80% of its
/// longest if that is more: at most two names per column are condensed,
/// and none below 80%. Only for menus already split into columns, which
/// Windows 11 draws in its older style anyway; a single-column menu is
/// left alone and keeps the new style.
unsafe fn condense(menu: HMENU, rows: usize) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let count = GetMenuItemCount(menu).max(0) as usize;
        let dark = DARK.load(Ordering::Relaxed);
        if count <= rows || !(CONDENSE || dark) {
            return;
        }
        if dark {
            let mut whole: MENUINFO = std::mem::zeroed();
            whole.cbSize = std::mem::size_of::<MENUINFO>() as u32;
            whole.fMask = MIM_BACKGROUND;
            whole.hbrBack = kept_brush(&BACK_BRUSH, DARK_BACK);
            SetMenuInfo(menu, &whole);
        }
        let mut metrics: NONCLIENTMETRICSW = std::mem::zeroed();
        metrics.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        if SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, metrics.cbSize, (&mut metrics as *mut NONCLIENTMETRICSW).cast(), 0) == 0 {
            return;
        }
        let dc = GetDC(std::ptr::null_mut());
        let font = CreateFontIndirectW(&metrics.lfMenuFont);
        let before = SelectObject(dc, font);
        let mut tm: TEXTMETRICW = std::mem::zeroed();
        GetTextMetricsW(dc, &mut tm);
        if let Ok(mut f) = MENU_FONT.lock() {
            *f = Some((metrics.lfMenuFont, tm.tmHeight, tm.tmAveCharWidth));
        }
        let mut texts: Vec<(Vec<u16>, i32)> = Vec::with_capacity(count);
        for i in 0..count {
            let mut buffer = [0u16; 96];
            let n = GetMenuStringW(menu, i as u32, buffer.as_mut_ptr(), buffer.len() as i32, MF_BYPOSITION).max(0) as usize;
            let text = buffer[..n].to_vec();
            let width = text_width(dc, &text);
            texts.push((text, width));
        }
        SelectObject(dc, before);
        DeleteObject(font);
        ReleaseDC(std::ptr::null_mut(), dc);

        let Ok(mut table) = ROWS.lock() else { return };
        for (column, chunk) in texts.chunks(rows).enumerate() {
            let mut widths: Vec<i32> = chunk.iter().map(|t| t.1).collect();
            widths.sort_unstable_by(|a, b| b.cmp(a));
            let longest = widths[0];
            let third = *widths.get(2).unwrap_or(&longest);
            let limit = if CONDENSE { third.max((longest as f32 * NARROWEST).ceil() as i32) } else { longest };
            for (row, (text, natural)) in chunk.iter().enumerate() {
                let position = (column * rows + row) as u32;
                let mut info: MENUITEMINFOW = std::mem::zeroed();
                info.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
                info.fMask = MIIM_FTYPE | MIIM_SUBMENU;
                GetMenuItemInfoW(menu, position, 1, &mut info);
                let opens = !info.hSubMenu.is_null();
                info.fMask = MIIM_FTYPE | MIIM_DATA;
                info.fType |= MFT_OWNERDRAW;
                info.dwItemData = table.len();
                table.push(Row { text: text.clone(), natural: *natural, given: (*natural).min(limit), opens });
                SetMenuItemInfoW(menu, position, 1, &info);
            }
        }
    }
}

/// Windows asks how big one of our rows is.
unsafe fn measure_row(item: &mut MEASUREITEMSTRUCT) {
    let line = MENU_FONT.lock().ok().and_then(|f| f.map(|f| f.1)).unwrap_or(16);
    if let Some(row) = ROWS.lock().ok().and_then(|t| t.get(item.itemData).map(|r| r.given)) {
        // Windows adds room for the submenu arrow itself.
        item.itemWidth = (gutter() + row + 8) as u32;
        item.itemHeight = (line + if DARK.load(Ordering::Relaxed) { 10 } else { 8 }) as u32;
    }
}

/// Windows asks us to draw one of our rows.
unsafe fn draw_row(item: &DRAWITEMSTRUCT) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let Some((mut face, _, average)) = MENU_FONT.lock().ok().and_then(|f| *f) else { return };
        let Ok(table) = ROWS.lock() else { return };
        let Some(row) = table.get(item.itemData) else { return };
        let selected = item.itemState & ODS_SELECTED != 0;
        let grey = item.itemState & ODS_GRAYED != 0;
        let dark = DARK.load(Ordering::Relaxed);
        SetBkMode(item.hDC, TRANSPARENT as i32);
        if dark {
            FillRect(item.hDC, &item.rcItem, kept_brush(&BACK_BRUSH, DARK_BACK));
            if selected && !grey {
                // A rounded bar set in from the edges, as Windows 11 draws.
                let brush = SelectObject(item.hDC, kept_brush(&HOVER_BRUSH, DARK_HOVER));
                let pen = SelectObject(item.hDC, GetStockObject(NULL_PEN));
                let r = item.rcItem;
                RoundRect(item.hDC, r.left + 4, r.top + 1, r.right - 3, r.bottom, 8, 8);
                SelectObject(item.hDC, pen);
                SelectObject(item.hDC, brush);
            }
            SetTextColor(item.hDC, if grey { DARK_GREY } else { DARK_TEXT });
        } else {
            FillRect(item.hDC, &item.rcItem, GetSysColorBrush(if selected { COLOR_MENUHILIGHT } else { COLOR_MENU }));
            SetTextColor(
                item.hDC,
                GetSysColor(if grey { COLOR_GRAYTEXT } else if selected { COLOR_HIGHLIGHTTEXT } else { COLOR_MENUTEXT }),
            );
        }
        let normal = CreateFontIndirectW(&face);
        let before = SelectObject(item.hDC, normal);
        if item.itemState & ODS_CHECKED != 0 {
            let mut place = item.rcItem;
            place.right = place.left + gutter();
            let tick = [0x2713u16];
            DrawTextW(item.hDC, tick.as_ptr(), 1, &mut place, DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_NOPREFIX);
        }
        // A name wider than it was given: the same font with narrower
        // characters, stepped down until it fits.
        let mut narrow = std::ptr::null_mut();
        if row.given < row.natural {
            let mut width = (average as f32 * row.given as f32 / row.natural as f32).floor() as i32;
            loop {
                face.lfWidth = width.max(1);
                narrow = CreateFontIndirectW(&face);
                SelectObject(item.hDC, narrow);
                if text_width(item.hDC, &row.text) <= row.given || width <= 1 {
                    break;
                }
                SelectObject(item.hDC, normal);
                DeleteObject(narrow);
                width -= 1;
            }
        }
        let mut place = item.rcItem;
        place.left += gutter();
        DrawTextW(item.hDC, row.text.as_ptr(), row.text.len() as i32, &mut place, DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);
        if dark {
            if row.opens {
                // Windows would draw its arrow in black after we return.
                // Draw ours, in the normal font, and fence the row off.
                SelectObject(item.hDC, normal);
                let mut place = item.rcItem;
                place.left = place.right - 22;
                let arrow = [0x203Au16];
                DrawTextW(item.hDC, arrow.as_ptr(), 1, &mut place, DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_NOPREFIX);
            }
            let r = item.rcItem;
            ExcludeClipRect(item.hDC, r.left, r.top, r.right, r.bottom);
        }
        SelectObject(item.hDC, before);
        DeleteObject(normal);
        if !narrow.is_null() {
            DeleteObject(narrow);
        }
    }
}

// ---- Dark menus ----
//
// Windows draws a classic program's menus light unless the program says
// it can take dark ones. The only way to say so is two functions that
// uxtheme.dll exports by number and Microsoft does not document (they
// are what Explorer and many programs use; Windows 10 1903 and later).
// With them the menu follows the "app mode" setting. If either is
// missing we keep the light menu.

type SetPreferredAppMode = unsafe extern "system" fn(i32) -> i32;
type FlushMenuThemes = unsafe extern "system" fn();
const UXTHEME_SET_PREFERRED_APP_MODE: usize = 135;
const UXTHEME_FLUSH_MENU_THEMES: usize = 136;
/// "Dark when the user's setting is dark."
const APP_MODE_ALLOW_DARK: i32 = 1;
static FLUSH_MENU_THEMES: AtomicUsize = AtomicUsize::new(0);

/// Say that our menus may be dark. Before any window exists.
fn allow_dark_menus() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // SAFETY: the library is loaded from System32 only. An export looked
    // up by number is passed as a pointer whose value is the number. The
    // two signatures are the ones in use since Windows 10 1903.
    let how = unsafe {
        let library = LoadLibraryExW(wide("uxtheme.dll").as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        let find = |number: usize| if library.is_null() { None } else { GetProcAddress(library, number as *const u8) };
        match (find(UXTHEME_SET_PREFERRED_APP_MODE), find(UXTHEME_FLUSH_MENU_THEMES)) {
            (Some(set), Some(flush)) => {
                let set: SetPreferredAppMode = std::mem::transmute(set);
                set(APP_MODE_ALLOW_DARK);
                FLUSH_MENU_THEMES.store(flush as usize, Ordering::Relaxed);
                flush_menu_themes();
                "follow the Windows app mode"
            }
            _ => "stay light: this Windows lacks the two uxtheme functions",
        }
    };
    crate::log::event("menu", how);
}

/// Have Windows look at the setting again. At start, and when the user
/// changes light or dark while we run.
fn flush_menu_themes() {
    let flush = FLUSH_MENU_THEMES.load(Ordering::Relaxed);
    if flush != 0 {
        // SAFETY: the address `allow_dark_menus` found, of a function
        // that takes and returns nothing.
        unsafe { std::mem::transmute::<usize, FlushMenuThemes>(flush)() };
    }
}

// ---- The status rows, and keeping them current while the menu is open ----

/// The menu now open, or null; the status rows it was given.
/// True from a click on the icon until its menu has closed.
static MENU_SHOWING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static OPEN_MENU: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
static STATUS_SHOWN: Mutex<Vec<String>> = Mutex::new(Vec::new());
const LOOKING_TIMER: usize = 1;

// ---- Giving memory back ----
//
// Opening the menu or the map, or fetching the country list, brings in
// parts of Windows (drawing, themes, the HTTP client) and their memory.
// The tray then sits unused for hours. Three seconds after any of those
// ends we ask Windows to take back what we are not using; it comes back,
// a page at a time, when next touched. This lowers what the tray holds
// in memory, not what it has reserved.

const TRIM_TIMER: usize = 2;
const WM_TRIM_SOON: u32 = WM_APP + 3;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetProcessWorkingSetSize(process: *mut core::ffi::c_void, minimum: usize, maximum: usize) -> i32;
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
}

/// Ask for a trim in three seconds. Any thread.
pub(crate) fn trim_soon() {
    let hwnd = WINDOW.load(Ordering::Relaxed);
    if !hwnd.is_null() {
        // SAFETY: posting to our own window; a stale handle only fails.
        unsafe { PostMessageW(hwnd, WM_TRIM_SOON, 0, 0) };
    }
}

/// The greyed rows at the top of the menu: state; place, step or
/// reason; figures; and what the kill switch is doing.
/// The status row that says the service has no key.
const NO_KEY_ROW: &str = "No Nord key yet: cannot connect";

fn status_rows(s: &Shared) -> Vec<String> {
    // An open menu cannot gain or lose rows, so every state from
    // "connecting" to "failed" has the same three: state, place, detail.
    // Then the row can follow a connection all the way through.
    let mut rows = Vec::with_capacity(4);
    let mut three = |state: &str, place: &str, detail: &str| {
        rows.extend([state.to_owned(), place.to_owned(), detail.to_owned()]);
    };
    let figures = || match &s.stats {
        // Always three parts, so the row keeps its width as figures arrive.
        Some(stats) => {
            let ping = stats.ping_ms.map_or("– ms".to_owned(), |ms| format!("{ms} ms"));
            let load = stats.load.map_or("load –".to_owned(), |l| format!("load {l}%"));
            format!("{} · {ping} · {load}", stats.host)
        }
        None => "–".to_owned(),
    };
    // A long reason takes the second and third rows.
    let halves = |why: &str| -> (String, String) {
        let cut = why.char_indices().nth(40).map_or(why.len(), |(i, _)| i);
        let cut = why[..cut].rfind(' ').filter(|_| cut < why.len()).unwrap_or(cut);
        (why[..cut].trim().to_owned(), why[cut..].trim().to_owned())
    };
    match &s.phase {
        Phase::Disconnected => rows.push("Not connected".into()),
        Phase::Connecting(place) => three("Connecting", place, s.step.as_deref().unwrap_or("–")),
        Phase::Waiting(place) => three("Waiting to retry", place, "–"),
        Phase::Connected(place) => three("Connected", place, &figures()),
        Phase::Reconnecting(place) => three("Reconnecting", place, &figures()),
        Phase::Failed(why) => {
            let (first, rest) = halves(why);
            three("Failed", &first, if rest.is_empty() { "–" } else { &rest });
        }
        Phase::NoService(why) => {
            // "Cannot find the file" is how a pipe that nobody serves
            // reads: say what that means instead.
            if why.contains("os error 2") {
                three("Service not running", "Windows restarts it if it crashed", "–");
            } else {
                let (first, rest) = halves(why);
                three("No service", &first, if rest.is_empty() { "–" } else { &rest });
            }
            // The last we heard, not a fresh reading: nobody is there to ask.
            if s.kill_switch_engaged {
                rows.push("Internet: blocked until it returns".to_owned());
            }
        }
    }
    // Without the account's key nothing can connect: said here, where
    // someone who has just installed smuga looks first.
    if !s.has_key && !matches!(s.phase, Phase::NoService(_)) {
        rows.push(NO_KEY_ROW.to_owned());
    }
    if s.kill_switch && !matches!(s.phase, Phase::NoService(_)) {
        rows.push(if s.kill_switch_engaged { "Internet: VPN only" } else { "Internet: open" }.to_owned());
    }
    rows.iter().map(|r| shorten(r, 44)).collect()
}

/// Rewrite the status rows of the open menu where they changed. If the
/// number of rows differs (the kill switch setting changed, or the
/// service went away), the rows there are get the first of the new ones.
fn refresh_open_menu() {
    let menu = OPEN_MENU.load(Ordering::Relaxed);
    if menu.is_null() {
        return;
    }
    let Some(now) = APP.get().and_then(|a| a.shared.lock().ok().map(|s| status_rows(&s))) else { return };
    let Ok(mut shown) = STATUS_SHOWN.lock() else { return };
    if *shown == now {
        return;
    }
    let rows = shown.len();
    for (position, text) in now.iter().enumerate().take(rows).filter(|(i, t)| shown[*i] != **t) {
        let mut text = wide(text);
        // SAFETY: zeroed is valid for this struct; the string outlives
        // the call, which copies it.
        unsafe {
            let mut info: MENUITEMINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
            info.fMask = MIIM_STRING;
            info.dwTypeData = text.as_mut_ptr();
            SetMenuItemInfoW(menu, position as u32, 1, &info);
        }
    }
    let mut now = now;
    now.resize(rows, String::new());
    *shown = now;
    // A menu does not repaint for a change of text: ask its windows to.
    // SAFETY: a callback over this thread's own windows.
    unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(repaint_if_menu), 0) };
}

unsafe extern "system" fn repaint_if_menu(window: HWND, _: LPARAM) -> i32 {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let mut class = [0u16; 16];
        let n = GetClassNameW(window, class.as_mut_ptr(), class.len() as i32).max(0) as usize;
        // "#32768" is the class of every menu window.
        if String::from_utf16_lossy(&class[..n]) == "#32768" {
            windows_sys::Win32::Graphics::Gdi::InvalidateRect(window, std::ptr::null(), 1);
        }
        1
    }
}

/// Mark a row as one that asks for an administrator when clicked.
///
/// The rule (decided 2026-11-27): every row that raises Windows' elevation
/// prompt carries the shield, and no other row does. Today that is the
/// kill switch alone; a new row that elevates calls this.
unsafe fn asks_for_admin(menu: HMENU, id: usize) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let shield = shield_bitmap();
        if !shield.is_null() {
            let mut info: MENUITEMINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
            info.fMask = MIIM_BITMAP;
            info.hbmpItem = shield;
            SetMenuItemInfoW(menu, id as u32, 0, &info);
        }
    }
}

/// Windows' shield, the mark for "this asks for an administrator", as
/// a bitmap a menu row can carry. Made once.
fn shield_bitmap() -> *mut core::ffi::c_void {
    use windows_sys::Win32::Graphics::Gdi::{CreateCompatibleDC, CreateDIBSection, DeleteDC, BITMAPINFO, DIB_RGB_COLORS};
    use windows_sys::Win32::UI::Shell::{SHGetStockIconInfo, SHGSI_ICON, SHGSI_SMALLICON, SHSTOCKICONINFO, SIID_SHIELD};
    static SHIELD: AtomicUsize = AtomicUsize::new(0);
    if SHIELD.load(Ordering::Relaxed) == 0 {
        // SAFETY: zeroed structs with their sizes set; the icon is drawn
        // into a bitmap we own, then destroyed.
        unsafe {
            let mut stock: SHSTOCKICONINFO = std::mem::zeroed();
            stock.cbSize = std::mem::size_of::<SHSTOCKICONINFO>() as u32;
            if SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON | SHGSI_SMALLICON, &mut stock) == 0 && !stock.hIcon.is_null() {
                let size = GetSystemMetrics(SM_CXSMICON);
                let mut header: BITMAPINFO = std::mem::zeroed();
                header.bmiHeader.biSize = std::mem::size_of_val(&header.bmiHeader) as u32;
                header.bmiHeader.biWidth = size;
                header.bmiHeader.biHeight = -size; // top-down
                header.bmiHeader.biPlanes = 1;
                header.bmiHeader.biBitCount = 32; // with transparency
                let dc = CreateCompatibleDC(std::ptr::null_mut());
                let mut bits = std::ptr::null_mut();
                let bitmap = CreateDIBSection(dc, &header, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
                if !bitmap.is_null() {
                    let before = SelectObject(dc, bitmap);
                    DrawIconEx(dc, 0, 0, stock.hIcon, size, size, 0, std::ptr::null_mut(), DI_NORMAL);
                    SelectObject(dc, before);
                    SHIELD.store(bitmap as usize, Ordering::Relaxed);
                }
                DeleteDC(dc);
                DestroyIcon(stock.hIcon);
            }
        }
    }
    SHIELD.load(Ordering::Relaxed) as *mut core::ffi::c_void
}

const WM_TRAY: u32 = WM_APP + 1;
/// Posted by the worker thread when the shared state changed.
const WM_STATE: u32 = WM_APP + 2;

const ID_DISCONNECT: usize = 2;
const ID_KILL_SWITCH: usize = 3;
const ID_LOG: usize = 4;
const ID_QUIT: usize = 5;
const ID_MAP: usize = 6;
const ID_STAY: usize = 7;
const ID_RECOVER: usize = 8;
const ID_AUTOSTART: usize = 9;
/// "Give smuga your Nord key...": shown only while the service has none.
const ID_KEY: usize = 10;
/// The DNS choices, in the order of `proto::DNS_CHOICES`: this and the
/// few after it.
const ID_DNS: usize = 20;
/// Entries that connect somewhere: this plus an index into a table built
/// each time the menu opens.
const ID_TARGET: usize = 100;
/// How many rows each column of a list of `count` entries gets.
///
/// One column if it fits the screen: Windows 11 draws a menu with column
/// breaks in its older style, so we break only when we must. Otherwise
/// the fewest columns that fit, with the entries spread evenly, so the
/// last column is never a stub of two.
fn rows_per_column(count: usize) -> usize {
    // SAFETY: plain queries. A row is the menu font's height plus padding;
    // three quarters of the screen keeps a list from running edge to edge.
    let (screen, row) = unsafe { (GetSystemMetrics(SM_CYSCREEN), GetSystemMetrics(SM_CYMENU) + 6) };
    let fits = ((screen as usize * 3 / 4) / row.max(1) as usize).clamp(10, 60);
    let columns = count.div_ceil(fits).max(1);
    count.div_ceil(columns).max(1)
}

struct App {
    commands: Mutex<Sender<Command>>,
    shared: Arc<Mutex<Shared>>,
}
static APP: OnceLock<App> = OnceLock::new();
static WINDOW: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_into(dest: &mut [u16], text: &str) {
    let w: Vec<u16> = text.encode_utf16().take(dest.len() - 1).collect();
    dest[..w.len()].copy_from_slice(&w);
    dest[w.len()] = 0;
}

/// Tell the window that the shared state changed. Any thread.
pub(crate) fn state_changed() {
    let hwnd = WINDOW.load(Ordering::Relaxed);
    if !hwnd.is_null() {
        // SAFETY: posting to our own window; a stale handle only fails.
        unsafe { PostMessageW(hwnd, WM_STATE, 0, 0) };
    }
}

/// A filled circle, 32 by 32, in the given colour.
fn dot(rgb: (u8, u8, u8)) -> HICON {
    const N: usize = 32;
    let mut colour = vec![0u8; N * N * 4];
    let mut mask = vec![0xFFu8; N * N / 8];
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
            if dx * dx + dy * dy <= 13.0 * 13.0 {
                let i = (y * N + x) * 4;
                colour[i..i + 4].copy_from_slice(&[rgb.2, rgb.1, rgb.0, 0xFF]);
                mask[y * N / 8 + x / 8] &= !(0x80 >> (x % 8));
            }
        }
    }
    // SAFETY: both buffers have the sizes CreateIcon expects for 32x32,
    // 1 plane, 32 bits; it copies them.
    unsafe { CreateIcon(GetModuleHandleW(std::ptr::null()), 32, 32, 1, 32, mask.as_ptr(), colour.as_ptr()) }
}

fn icon_for(phase: &Phase) -> HICON {
    static ICONS: OnceLock<[usize; 4]> = OnceLock::new();
    let icons = ICONS.get_or_init(|| {
        [(130, 130, 130), (230, 170, 0), (40, 170, 70), (210, 50, 50)].map(|c| dot(c) as usize)
    });
    let i = match phase {
        Phase::Disconnected => 0,
        Phase::Connecting(_) | Phase::Waiting(_) | Phase::Reconnecting(_) => 1,
        Phase::Connected(_) => 2,
        Phase::Failed(_) | Phase::NoService(_) => 3,
    };
    icons[i] as HICON
}

fn notify(hwnd: HWND, action: u32, balloon: Option<&str>) {
    let Some(app) = APP.get() else { return };
    // Copied out and the lock let go before Windows is called: the call
    // goes to Explorer and can take seconds if Explorer is busy, and the
    // other threads need the lock meanwhile.
    let (icon, tip) = {
        let Ok(shared) = app.shared.lock() else { return };
        (icon_for(&shared.phase), format!("smuga: {}", shared.phase.text()))
    };
    // SAFETY: zeroed is a valid NOTIFYICONDATAW; fields set below.
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = 1;
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    data.hIcon = icon;
    copy_into(&mut data.szTip, &tip);
    if let Some(text) = balloon {
        data.uFlags |= NIF_INFO;
        data.dwInfoFlags = NIIF_WARNING;
        copy_into(&mut data.szInfoTitle, "smuga");
        copy_into(&mut data.szInfo, text);
    }
    // SAFETY: the struct is fully initialised and outlives the call.
    unsafe { Shell_NotifyIconW(action, &data) };
}

/// While the menu is open: where the entries that open a list of cities
/// are, as (menu handle, position). Index matches `country_clicks`.
static SUBMENU_ENTRIES: Mutex<Vec<(usize, i32)>> = Mutex::new(Vec::new());
/// Which of them the user clicked, or usize::MAX.
static CLICKED_ENTRY: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Windows gives no command for a click on an entry that opens a submenu.
/// This sees mouse clicks while our menu is open; a click that lands on
/// one of the country entries is recorded and the menu closed.
unsafe extern "system" fn menu_filter(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == MSGF_MENU as i32 {
        // SAFETY: for this hook, lparam points to the message being handled.
        let msg = unsafe { &*(lparam as *const MSG) };
        if msg.message == WM_LBUTTONUP {
            if let Ok(spots) = SUBMENU_ENTRIES.lock() {
                for (index, (menu, position)) in spots.iter().enumerate() {
                    // SAFETY: the handle belongs to the menu being shown.
                    if unsafe { MenuItemFromPoint(std::ptr::null_mut(), *menu as HMENU, msg.pt) } == *position {
                        CLICKED_ENTRY.store(index, Ordering::Relaxed);
                        // SAFETY: closes the menu this thread is showing.
                        unsafe { EndMenu() };
                        return 1;
                    }
                }
            }
        }
    }
    // SAFETY: pass everything else on.
    unsafe { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
}

pub(crate) fn send(command: Command) {
    let queued = APP.get().and_then(|app| app.commands.lock().ok().map(|tx| tx.send(command).is_ok())).unwrap_or(false);
    if !queued {
        crate::log::event("lost", "a menu choice could not be passed on");
    }
}

pub(crate) fn shared() -> Option<Arc<Mutex<Shared>>> {
    APP.get().map(|a| a.shared.clone())
}

/// At most `max` characters, the last an ellipsis if anything was cut.
fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(max - 1).collect();
    short.push(char::from_u32(0x2026).unwrap_or('.'));
    short
}

/// A menu being built, and what its entries will do when chosen.
struct Building {
    /// What each connect entry connects to; its id is ID_TARGET + index.
    targets: Vec<(Target, String)>,
    /// Countries that open a list of cities: (menu holding the entry, its
    /// position, target, label). See `menu_filter`.
    country_clicks: Vec<(usize, i32, Target, String)>,
    /// MF_GRAYED when there is no service to ask, for the entries that
    /// need it; otherwise nothing.
    offline: u32,
    /// The flag that starts a new column.
    column_break: u32,
}

fn tick(on: bool) -> u32 {
    if on {
        MF_CHECKED
    } else {
        0
    }
}

// SAFETY, for all of `Building` and the menu functions below: menu
// handles are created here and destroyed with the top menu in
// `show_menu`; strings are NUL-terminated and outlive each call.
impl Building {
    unsafe fn row(menu: HMENU, flags: u32, id: usize, text: &str) {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            AppendMenuW(menu, flags, id, wide(text).as_ptr());

        }
    }

    unsafe fn line(menu: HMENU) {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());

        }
    }

    /// An entry that connects somewhere when chosen.
    unsafe fn connects(&mut self, menu: HMENU, flags: u32, text: &str, target: Target, label: String) {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            self.targets.push((target, label));
            AppendMenuW(menu, MF_STRING | flags | self.offline, ID_TARGET + self.targets.len() - 1, wide(text).as_ptr());

        }
    }

    /// The places connected to lately, with a tick on the one in use.
    unsafe fn recent(&mut self, recent: &[(Target, String)], current: &Option<crate::proto::Current>) -> HMENU {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            let sub = CreatePopupMenu();
            for (t, label) in recent {
                let in_use = match (t, current) {
                    (Target::Country(id), Some(c)) => c.group.is_none() && c.country == *id,
                    (Target::City(id), Some(c)) => c.group.is_none() && c.city == *id,
                    (Target::Group(g), Some(c)) => c.group.as_ref() == Some(g),
                    _ => false,
                };
                self.connects(sub, tick(in_use), label, t.clone(), label.clone());
            }
            sub

        }
    }

    /// One region's countries, in columns. `here` is the country and
    /// city in use (0: none). Returns the menu and whether the country
    /// in use is in it; nothing for a region with no countries.
    unsafe fn region(&mut self, countries: &[crate::net::Country], index: usize, here: (u64, u64)) -> Option<(HMENU, bool)> {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            let in_region = || countries.iter().filter(|c| c.region == index);
            let rows = rows_per_column(in_region().count());
            let sub = CreatePopupMenu();
            let mut region_in_use = false;
            let mut n = 0;
            let virtual_countries = crate::net::virtual_countries();
            for c in in_region() {
                // Said before the choice is made: such a country's servers
                // are registered there and run somewhere else.
                let shown = if virtual_countries.get(&c.id) == Some(&true) { format!("{} (virtual)", c.name) } else { c.name.clone() };
                let column = if n > 0 && n % rows == 0 { self.column_break } else { 0 };
                n += 1;
                let in_use = here.0 != 0 && c.id == here.0;
                region_in_use |= in_use;
                if c.cities.len() > 1 {
                    // A country with a choice of cities: hovering opens the
                    // cities; clicking the country itself connects to Nord's
                    // recommendation in it (see `menu_filter`).
                    self.country_clicks.push((sub as usize, n as i32 - 1, Target::Country(c.id), c.name.clone()));
                    let cities = self.cities(c, if in_use { here.1 } else { 0 });
                    AppendMenuW(sub, MF_POPUP | column | tick(in_use), cities as usize, wide(&shown).as_ptr());
                } else {
                    self.connects(sub, column | tick(in_use), &shown, Target::Country(c.id), c.name.clone());
                }
            }
            if n == 0 {
                DestroyMenu(sub);
                return None;
            }
            condense(sub, rows);
            Some((sub, region_in_use))

        }
    }

    /// One country's cities, in columns (the United States has 55).
    /// `here_city` is the city in use if it is in this country, or 0.
    unsafe fn cities(&mut self, country: &crate::net::Country, here_city: u64) -> HMENU {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            let cities = CreatePopupMenu();
            let rows = rows_per_column(country.cities.len());
            for (row, city) in country.cities.iter().enumerate() {
                let column = if row > 0 && row % rows == 0 { self.column_break } else { 0 };
                let shown = city.shown();
                self.connects(cities, column | tick(here_city != 0 && city.id == here_city), &shown, Target::City(city.id), format!("{}, {shown}", country.name));
            }
            condense(cities, rows);
            cities

        }
    }

    /// The rows below the places: the kill switch, what to do when the
    /// server is lost, and the tray's own.
    /// "DNS": who is asked for names, to choose (each choice asks for an
    /// administrator, as changing an adapter's DNS servers does in
    /// Windows itself), and below that what is known of how it goes.
    unsafe fn dns(&self, menu: HMENU, dns: Option<&crate::proto::DnsStatus>, kill_switch_engaged: bool) {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            let sub = CreatePopupMenu();
            let choice = dns.map_or("", |d| d.choice.as_str());
            for (i, (word, label)) in crate::proto::DNS_CHOICES.iter().enumerate() {
                if *word == choice {
                    // The one in force: ticked, and a click on it does
                    // nothing (no number of its own), so it asks for no
                    // administrator and carries no shield. The shield
                    // sits where the tick would, so a row has one or
                    // the other (asked 2026-11-30: "can't tell which
                    // items are selected").
                    Self::row(sub, MF_STRING | MF_CHECKED, 0, label);
                } else {
                    Self::row(sub, MF_STRING, ID_DNS + i, label);
                    asks_for_admin(sub, ID_DNS + i);
                }
            }
            if choice == crate::proto::DNS_CUSTOM {
                // An administrator wrote a resolver into data\options; the
                // rows above cannot change it, and the service says so.
                Self::row(sub, MF_STRING | MF_GRAYED | MF_CHECKED, 0, "Set in data\\options (dns_over_https)");
            }
            Self::line(sub);
            for row in dns.map(|d| d.rows(kill_switch_engaged)).unwrap_or_default() {
                Self::row(sub, MF_STRING | MF_GRAYED, 0, &row);
            }
            Self::row(menu, MF_POPUP | self.offline, sub as usize, "DNS");
        }
    }

    unsafe fn settings(&self, menu: HMENU, kill_switch: bool, recover: bool) {
        // SAFETY: the caller's part is in this function's own contract;
        // everything below is calls to Windows on the handles it was given.
        unsafe {
            // The shield takes the place of the tick, so the state is said
            // in words.
            Self::row(menu, MF_STRING | self.offline, ID_KILL_SWITCH, if kill_switch { "Kill switch: on" } else { "Kill switch: off" });
            asks_for_admin(menu, ID_KILL_SWITCH);
            let stops = CreatePopupMenu();
            Self::row(stops, MF_STRING | tick(!recover), ID_STAY, "Keep trying");
            Self::row(stops, MF_STRING | tick(recover), ID_RECOVER, "Move to similar (30 s)");
            CheckMenuRadioItem(stops, 0, 1, if recover { 1 } else { 0 }, MF_BYPOSITION);
            Self::row(menu, MF_POPUP | self.offline, stops as usize, "On server loss");
            Self::line(menu);
            Self::row(menu, MF_STRING | tick(crate::starts_at_sign_in()), ID_AUTOSTART, "Start at sign-in");
            Self::row(menu, MF_STRING, ID_LOG, "Open log");
            Self::row(menu, MF_STRING, ID_QUIT, "Close icon (VPN stays)");

        }
    }
}

/// Show the menu at the pointer and wait for a choice. Returns the id
/// chosen, or 0. While it is open the status rows are kept fresh and
/// clicks on countries are watched for (`menu_filter`).
unsafe fn track(hwnd: HWND, menu: HMENU, country_clicks: &[(usize, i32, Target, String)]) -> usize {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let mut at = POINT { x: 0, y: 0 };
        GetCursorPos(&mut at);
        // Without this the menu does not close when the user clicks away.
        SetForegroundWindow(hwnd);
        if let Ok(mut spots) = SUBMENU_ENTRIES.lock() {
            *spots = country_clicks.iter().map(|(menu, position, _, _)| (*menu, *position)).collect();
        }
        CLICKED_ENTRY.store(usize::MAX, Ordering::Relaxed);
        let hook = SetWindowsHookExW(WH_MSGFILTER, Some(menu_filter), std::ptr::null_mut(), GetCurrentThreadId());
        // While the menu is open: a fresh round trip every second, and the
        // status rows follow (`WM_TIMER`, `WM_STATE`).
        OPEN_MENU.store(menu, Ordering::Relaxed);
        SetTimer(hwnd, LOOKING_TIMER, 1000, None);
        send(Command::Probe);
        let chosen = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, at.x, at.y, 0, hwnd, std::ptr::null());
        KillTimer(hwnd, LOOKING_TIMER);
        OPEN_MENU.store(std::ptr::null_mut(), Ordering::Relaxed);
        trim_soon();
        if !hook.is_null() {
            UnhookWindowsHookEx(hook);
        }
        PostMessageW(hwnd, WM_NULL, 0, 0);
        chosen as usize
    }
}

/// The service's log in Windows' own Notepad, by full path. As the
/// user when the user may read it; otherwise Windows asks for an
/// administrator's approval and Notepad runs as that administrator
/// (the log is readable by administrators only, unless an administrator has
/// set otherwise).
fn open_log(hwnd: HWND) {
    let mut system = [0u16; 260];
    // SAFETY: the buffer length is passed; the result is NUL-terminated.
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if n > 0 && n < system.len() {
        let notepad = wide(&format!("{}\\notepad.exe", String::from_utf16_lossy(&system[..n])));
        let argument = wide(&format!("\"{}\"", crate::log::path().to_string_lossy()));
        // SAFETY: NUL-terminated strings that outlive the call.
        let verb = if std::fs::File::open(crate::log::path()).is_ok() { "open" } else { "runas" };
        // SAFETY: NUL-terminated strings that outlive the call.
        unsafe { ShellExecuteW(hwnd, wide(verb).as_ptr(), notepad.as_ptr(), argument.as_ptr(), std::ptr::null(), SW_SHOWNORMAL) };
    }
}

fn show_menu(hwnd: HWND) {
    let Some(app) = APP.get() else { return };
    let (offline, status, session, kill_switch, countries, recent, current, recover, dns, kill_switch_engaged) = {
        let Ok(s) = app.shared.lock() else { return };
        // With no service to ask, the entries that need it are greyed.
        (if matches!(s.phase, Phase::NoService(_)) { MF_GRAYED } else { 0 }, status_rows(&s), s.session, s.kill_switch, s.countries.clone(), s.recent.clone(), s.current.clone(), s.recover, s.dns.clone(), s.kill_switch_engaged)
    };
    let has_key = app.shared.lock().map(|s| s.has_key).unwrap_or(true);
    if let Ok(mut table) = ROWS.lock() {
        table.clear();
    }
    DARK.store(FLUSH_MENU_THEMES.load(Ordering::Relaxed) != 0 && crate::apps_are_dark(), Ordering::Relaxed);
    // Between columns Windows can draw a line, but only a light one.
    let column_break = if DARK.load(Ordering::Relaxed) { MF_MENUBREAK } else { MF_MENUBARBREAK };
    let mut b = Building { targets: Vec::new(), country_clicks: Vec::new(), offline, column_break };
    // A tick on the region, country and city in use; a specialty
    // connection ticks its own entry instead.
    let (here, here_group) = match &current {
        Some(c) if c.group.is_none() => ((c.country, c.city), None),
        Some(c) => ((0, 0), c.group.clone()),
        None => ((0, 0), None),
    };
    // SAFETY: see `Building`; the window is ours.
    let chosen = unsafe {
        let menu = CreatePopupMenu();
        // The status: greyed rows at the top, rewritten while the menu
        // is open (`refresh_open_menu`). The menu is as wide as its
        // longest line, so each is kept short; the tooltip has the whole.
        for row in &status {
            Building::row(menu, MF_STRING | MF_GRAYED, 0, row);
        }
        if let Ok(mut shown) = STATUS_SHOWN.lock() {
            *shown = status.clone();
        }
        Building::line(menu);
        // The service has no key: the way to give it one comes first.
        // The places below stay, to be looked through; choosing one is
        // answered by the service, which begins nothing without a key.
        if !has_key && offline == 0 {
            Building::row(menu, MF_STRING, ID_KEY, "Give smuga your Nord &key...");
            Building::line(menu);
        }
        // "&" marks the key that picks a row while the menu is open: Q, D.
        b.connects(menu, 0, "&Quick connect", Target::Fastest, "fastest server".into());
        // No row for "ask Nord again" (there was one, 2026-11-29 to 30):
        // the service asks by itself on a network it has not asked from
        // (`position.rs` there), and `smuga connect --refresh` remains.
        if !recent.is_empty() {
            let sub = b.recent(&recent, &current);
            Building::row(menu, MF_POPUP, sub as usize, "Recent");
        }
        Building::row(menu, MF_STRING | if session { 0 } else { MF_GRAYED }, ID_DISCONNECT, "&Disconnect");
        Building::line(menu);
        if countries.is_empty() {
            Building::row(menu, MF_STRING | MF_GRAYED, 0, "(server list not loaded)");
        }
        for (index, region) in crate::net::REGIONS.iter().enumerate() {
            if let Some((sub, in_use)) = b.region(&countries, index, here) {
                Building::row(menu, MF_POPUP | tick(in_use), sub as usize, region);
            }
        }
        Building::line(menu);
        for (text, group) in [("Double VPN", "legacy_double_vpn"), ("Onion over VPN", "legacy_onion_over_vpn")] {
            b.connects(menu, tick(here_group.as_deref() == Some(group)), text, Target::Group(group.into()), text.into());
        }
        Building::row(menu, MF_STRING, ID_MAP, "Map...");
        Building::line(menu);
        b.dns(menu, dns.as_ref(), kill_switch_engaged);
        b.settings(menu, kill_switch, recover);

        let chosen = track(hwnd, menu, &b.country_clicks);
        DestroyMenu(menu);
        chosen
    };
    // A click on a country that has a list of cities.
    let clicked = CLICKED_ENTRY.swap(usize::MAX, Ordering::Relaxed);
    if let Some((_, _, target, label)) = b.country_clicks.into_iter().nth(clicked) {
        send(Command::Connect(target, label));
        return;
    }
    match chosen {
        ID_DISCONNECT => send(Command::Disconnect),
        ID_KILL_SWITCH => send(Command::KillSwitch(!kill_switch)),
        ID_AUTOSTART => crate::set_start_at_sign_in(!crate::starts_at_sign_in()),
        ID_KEY => crate::give_key(),
        ID_STAY => send(Command::Recover(false)),
        ID_RECOVER => send(Command::Recover(true)),
        id if (ID_DNS..ID_DNS + crate::proto::DNS_CHOICES.len()).contains(&id) => send(Command::Dns(crate::proto::DNS_CHOICES[id - ID_DNS].0.to_owned())),
        ID_MAP => crate::map::show(),
        ID_LOG => open_log(hwnd),
        ID_QUIT => send(Command::Quit),
        id if id >= ID_TARGET => {
            if let Some((target, label)) = b.targets.into_iter().nth(id - ID_TARGET) {
                send(Command::Connect(target, label));
            }
        }
        _ => {}
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        match message {
            WM_MEASUREITEM => {
                let item = &mut *(lparam as *mut MEASUREITEMSTRUCT);
                if item.CtlType == ODT_MENU {
                    measure_row(item);
                    return 1;
                }
                DefWindowProcW(hwnd, message, wparam, lparam)
            }
            WM_DRAWITEM => {
                let item = &*(lparam as *const DRAWITEMSTRUCT);
                if item.CtlType == ODT_MENU {
                    draw_row(item);
                    return 1;
                }
                DefWindowProcW(hwnd, message, wparam, lparam)
            }
            WM_TRAY => {
                // The status is always current (the service sends changes),
                // so the pointer passing over the icon costs nothing.
                let event = (lparam & 0xFFFF) as u32;
                // One menu at a time. While a menu is open Windows goes on
                // delivering messages to this function, so a second click on
                // the icon (or the same message posted by another program)
                // would start a second menu inside the first and replace the
                // first one's lists under it. Found in review, 2026-11-27.
                if (event == WM_RBUTTONUP || event == WM_LBUTTONUP) && !MENU_SHOWING.swap(true, Ordering::SeqCst) {
                    show_menu(hwnd);
                    MENU_SHOWING.store(false, Ordering::SeqCst);
                }
                0
            }
            WM_STATE => {
                // The worker leaves a message for the user in `notice`.
                let notice = APP.get().and_then(|a| a.shared.lock().ok()?.notice.take());
                let quit = APP.get().and_then(|a| Some(a.shared.lock().ok()?.quit)).unwrap_or(false);
                notify(hwnd, NIM_MODIFY, notice.as_deref());
                refresh_open_menu();
                crate::map::refresh();
                if quit {
                    // SAFETY: our own window.
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_TIMER if wparam == LOOKING_TIMER => {
                send(Command::Probe);
                0
            }
            WM_TRIM_SOON => {
                // Setting it again moves it later: one trim after the last.
                SetTimer(hwnd, TRIM_TIMER, 3000, None);
                0
            }
            WM_TIMER if wparam == TRIM_TIMER => {
                KillTimer(hwnd, TRIM_TIMER);
                // Not with the menu or the map open: they would only fault
                // everything straight back in.
                if OPEN_MENU.load(Ordering::Relaxed).is_null() && !crate::map::is_open() {
                    // Both sizes "all ones" is the documented way to say:
                    // remove as many pages as possible.
                    SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
                }
                0
            }
            // A setting changed; light or dark may be the one.
            WM_SETTINGCHANGE => {
                flush_menu_themes();
                DefWindowProcW(hwnd, message, wparam, lparam)
            }
            // Asked to close from outside (the installer does, before it
            // replaces this program): the same orderly path as Quit.
            WM_CLOSE => {
                send(Command::Quit);
                0
            }
            WM_DESTROY => {
                notify(hwnd, NIM_DELETE, None);
                // SAFETY: ends this thread's message loop.
                PostQuitMessage(0);
                0
            }
            // Explorer restarted: the icon has to be added again.
            m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
                notify(hwnd, NIM_ADD, None);
                0
            }
            // SAFETY: default handling for everything else.
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }
}

/// Create the icon and run the message loop until Quit.
pub(crate) fn run(commands: Sender<Command>, shared: Arc<Mutex<Shared>>) -> anyhow::Result<()> {
    let _ = APP.set(App { commands: Mutex::new(commands), shared });
    allow_dark_menus();
    let class = wide("smuga-tray-poc");
    // SAFETY: standard window-class registration and message loop; every
    // pointer passed outlives its call.
    unsafe {
        // One tray for each person signed in. A second (started from the
        // Start menu, or by `smuga key`, with one already there) would be
        // a second icon saying the same.
        if !FindWindowW(class.as_ptr(), std::ptr::null()).is_null() {
            crate::log::event("start", "a tray is already here for this session: this one ends");
            return Ok(());
        }
        let instance = GetModuleHandleW(std::ptr::null());
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(window_proc);
        wc.hInstance = instance;
        wc.lpszClassName = class.as_ptr();
        if RegisterClassW(&wc) == 0 {
            anyhow::bail!("could not register the window class");
        }
        TASKBAR_CREATED.store(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()), Ordering::Relaxed);
        // A hidden top-level window: it is never shown.
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            anyhow::bail!("could not create the window");
        }
        WINDOW.store(hwnd, Ordering::Relaxed);
        notify(hwnd, NIM_ADD, None);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        WINDOW.store(std::ptr::null_mut(), Ordering::Relaxed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(has_key: bool, phase: Phase) -> Shared {
        Shared { phase, session: false, at: None, current: None, kill_switch: true, kill_switch_engaged: false, recover: true, step: None, stats: None, located: None, dns: None, countries: Vec::new(), recent: Vec::new(), notice: None, has_key, quit: false }
    }

    /// A service with no key is said so among the status rows, where
    /// someone who has just installed smuga looks first; and nothing is
    /// claimed of a service that does not answer.
    #[test]
    fn a_service_with_no_key_is_said_so_in_the_status() {
        let says = |has_key, phase| status_rows(&state(has_key, phase)).iter().any(|row| row == NO_KEY_ROW);
        assert!(says(false, Phase::Disconnected));
        assert!(!says(true, Phase::Disconnected));
        assert!(!says(false, Phase::NoService("not asked yet".into())));
        // A row longer than this is cut short, and would not be found.
        assert!(NO_KEY_ROW.chars().count() <= 44);
    }
}
