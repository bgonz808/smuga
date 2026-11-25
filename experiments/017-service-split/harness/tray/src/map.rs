//! A small world map in its own window: a dot per city with servers.
//! Click anywhere and the cities within a radius of that point are offered
//! in a menu, nearest first.
//!
//! Distances are great-circle distances on a sphere, so a click near the
//! 180th meridian finds cities on both sides of it, and the circle drawn
//! for the radius is the true shape on this projection: it widens toward
//! the poles and wraps from one edge of the map to the other.
//!
//! The land outline is `land.bin`, 2.4 KB, made by scripts/make_map.py
//! from Natural Earth's public-domain 1:110m data.

use std::sync::{
    atomic::{AtomicBool, AtomicPtr, Ordering},
    Mutex, OnceLock,
};

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

use crate::{net::Target, tray::wide, Command};

const MAP_W: i32 = 560;
const MAP_H: i32 = 222;
/// The strip under the map that names the city under the pointer.
const BAR_H: i32 = 22;
/// The map shows these latitudes; nothing with servers lies outside them.
const LAT_TOP: f64 = 84.0;
const LAT_BOTTOM: f64 = -58.0;
const EARTH_RADIUS_KM: f64 = 6371.0;
/// The search radius grows through these until a city is found.
const RADII_KM: [f64; 4] = [400.0, 800.0, 1600.0, 3200.0];
const MENU_LIMIT: usize = 14;
const HOVER_PIXELS: i32 = 7;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (b as u32) << 16 | (g as u32) << 8 | r as u32
}
const SEA: u32 = rgb(22, 30, 42);
const LAND: u32 = rgb(66, 80, 94);
const CITY: u32 = rgb(120, 190, 255);
const HERE: u32 = rgb(60, 200, 90);
const RING: u32 = rgb(255, 200, 60);
const BAR: u32 = rgb(14, 20, 28);
const TEXT: u32 = rgb(225, 230, 235);

struct City {
    target: Target,
    label: String,
    lat: f64,
    lon: f64,
}

#[derive(Default)]
struct State {
    cities: Vec<City>,
    /// Index of the city under the pointer.
    hover: Option<usize>,
    /// The last click: latitude, longitude, radius used.
    click: Option<(f64, f64, f64)>,
}

static STATE: Mutex<State> = Mutex::new(State { cities: Vec::new(), hover: None, click: None });
static WINDOW: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
static REGISTERED: AtomicBool = AtomicBool::new(false);
/// Set while our own menu is open, so losing focus to it does not close the map.
static IN_MENU: AtomicBool = AtomicBool::new(false);

/// Rings of (longitude, latitude), decoded once from `land.bin`.
fn land() -> &'static Vec<Vec<(f64, f64)>> {
    static LAND_RINGS: OnceLock<Vec<Vec<(f64, f64)>>> = OnceLock::new();
    LAND_RINGS.get_or_init(|| {
        let data: &[u8] = include_bytes!("land.bin");
        let u16_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let mut rings = Vec::new();
        let mut o = 2;
        for _ in 0..u16_at(0).unwrap_or(0) {
            let (Some(n), Some(x), Some(y)) = (u16_at(o), u16_at(o + 2), u16_at(o + 4)) else { break };
            o += 6;
            let (mut x, mut y) = (i32::from(x), i32::from(y));
            let mut ring = vec![(f64::from(x) / 2.0 - 180.0, 90.0 - f64::from(y) / 2.0)];
            for _ in 1..n {
                let Some(d) = data.get(o..o + 2) else { break };
                o += 2;
                x += i32::from(d[0] as i8);
                y += i32::from(d[1] as i8);
                ring.push((f64::from(x) / 2.0 - 180.0, 90.0 - f64::from(y) / 2.0));
            }
            rings.push(ring);
        }
        rings
    })
}

fn project(lat: f64, lon: f64) -> POINT {
    POINT {
        x: ((lon + 180.0) / 360.0 * f64::from(MAP_W)).round() as i32,
        y: ((LAT_TOP - lat) / (LAT_TOP - LAT_BOTTOM) * f64::from(MAP_H)).round() as i32,
    }
}

fn unproject(x: i32, y: i32) -> (f64, f64) {
    (
        LAT_TOP - f64::from(y) / f64::from(MAP_H) * (LAT_TOP - LAT_BOTTOM),
        f64::from(x) / f64::from(MAP_W) * 360.0 - 180.0,
    )
}

/// Great-circle distance (haversine). Correct across the 180th meridian
/// and near the poles, where differences in longitude mean little.
fn distance_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat1, lat2) = (a.0.to_radians(), b.0.to_radians());
    let (dlat, dlon) = (lat2 - lat1, (b.1 - a.1).to_radians());
    let h = (dlat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (dlon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_KM * h.sqrt().min(1.0).asin()
}

/// The point `km` away from `from` in direction `bearing` (degrees), with
/// the longitude brought back into -180..180.
fn destination(from: (f64, f64), bearing: f64, km: f64) -> (f64, f64) {
    let (lat, lon, b, d) = (from.0.to_radians(), from.1.to_radians(), bearing.to_radians(), km / EARTH_RADIUS_KM);
    let lat2 = (lat.sin() * d.cos() + lat.cos() * d.sin() * b.cos()).asin();
    let lon2 = lon + (b.sin() * d.sin() * lat.cos()).atan2(d.cos() - lat.sin() * lat2.sin());
    (lat2.to_degrees(), (lon2.to_degrees() + 540.0).rem_euclid(360.0) - 180.0)
}

/// Cities within the smallest radius that contains any, nearest first,
/// and that radius.
fn nearby(cities: &[City], at: (f64, f64)) -> (Vec<(usize, f64)>, f64) {
    let mut all: Vec<(usize, f64)> = cities.iter().enumerate().map(|(i, c)| (i, distance_km(at, (c.lat, c.lon)))).collect();
    all.sort_by(|a, b| a.1.total_cmp(&b.1));
    for radius in RADII_KM {
        let inside: Vec<_> = all.iter().copied().take_while(|(_, d)| *d <= radius).take(MENU_LIMIT).collect();
        if !inside.is_empty() {
            return (inside, radius);
        }
    }
    (Vec::new(), RADII_KM[RADII_KM.len() - 1])
}

unsafe fn dot(hdc: HDC, at: POINT, radius: i32) {
    Ellipse(hdc, at.x - radius, at.y - radius, at.x + radius + 1, at.y + radius + 1);
}

/// Draw everything into `hdc`, which is MAP_W by MAP_H + BAR_H.
unsafe fn draw(hdc: HDC) {
    let Ok(state) = STATE.lock() else { return };
    let here = crate::tray::shared().and_then(|s| s.lock().ok()?.at);

    let fill = |rect: RECT, colour: u32| {
        let brush = CreateSolidBrush(colour);
        FillRect(hdc, &rect, brush);
        DeleteObject(brush);
    };
    fill(RECT { left: 0, top: 0, right: MAP_W, bottom: MAP_H }, SEA);

    let null_pen = GetStockObject(NULL_PEN);
    let old_pen = SelectObject(hdc, null_pen);
    let land_brush = CreateSolidBrush(LAND);
    let old_brush = SelectObject(hdc, land_brush);
    for ring in land() {
        let points: Vec<POINT> = ring.iter().map(|&(lon, lat)| project(lat, lon)).collect();
        Polygon(hdc, points.as_ptr(), points.len() as i32);
    }

    let city_brush = CreateSolidBrush(CITY);
    SelectObject(hdc, city_brush);
    for city in &state.cities {
        dot(hdc, project(city.lat, city.lon), 2);
    }
    let here_brush = CreateSolidBrush(HERE);
    if let Some((lat, lon)) = here {
        SelectObject(hdc, here_brush);
        dot(hdc, project(lat, lon), 5);
    }
    let hover_brush = CreateSolidBrush(TEXT);
    if let Some(city) = state.hover.and_then(|i| state.cities.get(i)) {
        SelectObject(hdc, hover_brush);
        dot(hdc, project(city.lat, city.lon), 4);
    }

    // The search radius, as its true outline on this projection.
    if let Some((lat, lon, radius)) = state.click {
        let pen = CreatePen(PS_SOLID, 1, RING);
        SelectObject(hdc, pen);
        let mut previous: Option<POINT> = None;
        for step in 0..=90 {
            let (plat, plon) = destination((lat, lon), f64::from(step) * 4.0, radius);
            let p = project(plat, plon);
            // A jump of more than half the map is the outline crossing
            // the 180th meridian: lift the pen instead of drawing across.
            if let Some(q) = previous.filter(|q| (q.x - p.x).abs() < MAP_W / 2) {
                MoveToEx(hdc, q.x, q.y, std::ptr::null_mut());
                LineTo(hdc, p.x, p.y);
            }
            previous = Some(p);
        }
        SelectObject(hdc, null_pen);
        DeleteObject(pen);
    }

    fill(RECT { left: 0, top: MAP_H, right: MAP_W, bottom: MAP_H + BAR_H }, BAR);
    let text = match state.hover.and_then(|i| state.cities.get(i)) {
        Some(city) => city.label.clone(),
        None if state.cities.is_empty() => "The server list is not loaded yet".to_owned(),
        None => "Click near where you want to connect. Esc closes.".to_owned(),
    };
    let w: Vec<u16> = text.encode_utf16().collect();
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, TEXT);
    let old_font = SelectObject(hdc, GetStockObject(DEFAULT_GUI_FONT));
    TextOutW(hdc, 8, MAP_H + 4, w.as_ptr(), w.len() as i32);

    SelectObject(hdc, old_font);
    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    for brush in [land_brush, city_brush, here_brush, hover_brush] {
        DeleteObject(brush);
    }
}

fn pointer(lparam: LPARAM) -> (i32, i32) {
    (i32::from((lparam & 0xFFFF) as i16), i32::from(((lparam >> 16) & 0xFFFF) as i16))
}

/// A click on the map: draw the radius, then offer what lies inside it.
unsafe fn clicked(hwnd: HWND, x: i32, y: i32) {
    let at = unproject(x, y);
    let entries: Vec<(Target, String, f64)> = {
        let Ok(mut state) = STATE.lock() else { return };
        let (found, radius) = nearby(&state.cities, at);
        state.click = Some((at.0, at.1, radius));
        found.iter().map(|&(i, d)| (state.cities[i].target.clone(), state.cities[i].label.clone(), d)).collect()
    };
    InvalidateRect(hwnd, std::ptr::null(), 0);
    UpdateWindow(hwnd);

    let menu = CreatePopupMenu();
    if entries.is_empty() {
        let text = wide(&format!("No servers within {:.0} km", RADII_KM[RADII_KM.len() - 1]));
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, text.as_ptr());
    }
    for (i, (_, label, km)) in entries.iter().enumerate() {
        AppendMenuW(menu, MF_STRING, i + 1, wide(&format!("{label}\t{km:.0} km")).as_ptr());
    }
    let mut cursor = POINT { x: 0, y: 0 };
    GetCursorPos(&mut cursor);
    IN_MENU.store(true, Ordering::Relaxed);
    let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, cursor.x, cursor.y, 0, hwnd, std::ptr::null()) as usize;
    IN_MENU.store(false, Ordering::Relaxed);
    DestroyMenu(menu);
    if let Some((target, label, _)) = chosen.checked_sub(1).and_then(|i| entries.into_iter().nth(i)) {
        crate::tray::send(Command::Connect(target, label));
        DestroyWindow(hwnd);
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let screen = BeginPaint(hwnd, &mut ps);
            // Draw off-screen and copy, so moving the pointer does not flicker.
            let memory = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, MAP_W, MAP_H + BAR_H);
            let old = SelectObject(memory, bitmap);
            draw(memory);
            BitBlt(screen, 0, 0, MAP_W, MAP_H + BAR_H, memory, 0, 0, SRCCOPY);
            SelectObject(memory, old);
            DeleteObject(bitmap);
            DeleteDC(memory);
            EndPaint(hwnd, &ps);
            0
        }
        WM_ERASEBKGND => 1,
        WM_MOUSEMOVE => {
            let (x, y) = pointer(lparam);
            let changed = STATE.lock().is_ok_and(|mut state| {
                let nearest = state
                    .cities
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let p = project(c.lat, c.lon);
                        (i, (p.x - x).pow(2) + (p.y - y).pow(2))
                    })
                    .filter(|(_, d2)| *d2 <= HOVER_PIXELS * HOVER_PIXELS)
                    .min_by_key(|(_, d2)| *d2)
                    .map(|(i, _)| i);
                let changed = nearest != state.hover;
                state.hover = nearest;
                changed
            });
            if changed {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_LBUTTONUP => {
            let (x, y) = pointer(lparam);
            if (0..MAP_W).contains(&x) && (0..MAP_H).contains(&y) {
                clicked(hwnd, x, y);
            }
            0
        }
        WM_KEYDOWN if wparam == 0x1B => {
            DestroyWindow(hwnd);
            0
        }
        // Clicking anywhere else closes the map, as a menu would.
        WM_ACTIVATE if (wparam & 0xFFFF) == 0 && !IN_MENU.load(Ordering::Relaxed) => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            WINDOW.store(std::ptr::null_mut(), Ordering::Relaxed);
            0
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}

/// Redraw if open: the connection changed. Called on the tray's thread.
pub(crate) fn refresh() {
    let hwnd = WINDOW.load(Ordering::Relaxed);
    if !hwnd.is_null() {
        // SAFETY: our own window, on its own thread.
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
    }
}

/// Open the map near the pointer. Called on the tray's thread.
pub(crate) fn show() {
    if !WINDOW.load(Ordering::Relaxed).is_null() {
        return;
    }
    let cities: Vec<City> = crate::tray::shared()
        .and_then(|s| {
            let s = s.lock().ok()?;
            Some(
                s.countries
                    .iter()
                    .flat_map(|c| {
                        c.cities.iter().map(move |city| City {
                            target: Target::City(city.id),
                            label: format!("{}, {}", c.name, city.name),
                            lat: city.latitude,
                            lon: city.longitude,
                        })
                    })
                    .collect(),
            )
        })
        .unwrap_or_default();
    if let Ok(mut state) = STATE.lock() {
        *state = State { cities, ..Default::default() };
    }
    let class = wide("smuga-tray-poc-map");
    // SAFETY: standard window creation on the thread that runs the message
    // loop; every pointer outlives its call.
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        if !REGISTERED.swap(true, Ordering::Relaxed) {
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(window_proc);
            wc.hInstance = instance;
            wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&wc);
        }
        // Above the pointer if there is room, inside the work area.
        let (width, height) = (MAP_W + 2, MAP_H + BAR_H + 2);
        let mut cursor = POINT { x: 0, y: 0 };
        GetCursorPos(&mut cursor);
        let mut work = RECT { left: 0, top: 0, right: 1280, bottom: 720 };
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work as *mut RECT as *mut _, 0);
        let x = (cursor.x - width / 2).clamp(work.left, (work.right - width).max(work.left));
        let above = cursor.y - height - 12;
        let y = if above >= work.top { above } else { (cursor.y + 12).min((work.bottom - height).max(work.top)) };
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            class.as_ptr(),
            wide("smuga map").as_ptr(),
            WS_POPUP | WS_BORDER,
            x,
            y,
            width,
            height,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            crate::log::event("error", "could not create the map window");
            return;
        }
        WINDOW.store(hwnd, Ordering::Relaxed);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
    }
}
