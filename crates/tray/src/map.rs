//! A small world map in its own window: a dot per city with servers.
//!
//!   click          the cities within a radius of that point, nearest
//!                  first, in a list placed beside the radius, not on it
//!   double-click   on or near a dot: connect to that city
//!   wheel, pinch   zoom about the pointer (a touchpad pinch arrives as
//!                  Ctrl plus wheel), up to 8x
//!   drag           pan; east and west wrap around
//!   typing         find: places whose name holds what is typed are
//!                  ringed; Enter goes to the first; Backspace, Esc
//!   F5             time Nord's cities from here (the service does it,
//!                  and only while disconnected)
//!
//! **Where this computer is taken to be.** When the service has timed
//! Nord's cities from this network (`service/src/locate.rs`), each city
//! timed is drawn in the colour of its delay (under 10 ms, under 30,
//! under 100, more), and the near ones with a circle: a city that
//! answered in so many ms is within a hundred km for each of them, so
//! this computer is inside every circle drawn. The soonest city's
//! circle is the thick one. Circles wider than 6000 km are left out:
//! they say only "on this side of the world". Opening the map asks the
//! service to show what it has for this network; nothing is timed for
//! a window merely opened unless an administrator has set `find_city=timing`.
//!
//! A hollow dot is a virtual location: a city of a country whose
//! servers Nord registers there and runs somewhere else. Below the zoom
//! at which city names appear, countries are named by their codes.
//!
//! Distances are great-circle distances on a sphere, so a click near the
//! 180th meridian finds cities on both sides of it, and the circle drawn
//! for the radius is the true shape on this projection: it widens toward
//! the poles and wraps from one edge of the map to the other.
//!
//! The coasts, lakes, borders and states' lines are `land.bin`, 15 KB,
//! made by scripts/make_map.py from Natural Earth's public-domain 1:50m
//! data. States' lines are those of seven large countries with servers,
//! which is what that data has, and are drawn once zoomed in.
//! They are true to an eighth of a degree, which at 8x is a pixel and
//! a half at 96 dots per inch and three on a screen scaled to 200%:
//! zooming much further would show the simplification, not more coast.
//! Every border Natural Earth has is drawn alike, the disputed ones
//! too: the map takes no side.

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

use windows_sys::Win32::UI::{
    HiDpi::GetDpiForSystem,
    Input::KeyboardAndMouse::{GetDoubleClickTime, ReleaseCapture, SetCapture},
};

/// Size at 96 dots per inch; multiplied by the screen's scale.
const MAP_W: f64 = 560.0;
const MAP_H: f64 = 222.0;
/// The strip under the map that names the city under the pointer.
const BAR_H: f64 = 22.0;
/// The map shows these latitudes; nothing with servers lies outside them.
const LAT_TOP: f64 = 84.0;
const LAT_BOTTOM: f64 = -58.0;
const EARTH_RADIUS_KM: f64 = 6371.0;
/// The search radius grows through these until a city is found.
const RADII_KM: [f64; 4] = [400.0, 800.0, 1600.0, 3200.0];
const MENU_LIMIT: usize = 14;
const HOVER_PIXELS: f64 = 7.0;
/// How near a dot a double-click must land, at 96 dots per inch.
const REACH_PIXELS: f64 = 10.0;
const MAX_ZOOM: f64 = 8.0;
/// City names are drawn from this zoom up.
const LABEL_ZOOM: f64 = 2.5;
/// States' lines are drawn from this zoom up: at the whole world they
/// would only darken the countries that have them.
const STATE_ZOOM: f64 = LABEL_ZOOM;
const CLICK_TIMER: usize = 1;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (b as u32) << 16 | (g as u32) << 8 | r as u32
}
const SEA: u32 = rgb(22, 30, 42);
const LAND: u32 = rgb(66, 80, 94);
const BORDER: u32 = rgb(40, 50, 64);
/// Fainter than a border: nearer the land's colour.
const STATE_LINE: u32 = rgb(54, 66, 80);
const CITY: u32 = rgb(120, 190, 255);
const HERE: u32 = rgb(60, 200, 90);
const RING: u32 = rgb(255, 200, 60);
/// A timed city's colour, by its delay in tenths of a ms: under each
/// of these, and then more.
const DELAYS: [(u32, u32); 4] = [(100, rgb(90, 230, 120)), (300, rgb(200, 225, 90)), (1000, rgb(240, 170, 70)), (u32::MAX, rgb(215, 105, 95))];
/// Circles wider than this are not drawn.
const WIDEST_CIRCLE_KM: f64 = 6000.0;
/// There and back in glass: a hundred km for each ms (`locate.rs`).
const KM_PER_MS: f64 = 100.0;
const VK_F5: WPARAM = 0x74;
const BAR: u32 = rgb(14, 20, 28);
const TEXT: u32 = rgb(225, 230, 235);
const LABEL: u32 = rgb(170, 185, 200);

struct City {
    target: Target,
    label: String,
    /// The city alone, for the label on the map.
    name: String,
    lat: f64,
    lon: f64,
    /// One of the user's recent places.
    recent: bool,
    /// In a country all of whose servers are virtual.
    virtual_location: bool,
    /// The country's two-letter code.
    code: String,
}

/// What part of the world the window shows, and at what size.
#[derive(Clone, Copy)]
struct View {
    /// Map width and height and bar height, in pixels.
    w: i32,
    h: i32,
    bar: i32,
    /// Screen scale: 1.0 at 96 dots per inch.
    scale: f64,
    zoom: f64,
    /// The longitude and latitude at the middle of the map.
    cx: f64,
    cy: f64,
}

/// A difference of longitudes brought into -180..180.
fn wrap(degrees: f64) -> f64 {
    (degrees + 540.0).rem_euclid(360.0) - 180.0
}

impl View {
    fn new(scale: f64) -> Self {
        View {
            w: (MAP_W * scale).round() as i32,
            h: (MAP_H * scale).round() as i32,
            bar: (BAR_H * scale).round() as i32,
            scale,
            zoom: 1.0,
            cx: 0.0,
            cy: (LAT_TOP + LAT_BOTTOM) / 2.0,
        }
    }

    /// Pixels per degree, east-west and north-south.
    fn per_degree(&self) -> (f64, f64) {
        (f64::from(self.w) / 360.0 * self.zoom, f64::from(self.h) / (LAT_TOP - LAT_BOTTOM) * self.zoom)
    }

    /// The nearest copy of the point: the world repeats east and west.
    fn project(&self, lat: f64, lon: f64) -> POINT {
        // A position off the globe (from a damaged list of cities) is
        // drawn at its edge; unchecked, it overflowed the arithmetic on
        // the points.
        let (lat, lon) = (lat.clamp(-90.0, 90.0), lon.clamp(-180.0, 180.0));
        let (sx, sy) = self.per_degree();
        POINT {
            x: (f64::from(self.w) / 2.0 + wrap(lon - self.cx) * sx).round() as i32,
            y: (f64::from(self.h) / 2.0 + (self.cy - lat) * sy).round() as i32,
        }
    }

    fn unproject(&self, x: i32, y: i32) -> (f64, f64) {
        let (sx, sy) = self.per_degree();
        (
            self.cy - (f64::from(y) - f64::from(self.h) / 2.0) / sy,
            wrap(self.cx + (f64::from(x) - f64::from(self.w) / 2.0) / sx),
        )
    }

    /// Keep the view inside the latitudes we have; longitude wraps.
    fn settle(&mut self) {
        self.zoom = self.zoom.clamp(1.0, MAX_ZOOM);
        let half = (LAT_TOP - LAT_BOTTOM) / 2.0 / self.zoom;
        self.cy = self.cy.clamp(LAT_BOTTOM + half, LAT_TOP - half);
        self.cx = wrap(self.cx);
    }

    fn pixels(&self, at_96: f64) -> i32 {
        (at_96 * self.scale).round() as i32
    }
}

struct Drag {
    /// Where the button went down, and the view's middle then.
    from: (i32, i32),
    cx: f64,
    cy: f64,
    moved: bool,
}

struct State {
    cities: Vec<City>,
    /// Each country's code, and the middle of its cities.
    codes: Vec<(String, f64, f64)>,
    /// What has been typed to find a place.
    find: String,
    view: View,
    /// Index of the city under the pointer.
    hover: Option<usize>,
    /// The last click: latitude, longitude, radius used.
    click: Option<(f64, f64, f64)>,
    drag: Option<Drag>,
    /// A click waiting to see whether it is the first half of a
    /// double-click.
    waiting: Option<(i32, i32)>,
    /// The button-up that ends a double-click is not a click.
    skip_up: bool,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static WINDOW: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
static REGISTERED: AtomicBool = AtomicBool::new(false);
/// Set while our own menu is open, so losing focus to it does not close the map.
static IN_MENU: AtomicBool = AtomicBool::new(false);

/// The outline, as (longitude, latitude) points.
struct Outline {
    /// Closed rings, filled.
    land: Vec<Vec<(f64, f64)>>,
    /// Closed rings filled as sea over the land and the lines that
    /// cross it: the Caspian, and lakes.
    water: Vec<Vec<(f64, f64)>>,
    /// Open lines, between countries.
    borders: Vec<Vec<(f64, f64)>>,
    /// Open lines, between the states of some large countries.
    states: Vec<Vec<(f64, f64)>>,
}

/// Decoded once from `land.bin`; scripts/make_map.py has the format.
fn coasts() -> &'static Outline {
    static OUTLINE: OnceLock<Outline> = OnceLock::new();
    OUTLINE.get_or_init(|| {
        let mut sections = shapes(include_bytes!("land.bin")).into_iter();
        let mut next = || sections.next().unwrap_or_default();
        Outline { land: next(), water: next(), borders: next(), states: next() }
    })
}

/// The sections of an outline file. A file cut short gives what came
/// before the cut; nothing is read past its end.
fn shapes(data: &[u8]) -> Vec<Vec<Vec<(f64, f64)>>> {
    let mut sections = Vec::new();
    let Some(&grid) = data.first() else { return sections };
    let grid = f64::from(grid.max(1));
    let place = |x: i32, y: i32| (f64::from(x) / grid - 180.0, 90.0 - f64::from(y) / grid);
    let mut o = 1;
    let u16_at = |o: usize| data.get(o..o + 2).map(|b| i32::from(u16::from_le_bytes([b[0], b[1]])));
    'file: while let Some(count) = u16_at(o) {
        o += 2;
        let mut section = Vec::new();
        for _ in 0..count {
            // The point count: seven bits to a byte, the low ones first.
            let (mut n, mut shift) = (0usize, 0);
            loop {
                let Some(&b) = data.get(o) else { break 'file };
                o += 1;
                n |= usize::from(b & 0x7f) << shift;
                shift += 7;
                if b < 0x80 || shift > 14 {
                    break;
                }
            }
            let (Some(mut x), Some(mut y)) = (u16_at(o), u16_at(o + 2)) else { break 'file };
            o += 4;
            let mut shape = vec![place(x, y)];
            for _ in 1..n {
                let Some(&b) = data.get(o) else { break 'file };
                o += 1;
                let (dx, dy) = if b == 0 {
                    let Some(d) = data.get(o..o + 2) else { break 'file };
                    o += 2;
                    (i32::from(d[0] as i8), i32::from(d[1] as i8))
                } else {
                    (i32::from(b >> 4) - 8, i32::from(b & 15) - 8)
                };
                x += dx;
                y += dy;
                shape.push(place(x, y));
            }
            section.push(shape);
        }
        sections.push(section);
    }
    sections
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
    (lat2.to_degrees(), wrap(lon2.to_degrees()))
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

/// The city whose dot is nearest the pointer, within `reach` pixels.
fn city_at(state: &State, x: i32, y: i32, reach: i32) -> Option<usize> {
    state
        .cities
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let p = state.view.project(c.lat, c.lon);
            (i, (p.x - x).pow(2) + (p.y - y).pow(2))
        })
        .filter(|(_, d2)| *d2 <= reach * reach)
        .min_by_key(|(_, d2)| *d2)
        .map(|(i, _)| i)
}

/// The colour for a delay.
fn delay_colour(tenths: u32) -> u32 {
    DELAYS.iter().find(|(under, _)| tenths < *under).map_or(DELAYS[DELAYS.len() - 1].1, |(_, colour)| *colour)
}

/// How far away, at most, a city that answered in this time can be.
fn reach_km(tenths: u32) -> f64 {
    f64::from(tenths) / 10.0 * KM_PER_MS
}

/// "3.5": a delay in tenths of a ms, written out.
fn ms(tenths: u32) -> String {
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// What the bar says of a search: when it was made, the soonest city,
/// how near that puts us, and how much was timed. `now` in seconds
/// since 1970.
fn located_text(located: &crate::proto::Located, cities: &[City], now: i64) -> String {
    let soonest = &located.timed[usize::from(located.soonest).min(located.timed.len() - 1)];
    // The city alone: the bar is one line, and this must fit it.
    let name = cities.iter().find(|c| c.target == Target::City(soonest.city)).map_or_else(|| format!("city {}", soonest.city), |c| c.name.clone());
    let ago = crate::proto::ago(now - located.when);
    if located.stale {
        // Old: say so first, and less of the rest.
        return format!("Timed {ago} and may be out of date: nearest {name}, {} ms.  F5: time again", ms(soonest.tenths));
    }
    format!(
        "Nearest, timed {ago}: {name}, {} ms (within {} km).  {} of {} timed{}.  F5: again",
        ms(soonest.tenths),
        reach_km(soonest.tenths).round(),
        located.timed.len(),
        located.of,
        if located.proven { "" } else { ", not all" }
    )
}

/// A circle of `radius` km about a place, as its true outline here.
unsafe fn circle(hdc: HDC, view: &View, lat: f64, lon: f64, radius: f64) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let half_world = (180.0 * view.per_degree().0) as i32;
        let mut previous: Option<POINT> = None;
        for p in outline(view, lat, lon, radius) {
            // A jump of half the world is the outline crossing to the
            // other copy: lift the pen instead of drawing across.
            if let Some(q) = previous.filter(|q| (q.x - p.x).abs() < half_world) {
                MoveToEx(hdc, q.x, q.y, std::ptr::null_mut());
                LineTo(hdc, p.x, p.y);
            }
            previous = Some(p);
        }
    }
}

/// The radius outline as points on the map, for drawing and for keeping
/// the list off it.
fn outline(view: &View, lat: f64, lon: f64, radius: f64) -> Vec<POINT> {
    (0..=90).map(|step| destination((lat, lon), f64::from(step) * 4.0, radius)).map(|(a, b)| view.project(a, b)).collect()
}

unsafe fn dot(hdc: HDC, at: POINT, radius: i32) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        Ellipse(hdc, at.x - radius, at.y - radius, at.x + radius + 1, at.y + radius + 1);
    }
}

/// The cities that what was typed could mean: the text is in "Country,
/// City", or is the country's two-letter code. None while nothing is
/// typed.
fn found(state: &State) -> Vec<usize> {
    let wanted = state.find.trim().to_lowercase();
    if wanted.is_empty() {
        return Vec::new();
    }
    state.cities.iter().enumerate().filter(|(_, c)| c.label.to_lowercase().contains(&wanted) || c.code.to_lowercase() == wanted).map(|(i, _)| i).collect()
}

/// Draw everything into `hdc`: the map, then the bar under it. `here`
/// is where the server in use is; `located`, the service's last search
/// for the near city.
unsafe fn draw(hdc: HDC, here: Option<(f64, f64)>, located: Option<&crate::proto::Located>) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let Ok(guard) = STATE.lock() else { return };
        let Some(state) = guard.as_ref() else { return };
        let view = state.view;

        let fill = |rect: RECT, colour: u32| {
            let brush = CreateSolidBrush(colour);
            FillRect(hdc, &rect, brush);
            DeleteObject(brush);
        };
        fill(RECT { left: 0, top: 0, right: view.w, bottom: view.h }, SEA);
        // Keep the map's drawing out of the bar.
        IntersectClipRect(hdc, 0, 0, view.w, view.h);

        let null_pen = GetStockObject(NULL_PEN);
        let old_pen = SelectObject(hdc, null_pen);
        let land_brush = CreateSolidBrush(LAND);
        let old_brush = SelectObject(hdc, land_brush);
        let (sx, sy) = view.per_degree();
        let (mid_x, mid_y) = (f64::from(view.w) / 2.0, f64::from(view.h) / 2.0);
        // The world repeats east and west: draw each shape where it falls
        // and one turn either side, and let the window clip. A shape is
        // drawn if a point of it is in the window, or it spans the window.
        let placed = |shape: &[(f64, f64)], turn: f64| -> Option<Vec<POINT>> {
            let points: Vec<POINT> = shape
                .iter()
                .map(|&(lon, lat)| POINT {
                    x: (mid_x + (lon - view.cx + turn) * sx).round() as i32,
                    y: (mid_y + (view.cy - lat) * sy).round() as i32,
                })
                .collect();
            let seen = points.iter().any(|p| p.x >= 0 && p.x < view.w)
                || points.iter().any(|p| p.x < 0) && points.iter().any(|p| p.x >= view.w);
            seen.then_some(points)
        };
        let coasts = coasts();
        let filled = |rings: &[Vec<(f64, f64)>]| {
            for ring in rings {
                for turn in [-360.0, 0.0, 360.0] {
                    if let Some(points) = placed(ring, turn) {
                        Polygon(hdc, points.as_ptr(), points.len() as i32);
                    }
                }
            }
        };
        let lined = |lines: &[Vec<(f64, f64)>]| {
            for line in lines {
                for turn in [-360.0, 0.0, 360.0] {
                    if let Some(points) = placed(line, turn) {
                        Polyline(hdc, points.as_ptr(), points.len() as i32);
                    }
                }
            }
        };
        // Land; the lines on it, states' only once zoomed in; then water,
        // which covers the lines that cross a lake.
        filled(&coasts.land);
        let state_pen = CreatePen(PS_SOLID, 1, STATE_LINE);
        if view.zoom >= STATE_ZOOM {
            SelectObject(hdc, state_pen);
            lined(&coasts.states);
        }
        let border_pen = CreatePen(PS_SOLID, 1, BORDER);
        SelectObject(hdc, border_pen);
        lined(&coasts.borders);
        SelectObject(hdc, null_pen);
        let sea_brush = CreateSolidBrush(SEA);
        SelectObject(hdc, sea_brush);
        filled(&coasts.water);

        let small = view.pixels(if view.zoom >= 2.0 { 3.0 } else { 2.0 });
        let city_brush = CreateSolidBrush(CITY);
        SelectObject(hdc, city_brush);
        for city in state.cities.iter().filter(|c| !c.virtual_location) {
            dot(hdc, view.project(city.lat, city.lon), small);
        }
        // Hollow: registered there, running elsewhere.
        let hollow_pen = CreatePen(PS_SOLID, view.pixels(1.0).max(1), CITY);
        SelectObject(hdc, hollow_pen);
        SelectObject(hdc, GetStockObject(NULL_BRUSH));
        for city in state.cities.iter().filter(|c| c.virtual_location) {
            dot(hdc, view.project(city.lat, city.lon), small);
        }
        // What was typed for: ringed.
        let found = found(state);
        let found_pen = CreatePen(PS_SOLID, view.pixels(2.0).max(1), RING);
        SelectObject(hdc, found_pen);
        for city in found.iter().filter_map(|i| state.cities.get(*i)) {
            dot(hdc, view.project(city.lat, city.lon), small + view.pixels(4.0));
        }
        // A ring round the user's recent places.
        let ring_pen = CreatePen(PS_SOLID, view.pixels(1.0).max(1), TEXT);
        SelectObject(hdc, ring_pen);
        SelectObject(hdc, GetStockObject(NULL_BRUSH));
        for city in state.cities.iter().filter(|c| c.recent) {
            dot(hdc, view.project(city.lat, city.lon), small + view.pixels(3.0));
        }
        // The cities timed from here: a circle for each near one, then a
        // dot in the colour of its delay, the soonest last and largest.
        if let Some(located) = located {
            let place = |t: &crate::proto::TimedCity| (f64::from(t.lat) / 100.0, f64::from(t.lon) / 100.0);
            SelectObject(hdc, GetStockObject(NULL_BRUSH));
            for (i, timed) in located.timed.iter().enumerate().filter(|(_, t)| reach_km(t.tenths) <= WIDEST_CIRCLE_KM) {
                // An old search's circles are dotted: where the computer
                // was taken to be, some while ago. (Windows dots only a
                // line one pixel wide, so the soonest is not thick then.)
                let width = if i == usize::from(located.soonest) { 2.0 } else { 1.0 };
                let pen = match located.stale {
                    true => CreatePen(PS_DOT, 1, delay_colour(timed.tenths)),
                    false => CreatePen(PS_SOLID, view.pixels(width).max(1), delay_colour(timed.tenths)),
                };
                SelectObject(hdc, pen);
                let (lat, lon) = place(timed);
                circle(hdc, &view, lat, lon, reach_km(timed.tenths));
                SelectObject(hdc, null_pen);
                DeleteObject(pen);
            }
            let edge = CreatePen(PS_SOLID, view.pixels(1.0).max(1), TEXT);
            for (i, timed) in located.timed.iter().enumerate() {
                let soonest = i == usize::from(located.soonest);
                let brush = CreateSolidBrush(delay_colour(timed.tenths));
                SelectObject(hdc, brush);
                SelectObject(hdc, if soonest { edge } else { null_pen });
                let (lat, lon) = place(timed);
                dot(hdc, view.project(lat, lon), small + view.pixels(if soonest { 3.0 } else { 1.0 }));
                SelectObject(hdc, GetStockObject(NULL_BRUSH));
                DeleteObject(brush);
            }
            SelectObject(hdc, null_pen);
            DeleteObject(edge);
        }
        SelectObject(hdc, null_pen);
        let here_brush = CreateSolidBrush(HERE);
        if let Some((lat, lon)) = here {
            SelectObject(hdc, here_brush);
            dot(hdc, view.project(lat, lon), view.pixels(5.0));
        }
        let hover_brush = CreateSolidBrush(TEXT);
        if let Some(city) = state.hover.and_then(|i| state.cities.get(i)) {
            SelectObject(hdc, hover_brush);
            dot(hdc, view.project(city.lat, city.lon), view.pixels(4.0));
        }

        let font = CreateFontW(-view.pixels(12.0), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, wide("Segoe UI").as_ptr());
        let old_font = SelectObject(hdc, font);
        SetBkMode(hdc, TRANSPARENT as i32);

        // Country codes until the cities' names take over.
        if view.zoom < LABEL_ZOOM {
            SetTextColor(hdc, LABEL);
            let mut taken: Vec<RECT> = Vec::new();
            for (code, lat, lon) in &state.codes {
                let p = view.project(*lat, *lon);
                if p.x < 0 || p.x >= view.w || p.y < 0 || p.y >= view.h {
                    continue;
                }
                let text: Vec<u16> = code.encode_utf16().collect();
                let mut size = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
                GetTextExtentPoint32W(hdc, text.as_ptr(), text.len() as i32, &mut size);
                let (left, top) = (p.x + small + view.pixels(2.0), p.y - size.cy / 2);
                let rect = RECT { left, top, right: left + size.cx, bottom: top + size.cy };
                if taken.iter().any(|t| rect.left < t.right && t.left < rect.right && rect.top < t.bottom && t.top < rect.bottom) {
                    continue;
                }
                TextOutW(hdc, left, top, text.as_ptr(), text.len() as i32);
                taken.push(rect);
            }
        }
        // City names once zoomed in; a name that would overlap one already
        // drawn is left out.
        if view.zoom >= LABEL_ZOOM {
            SetTextColor(hdc, LABEL);
            let mut taken: Vec<RECT> = Vec::new();
            for city in &state.cities {
                let p = view.project(city.lat, city.lon);
                if p.x < 0 || p.x >= view.w || p.y < 0 || p.y >= view.h {
                    continue;
                }
                let text: Vec<u16> = city.name.encode_utf16().collect();
                let mut size = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
                GetTextExtentPoint32W(hdc, text.as_ptr(), text.len() as i32, &mut size);
                let left = p.x + small + view.pixels(3.0);
                let top = p.y - size.cy / 2;
                let rect = RECT { left, top, right: left + size.cx, bottom: top + size.cy };
                if taken.iter().any(|t| rect.left < t.right && t.left < rect.right && rect.top < t.bottom && t.top < rect.bottom) {
                    continue;
                }
                TextOutW(hdc, left, top, text.as_ptr(), text.len() as i32);
                taken.push(rect);
            }
        }

        // The search radius, as its true outline on this projection.
        if let Some((lat, lon, radius)) = state.click {
            let pen = CreatePen(PS_SOLID, view.pixels(1.0).max(1), RING);
            SelectObject(hdc, pen);
            circle(hdc, &view, lat, lon, radius);
            SelectObject(hdc, null_pen);
            DeleteObject(pen);
        }

        SelectClipRgn(hdc, std::ptr::null_mut());
        fill(RECT { left: 0, top: view.h, right: view.w, bottom: view.h + view.bar }, BAR);
        let text = match state.hover.and_then(|i| state.cities.get(i)) {
            _ if !state.find.is_empty() => {
                let names: Vec<&str> = found.iter().filter_map(|i| state.cities.get(*i)).map(|c| c.label.as_str()).take(3).collect();
                match found.len() {
                    0 => format!("Find: {}   nothing by that name", state.find),
                    n => format!("Find: {}   {}{}   Enter goes there", state.find, names.join("; "), if n > 3 { format!("; and {} more", n - 3) } else { String::new() }),
                }
            }
            Some(city) if city.virtual_location => format!("{}  (virtual: registered there, running elsewhere; double-click to connect)", city.label),
            Some(city) => match located.and_then(|l| l.timed.iter().find(|t| Target::City(t.city) == city.target)) {
                Some(timed) => format!("{}  {} ms from here, {} tried  (double-click to connect)", city.label, ms(timed.tenths), if timed.tries == 1 { "once".to_owned() } else { format!("{} times", timed.tries) }),
                None => format!("{}  (double-click to connect)", city.label),
            },
            None if state.cities.is_empty() => "No server list yet".to_owned(),
            None => match located {
                Some(located) => located_text(located, &state.cities, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)),
                None => "Click: nearby.  Scroll: zoom.  Drag: move.  Type: find.  F5: time cities.  Esc closes.".to_owned(),
            },
        };
        let w: Vec<u16> = text.encode_utf16().collect();
        SetTextColor(hdc, TEXT);
        TextOutW(hdc, view.pixels(8.0), view.h + view.pixels(3.0), w.as_ptr(), w.len() as i32);

        SelectObject(hdc, old_font);
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        for object in [land_brush, sea_brush, border_pen, state_pen, city_brush, here_brush, hover_brush] {
            DeleteObject(object);
        }
        DeleteObject(ring_pen);
        DeleteObject(hollow_pen);
        DeleteObject(found_pen);
        DeleteObject(font);
    }
}

fn pointer(lparam: LPARAM) -> (i32, i32) {
    (i32::from((lparam & 0xFFFF) as i16), i32::from(((lparam >> 16) & 0xFFFF) as i16))
}

/// A click on the map: draw the radius, then offer what lies inside it
/// in a list that keeps off the radius.
unsafe fn clicked(hwnd: HWND, x: i32, y: i32) {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        let (entries, keep_clear): (Vec<(Target, String, f64)>, RECT) = {
            let Ok(mut guard) = STATE.lock() else { return };
            let Some(state) = guard.as_mut() else { return };
            let view = state.view;
            let at = view.unproject(x, y);
            let (found, radius) = nearby(&state.cities, at);
            state.click = Some((at.0, at.1, radius));
            // The part of the outline that is on the map, as a box. Points on
            // the far copy of the world are not near the click and are left
            // out, so a radius across the 180th meridian does not claim the
            // whole width.
            let half_world = (180.0 * view.per_degree().0) as i32;
            let mut clear = RECT { left: x, top: y, right: x + 1, bottom: y + 1 };
            for p in outline(&view, at.0, at.1, radius) {
                if (p.x - x).abs() < half_world {
                    clear.left = clear.left.min(p.x);
                    clear.right = clear.right.max(p.x);
                    clear.top = clear.top.min(p.y);
                    clear.bottom = clear.bottom.max(p.y);
                }
            }
            clear.left = clear.left.max(0);
            clear.top = clear.top.max(0);
            clear.right = clear.right.min(view.w);
            clear.bottom = clear.bottom.min(view.h);
            let entries = found.iter().map(|&(i, d)| (state.cities[i].target.clone(), state.cities[i].label.clone(), d)).collect();
            (entries, clear)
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
        // In screen coordinates: where the list must not go, and the corner
        // it starts from (the right edge of the radius, level with the click).
        let mut corners = [POINT { x: keep_clear.left, y: keep_clear.top }, POINT { x: keep_clear.right, y: keep_clear.bottom }, POINT { x: keep_clear.right, y }];
        for corner in &mut corners {
            ClientToScreen(hwnd, corner);
        }
        let mut avoid: TPMPARAMS = std::mem::zeroed();
        avoid.cbSize = std::mem::size_of::<TPMPARAMS>() as u32;
        avoid.rcExclude = RECT { left: corners[0].x, top: corners[0].y, right: corners[1].x, bottom: corners[1].y };
        IN_MENU.store(true, Ordering::Relaxed);
        let chosen = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_VERTICAL, corners[2].x, corners[2].y, hwnd, &avoid) as usize;
        IN_MENU.store(false, Ordering::Relaxed);
        DestroyMenu(menu);
        if let Some((target, label, _)) = chosen.checked_sub(1).and_then(|i| entries.into_iter().nth(i)) {
            crate::tray::send(Command::Connect(target, label));
            DestroyWindow(hwnd);
        }
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: the caller's part is in this function's own contract;
    // everything below is calls to Windows on the handles it was given.
    unsafe {
        match message {
            WM_PAINT => {
                let size = STATE.lock().ok().and_then(|g| g.as_ref().map(|s| (s.view.w, s.view.h + s.view.bar)));
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let screen = BeginPaint(hwnd, &mut ps);
                if let Some((width, height)) = size {
                    // Draw off-screen and copy, so moving the pointer does not flicker.
                    let memory = CreateCompatibleDC(screen);
                    let bitmap = CreateCompatibleBitmap(screen, width, height);
                    let old = SelectObject(memory, bitmap);
                    let (here, located) = crate::tray::shared().and_then(|s| s.lock().ok().map(|s| (s.at, s.located.clone()))).unwrap_or_default();
                    draw(memory, here, located.as_ref());
                    BitBlt(screen, 0, 0, width, height, memory, 0, 0, SRCCOPY);
                    SelectObject(memory, old);
                    DeleteObject(bitmap);
                    DeleteDC(memory);
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_ERASEBKGND => 1,
            WM_LBUTTONDOWN => {
                let (x, y) = pointer(lparam);
                if let Ok(mut guard) = STATE.lock() {
                    if let Some(state) = guard.as_mut() {
                        state.drag = Some(Drag { from: (x, y), cx: state.view.cx, cy: state.view.cy, moved: false });
                    }
                }
                SetCapture(hwnd);
                0
            }
            WM_MOUSEMOVE => {
                let (x, y) = pointer(lparam);
                let changed = STATE.lock().is_ok_and(|mut guard| {
                    let Some(state) = guard.as_mut() else { return false };
                    let (sx, sy) = state.view.per_degree();
                    let slack = state.view.pixels(4.0);
                    if let Some(drag) = state.drag.as_mut() {
                        let (dx, dy) = (x - drag.from.0, y - drag.from.1);
                        if drag.moved || dx.abs() > slack || dy.abs() > slack {
                            drag.moved = true;
                            state.view.cx = drag.cx - f64::from(dx) / sx;
                            state.view.cy = drag.cy + f64::from(dy) / sy;
                            state.view.settle();
                            state.click = None;
                            return true;
                        }
                        return false;
                    }
                    let nearest = city_at(state, x, y, state.view.pixels(HOVER_PIXELS));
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
                ReleaseCapture();
                let (x, y) = pointer(lparam);
                // What this button-up is: the end of a drag or of a
                // double-click (nothing to do), or a click, which waits a
                // moment if a dot is in reach in case a second click follows.
                let action = STATE.lock().ok().and_then(|mut guard| {
                    let state = guard.as_mut()?;
                    let dragged = state.drag.take().is_some_and(|d| d.moved);
                    if std::mem::take(&mut state.skip_up) || dragged {
                        return None;
                    }
                    if !(0..state.view.w).contains(&x) || !(0..state.view.h).contains(&y) {
                        return None;
                    }
                    let in_reach = city_at(state, x, y, state.view.pixels(REACH_PIXELS)).is_some();
                    if in_reach {
                        state.waiting = Some((x, y));
                    }
                    Some(in_reach)
                });
                match action {
                    Some(true) => {
                        SetTimer(hwnd, CLICK_TIMER, GetDoubleClickTime().min(350), None);
                    }
                    Some(false) => clicked(hwnd, x, y),
                    None => {}
                }
                0
            }
            WM_LBUTTONDBLCLK => {
                KillTimer(hwnd, CLICK_TIMER);
                let (x, y) = pointer(lparam);
                let choice = STATE.lock().ok().and_then(|mut guard| {
                    let state = guard.as_mut()?;
                    state.waiting = None;
                    state.skip_up = true;
                    state.drag = None;
                    let city = &state.cities[city_at(state, x, y, state.view.pixels(REACH_PIXELS))?];
                    Some((city.target.clone(), city.label.clone()))
                });
                if let Some((target, label)) = choice {
                    crate::tray::send(Command::Connect(target, label));
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_TIMER if wparam == CLICK_TIMER => {
                KillTimer(hwnd, CLICK_TIMER);
                let waiting = STATE.lock().ok().and_then(|mut guard| guard.as_mut()?.waiting.take());
                if let Some((x, y)) = waiting {
                    clicked(hwnd, x, y);
                }
                0
            }
            WM_MOUSEWHEEL => {
                // The pointer comes in screen coordinates here. A touchpad
                // pinch arrives as this message with Ctrl held; both zoom.
                let mut at = POINT { x: i32::from((lparam & 0xFFFF) as i16), y: i32::from(((lparam >> 16) & 0xFFFF) as i16) };
                ScreenToClient(hwnd, &mut at);
                let notches = f64::from(((wparam >> 16) & 0xFFFF) as i16) / 120.0;
                if let Ok(mut guard) = STATE.lock() {
                    if let Some(state) = guard.as_mut() {
                        // Keep the place under the pointer under the pointer.
                        let under = state.view.unproject(at.x, at.y);
                        state.view.zoom = (state.view.zoom * 1.25f64.powf(notches)).clamp(1.0, MAX_ZOOM);
                        let (sx, sy) = state.view.per_degree();
                        state.view.cx = under.1 - (f64::from(at.x) - f64::from(state.view.w) / 2.0) / sx;
                        state.view.cy = under.0 + (f64::from(at.y) - f64::from(state.view.h) / 2.0) / sy;
                        state.view.settle();
                        state.click = None;
                    }
                }
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            // F5: have the cities timed from here.
            WM_KEYDOWN if wparam == VK_F5 => {
                crate::tray::send(Command::Locate(crate::proto::Seek::Anew));
                0
            }
            // Esc: first what was typed goes, then the map.
            WM_KEYDOWN if wparam == 0x1B => {
                let typed = STATE.lock().ok().and_then(|mut g| g.as_mut().map(|s| !std::mem::take(&mut s.find).is_empty())).unwrap_or(false);
                if typed {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                } else {
                    DestroyWindow(hwnd);
                }
                0
            }
            // Typing finds a place. Enter goes to the first found, near
            // enough for the cities' names to show.
            WM_CHAR => {
                if let Ok(mut guard) = STATE.lock() {
                    if let Some(state) = guard.as_mut() {
                        match char::from_u32(wparam as u32) {
                            Some('\u{8}') => {
                                state.find.pop();
                            }
                            Some('\r') => {
                                if let Some(city) = found(state).first().and_then(|i| state.cities.get(*i)) {
                                    state.view.cx = city.lon;
                                    state.view.cy = city.lat;
                                    state.view.zoom = state.view.zoom.max(3.0);
                                    state.view.settle();
                                }
                            }
                            Some(c) if (c.is_alphanumeric() || c == ' ' || c == ',' || c == '-') && state.find.chars().count() < 24 => state.find.push(c),
                            _ => {}
                        }
                    }
                }
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            // Clicking anywhere else closes the map, as a menu would.
            WM_ACTIVATE if (wparam & 0xFFFF) == 0 && !IN_MENU.load(Ordering::Relaxed) => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                KillTimer(hwnd, CLICK_TIMER);
                WINDOW.store(std::ptr::null_mut(), Ordering::Relaxed);
                // Nothing of the map outlives its window except the coast
                // outline (about 20 KB, decoded once) and this view state.
                if let Ok(mut state) = STATE.lock() {
                    *state = None;
                }
                crate::tray::trim_soon();
                0
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }
}

pub(crate) fn is_open() -> bool {
    !WINDOW.load(Ordering::Relaxed).is_null()
}

/// Redraw if open: the connection changed. Called on the tray's thread.
pub(crate) fn refresh() {
    let hwnd = WINDOW.load(Ordering::Relaxed);
    if !hwnd.is_null() {
        // SAFETY: our own window, on its own thread.
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
    }
}

/// A country's code and where to write it: at the city of its own
/// nearest the middle of them all, so that it sits on a dot and not in
/// the sea between two (the United States with Honolulu, say).
fn middle(country: &crate::net::Country) -> (String, f64, f64) {
    let n = country.cities.len().max(1) as f64;
    let (lat, lon) = country.cities.iter().fold((0.0, 0.0), |(a, b), c| (a + c.latitude / n, b + c.longitude / n));
    let nearest = country.cities.iter().min_by(|a, b| {
        let far = |c: &crate::net::CityInfo| (c.latitude - lat).powi(2) + (c.longitude - lon).powi(2);
        far(a).total_cmp(&far(b))
    });
    match nearest {
        Some(city) => (country.code.clone(), city.latitude, city.longitude),
        None => (country.code.clone(), lat, lon),
    }
}

/// Open the map near the pointer. Called on the tray's thread.
pub(crate) fn show() {
    if !WINDOW.load(Ordering::Relaxed).is_null() {
        return;
    }
    let virtual_countries = crate::net::virtual_countries();
    let codes: Vec<(String, f64, f64)> = crate::tray::shared()
        .and_then(|s| {
            let s = s.lock().ok()?;
            Some(s.countries.iter().filter(|c| !c.cities.is_empty()).map(|c| middle(c)).collect())
        })
        .unwrap_or_default();
    let cities: Vec<City> = crate::tray::shared()
        .and_then(|s| {
            let s = s.lock().ok()?;
            let recent: Vec<&Target> = s.recent.iter().map(|(t, _)| t).collect();
            Some(
                s.countries
                    .iter()
                    .flat_map(|c| {
                        let recent = &recent;
                        let virtual_location = virtual_countries.get(&c.id) == Some(&true);
                        c.cities.iter().map(move |city| {
                            let target = Target::City(city.id);
                            City {
                                virtual_location,
                                code: c.code.clone(),
                                recent: recent.contains(&&target),
                                target,
                                label: format!("{}, {}", c.name, city.shown()),
                                name: city.name.clone(),
                                lat: city.latitude,
                                lon: city.longitude,
                            }
                        })
                    })
                    .collect(),
            )
        })
        .unwrap_or_default();
    // SAFETY: no arguments. The program declared itself DPI-aware at
    // start, so this is the real figure and we draw at that size.
    let scale = f64::from(unsafe { GetDpiForSystem() }.clamp(96, 480)) / 96.0;
    let view = View::new(scale);
    if let Ok(mut state) = STATE.lock() {
        *state = Some(State { cities, codes, find: String::new(), view, hover: None, click: None, drag: None, waiting: None, skip_up: false });
    }
    let class = wide("smuga-tray-poc-map");
    // SAFETY: standard window creation on the thread that runs the message
    // loop; every pointer outlives its call.
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        if !REGISTERED.swap(true, Ordering::Relaxed) {
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.style = CS_DBLCLKS;
            wc.lpfnWndProc = Some(window_proc);
            wc.hInstance = instance;
            wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&wc);
        }
        // Above the pointer if there is room, inside the work area.
        let (width, height) = (view.w + 2, view.h + view.bar + 2);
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
    // What the service has for this network; it decides whether a
    // window merely opened is reason to time anything.
    crate::tray::send(Command::Locate(crate::proto::Seek::Kept));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A search as the service would report it, over the cities the
    /// program itself knows: (city, delay in tenths of a ms, tries).
    fn a_search(cities: &[City]) -> crate::proto::Located {
        let timed = [
            ("San Francisco", 35, 8),
            ("Tokyo", 1092, 1),
            ("Sydney", 1549, 1),
            ("London", 1402, 1),
            ("Johannesburg", 2793, 1),
            ("Santiago", 1608, 1),
            ("Dubai", 2518, 1),
            ("Boston", 743, 1),
            ("Los Angeles", 130, 8),
            ("Salt Lake City", 173, 8),
            ("Seattle", 225, 4),
            ("Phoenix", 235, 4),
            ("Denver", 288, 1),
            ("Vancouver", 306, 1),
        ]
        .iter()
        .enumerate()
        .filter_map(|(i, (name, tenths, tries))| {
            let city = cities.iter().find(|c| c.name == *name)?;
            let Target::City(id) = city.target else { return None };
            Some(crate::proto::TimedCity { city: id, lat: (city.lat * 100.0) as i16, lon: (city.lon * 100.0) as i16, tenths: *tenths, tries: *tries, round: if i < 8 { 1 } else { 2 } })
        })
        .collect();
        crate::proto::Located { when: 1_800_000_000, timed, soonest: 0, proven: true, of: 96, stale: false }
    }

    fn all_cities() -> Vec<City> {
        crate::net::stored()
            .0
            .iter()
            .flat_map(|c| {
                c.cities.iter().map(move |city| City {
                    target: Target::City(city.id),
                    label: format!("{}, {}", c.name, city.shown()),
                    name: city.name.clone(),
                    lat: city.latitude,
                    lon: city.longitude,
                    recent: false,
                    virtual_location: false,
                    code: c.code.clone(),
                })
            })
            .collect()
    }

    #[test]
    fn what_the_bar_says_of_a_search() {
        let cities = all_cities();
        let located = a_search(&cities);
        assert_eq!(located.timed.len(), 14, "the built-in list has these cities");
        let text = located_text(&located, &cities, 1_800_000_000 + 3 * 86_400 + 5);
        assert_eq!(text, "Nearest, timed 3 days ago: San Francisco, 3.5 ms (within 350 km).  14 of 96 timed.  F5: again");
        let old = crate::proto::Located { stale: true, ..located.clone() };
        assert_eq!(located_text(&old, &cities, 1_800_000_000 + 41 * 86_400), "Timed 41 days ago and may be out of date: nearest San Francisco, 3.5 ms.  F5: time again");
        // By tens: the colour of a delay, and how far it reaches.
        assert_eq!([0, 99, 100, 299, 300, 999, 1000, 50_000].map(delay_colour), [DELAYS[0].1, DELAYS[0].1, DELAYS[1].1, DELAYS[1].1, DELAYS[2].1, DELAYS[2].1, DELAYS[3].1, DELAYS[3].1]);
        assert_eq!((reach_km(35), reach_km(1092), ms(35), ms(1092), ms(0)), (350.0, 10_920.0, "3.5".into(), "109.2".into(), "0.0".into()));
        // A city the program does not know is still named somehow.
        let mut unknown = located.clone();
        unknown.timed[0].city = 1;
        assert!(located_text(&unknown, &cities, 1_800_000_000).starts_with("Nearest, timed just now: city 1, 3.5 ms"));
    }

    /// The map with a search on it, drawn as the window draws it. With
    /// SMUGA_MAP_PICTURES naming a folder, the pictures are left there
    /// to be looked at (`world.bmp`, `near.bmp`); without, this still
    /// runs every line of the drawing.
    #[test]
    fn a_search_is_drawn_on_the_map() {
        let cities = all_cities();
        let located = a_search(&cities);
        let soonest = (f64::from(located.timed[0].lat) / 100.0, f64::from(located.timed[0].lon) / 100.0);
        for (name, zoom, stale) in [("world", 1.0, false), ("near", 4.0, false), ("old", 4.0, true)] {
            let located = crate::proto::Located { stale, ..located.clone() };
            let mut view = View::new(2.0);
            (view.zoom, view.cy, view.cx) = (zoom, if zoom > 1.0 { soonest.0 } else { view.cy }, if zoom > 1.0 { soonest.1 } else { -60.0 });
            view.settle();
            *STATE.lock().unwrap() = Some(State { cities: all_cities(), codes: Vec::new(), find: String::new(), view, hover: None, click: None, drag: None, waiting: None, skip_up: false });
            let (width, height) = (view.w, view.h + view.bar);
            // SAFETY: a memory picture of our own, drawn into and read
            // within the size it was made with, and released.
            let pixels: Vec<u8> = unsafe {
                let memory = CreateCompatibleDC(std::ptr::null_mut());
                let mut info: BITMAPINFO = std::mem::zeroed();
                info.bmiHeader = BITMAPINFOHEADER { biSize: 40, biWidth: width, biHeight: -height, biPlanes: 1, biBitCount: 32, ..std::mem::zeroed() };
                let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
                let bitmap = CreateDIBSection(memory, &info, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
                assert!(!bitmap.is_null() && !bits.is_null());
                let old = SelectObject(memory, bitmap);
                draw(memory, Some(soonest), Some(&located));
                GdiFlush();
                let pixels = std::slice::from_raw_parts(bits.cast::<u8>(), (width * height * 4) as usize).to_vec();
                SelectObject(memory, old);
                DeleteObject(bitmap);
                DeleteDC(memory);
                pixels
            };
            // Something of each delay's colour is on it (blue, green, red, as stored).
            for (_, colour) in &DELAYS[..3] {
                let wanted = [(colour >> 16) as u8, (colour >> 8) as u8, *colour as u8];
                assert!(zoom > 1.0 || pixels.chunks(4).any(|p| p[..3] == wanted), "{name}: no pixel of colour {colour:06x}");
            }
            if let Some(folder) = std::env::var_os("SMUGA_MAP_PICTURES") {
                let mut file = Vec::with_capacity(54 + pixels.len());
                file.extend_from_slice(b"BM");
                file.extend_from_slice(&(54 + pixels.len() as u32).to_le_bytes());
                file.extend_from_slice(&[0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0]);
                file.extend_from_slice(&width.to_le_bytes());
                file.extend_from_slice(&(-height).to_le_bytes());
                file.extend_from_slice(&[1, 0, 32, 0]);
                file.extend_from_slice(&[0; 24]);
                file.extend_from_slice(&pixels);
                std::fs::write(std::path::Path::new(&folder).join(format!("{name}.bmp")), file).unwrap();
            }
        }
        *STATE.lock().unwrap() = None;
    }

    #[test]
    fn the_outline_is_read_whole() {
        let outline = coasts();
        // What scripts/make_map.py printed when it made the file.
        let all = [&outline.land, &outline.water, &outline.borders, &outline.states];
        assert_eq!(all.map(Vec::len), [204, 89, 168, 153]);
        assert_eq!(all.map(|shapes| shapes.iter().map(Vec::len).sum::<usize>()), [6608, 1006, 2545, 1310]);
        for shape in all.into_iter().flatten() {
            for &(lon, lat) in shape {
                assert!((-180.0..=180.0).contains(&lon) && (LAT_BOTTOM - 10.0..=90.0).contains(&lat), "{lon} {lat}");
            }
        }
    }

    #[test]
    fn an_outline_cut_short_is_read_as_far_as_it_goes() {
        let data: &[u8] = include_bytes!("land.bin");
        for cut in (0..data.len()).step_by(7) {
            let sections = shapes(&data[..cut]);
            assert!(sections.len() <= 4);
        }
        // Nonsense: every byte the same.
        for byte in [0u8, 0x7f, 0x80, 0xff] {
            let _ = shapes(&vec![byte; 4096]);
        }
    }
}
