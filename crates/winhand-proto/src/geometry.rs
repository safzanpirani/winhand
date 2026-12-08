//! Mixed-DPI physical virtual-desktop geometry, bounds validation, and exact
//! `SendInput` (`MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`) coordinate normalization.

use serde::{Deserialize, Serialize};

/// Axis-aligned rectangle in physical virtual-desktop screen pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    #[must_use]
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn from_ltrb(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        let width = right.saturating_sub(left);
        let height = bottom.saturating_sub(top);
        Self {
            x: left,
            y: top,
            width: if width < 0 { 0 } else { width },
            height: if height < 0 { 0 } else { height },
        }
    }

    #[must_use]
    pub const fn right(&self) -> i32 {
        self.x.saturating_add(self.width)
    }

    #[must_use]
    pub const fn bottom(&self) -> i32 {
        self.y.saturating_add(self.height)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width <= 0 || self.height <= 0
    }

    #[must_use]
    pub const fn center(&self) -> Point {
        Point {
            x: self.x.saturating_add(self.width / 2),
            y: self.y.saturating_add(self.height / 2),
        }
    }

    #[must_use]
    pub const fn contains(&self, pt: Point) -> bool {
        !self.is_empty()
            && pt.x >= self.x
            && pt.x < self.right()
            && pt.y >= self.y
            && pt.y < self.bottom()
    }
}

/// Physical pixel coordinate in virtual-desktop space (may be negative on left/top monitors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    #[must_use]
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

/// Physical monitor metadata reported by `EnumDisplayMonitors` + `GetDpiForMonitor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub index: u32,
    pub device_name: String,
    pub is_primary: bool,
    pub bounds: Rect,
    pub work_area: Rect,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub scale: f32,
    pub orientation_deg: u16,
}

/// Bounding rectangle of the entire Windows virtual desktop (`SM_*VIRTUALSCREEN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDesktop {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

impl VirtualDesktop {
    #[must_use]
    pub const fn new(left: i32, top: i32, width: i32, height: i32) -> Self {
        Self {
            left,
            top,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn rect(&self) -> Rect {
        Rect::new(self.left, self.top, self.width, self.height)
    }
}

/// Geometry errors returned before injecting any Win32 pointer event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeometryError {
    EmptyVirtualDesktop,
    OutOfBounds { point: Point, desktop: Rect },
    EmptyImage,
}

impl std::fmt::Display for GeometryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyVirtualDesktop => write!(f, "virtual desktop dimensions must be positive"),
            Self::OutOfBounds { point, desktop } => write!(
                f,
                "point ({}, {}) is outside virtual desktop ({}, {} {}x{})",
                point.x, point.y, desktop.x, desktop.y, desktop.width, desktop.height
            ),
            Self::EmptyImage => write!(f, "capture dimensions must be positive"),
        }
    }
}

impl std::error::Error for GeometryError {}

/// Validate that a physical point sits inside the virtual desktop before calling
/// `SendInput` or `SetCursorPos` (Windows silently clamps out-of-bounds points).
pub fn validate_virtual_point(point: Point, desktop: VirtualDesktop) -> Result<(), GeometryError> {
    if desktop.width <= 0 || desktop.height <= 0 {
        return Err(GeometryError::EmptyVirtualDesktop);
    }
    let rect = desktop.rect();
    if !rect.contains(point) {
        return Err(GeometryError::OutOfBounds {
            point,
            desktop: rect,
        });
    }
    Ok(())
}

/// Validate that a physical point lies inside at least one active monitor rectangle
/// (rejects dead gaps between differently sized monitors inside the outer virtual rect).
pub fn validate_monitor_point(
    point: Point,
    desktop: VirtualDesktop,
    displays: &[DisplayInfo],
) -> Result<(), GeometryError> {
    validate_virtual_point(point, desktop)?;
    if !displays.is_empty() && !displays.iter().any(|d| d.bounds.contains(point)) {
        return Err(GeometryError::OutOfBounds {
            point,
            desktop: desktop.rect(),
        });
    }
    Ok(())
}

/// Convert a validated physical virtual-desktop pixel `(x, y)` into `[0, 65535]`
/// normalized coordinates for `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`.
///
/// Uses 64-bit integer arithmetic and divides by `(W - 1)` / `(H - 1)` so the first
/// and last pixel centers map cleanly onto `0` and `65535` without endpoint drift.
pub fn normalize_virtual_desktop_point(
    point: Point,
    desktop: VirtualDesktop,
) -> Result<(i32, i32), GeometryError> {
    validate_virtual_point(point, desktop)?;

    let dx = normalize_axis(point.x, desktop.left, desktop.width);
    let dy = normalize_axis(point.y, desktop.top, desktop.height);
    Ok((dx, dy))
}

fn normalize_axis(coord: i32, origin: i32, span: i32) -> i32 {
    if span <= 1 {
        return 0;
    }
    let rel = i64::from(coord) - i64::from(origin);
    let denom = i64::from(span) - 1;
    // Rounded integer division: (rel * 65535 + denom / 2) / denom
    let numer = rel * 65_535 + denom / 2;
    let clamped = (numer / denom).clamp(0, 65_535);
    clamped as i32
}

/// Map an image-relative pixel (e.g., from WGC capture or OCR word bounds) into physical
/// virtual-desktop screen pixels, accounting for any resize between captured image and target rect.
pub fn image_point_to_screen(
    image_pt: Point,
    capture_origin: Point,
    image_width: i32,
    image_height: i32,
    physical_width: i32,
    physical_height: i32,
) -> Result<Point, GeometryError> {
    if image_width <= 0 || image_height <= 0 || physical_width <= 0 || physical_height <= 0 {
        return Err(GeometryError::EmptyImage);
    }
    let sx = ((i64::from(image_pt.x) * i64::from(physical_width) + i64::from(image_width) / 2)
        / i64::from(image_width))
    .clamp(0, i64::from(physical_width - 1));
    let sy = ((i64::from(image_pt.y) * i64::from(physical_height) + i64::from(image_height) / 2)
        / i64::from(image_height))
    .clamp(0, i64::from(physical_height - 1));
    Ok(Point::new(
        capture_origin.x.saturating_add(sx as i32),
        capture_origin.y.saturating_add(sy as i32),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_single_monitor_endpoints_exactly() {
        let vd = VirtualDesktop::new(0, 0, 2560, 1440);
        assert_eq!(
            normalize_virtual_desktop_point(Point::new(0, 0), vd).unwrap(),
            (0, 0)
        );
        assert_eq!(
            normalize_virtual_desktop_point(Point::new(2559, 1439), vd).unwrap(),
            (65_535, 65_535)
        );
    }

    #[test]
    fn handles_negative_secondary_monitor_origins() {
        // Left 1920x1080 monitor at (-1920, 0) + primary 2560x1440 at (0, 0)
        let vd = VirtualDesktop::new(-1920, 0, 4480, 1440);
        assert_eq!(
            normalize_virtual_desktop_point(Point::new(-1920, 0), vd).unwrap(),
            (0, 0)
        );
        assert_eq!(
            normalize_virtual_desktop_point(Point::new(2559, 1439), vd).unwrap(),
            (65_535, 65_535)
        );
        let (dx, dy) = normalize_virtual_desktop_point(Point::new(0, 720), vd).unwrap();
        // 1920 / 4479 * 65535 ≈ 28092
        assert!((28_091..=28_093).contains(&dx));
        assert!((32_790..=32_792).contains(&dy));
    }

    #[test]
    fn rejects_out_of_bounds_points_before_send_input() {
        let vd = VirtualDesktop::new(0, 0, 2560, 1440);
        assert!(matches!(
            normalize_virtual_desktop_point(Point::new(2560, 100), vd),
            Err(GeometryError::OutOfBounds { .. })
        ));
        assert!(matches!(
            normalize_virtual_desktop_point(Point::new(-1, 100), vd),
            Err(GeometryError::OutOfBounds { .. })
        ));
    }

    #[test]
    fn handles_single_pixel_degenerate_desktop() {
        let vd = VirtualDesktop::new(10, 20, 1, 1);
        assert_eq!(
            normalize_virtual_desktop_point(Point::new(10, 20), vd).unwrap(),
            (0, 0)
        );
    }

    #[test]
    fn maps_scaled_capture_coordinates_to_physical_screen() {
        // 1280x720 downscaled capture of a 2560x1440 window at (-1920, 100)
        let pt = image_point_to_screen(
            Point::new(640, 360),
            Point::new(-1920, 100),
            1280,
            720,
            2560,
            1440,
        )
        .unwrap();
        assert_eq!(pt, Point::new(-640, 820));
    }
}
