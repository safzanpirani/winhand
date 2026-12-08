//! Hand-rolled Windows Graphics Capture (`CreateFreeThreaded` D3D11) with safe fallback
//! ladder (`WGC -> PrintWindow(PW_RENDERFULLCONTENT) -> optional GDI BitBlt`), RAII WGC
//! resource cleanup, checked capture dimensions, and pure-Rust JPEG/PNG encoding.

use crate::encode::{encode_bgra, is_likely_blank_bgra};
#[cfg(windows)]
use winhand_proto::geometry::Point;
use winhand_proto::geometry::Rect;
use winhand_proto::protocol::{CaptureRequest, ErrorCode, ResponsePayload, RpcError};

/// Hard safety limit on any single capture dimension (prevents OOM from malformed regions).
pub const MAX_CAPTURE_DIM: u32 = 8_192;

/// Capture coordinator.
#[derive(Debug, Default)]
pub struct CaptureEngine;

impl CaptureEngine {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Backends are never permanently poisoned globally by one dark window.
    #[must_use]
    pub fn degraded_backends(&self) -> Vec<String> {
        Vec::new()
    }

    /// Capability probe for Win10 2104+ `GraphicsCaptureSession.IsBorderRequired`.
    #[must_use]
    pub fn wgc_border_control_supported(&self) -> bool {
        #[cfg(windows)]
        {
            use windows::Foundation::Metadata::ApiInformation;
            use windows::core::HSTRING;
            ApiInformation::IsPropertyPresent(
                &HSTRING::from("Windows.Graphics.Capture.GraphicsCaptureSession"),
                &HSTRING::from("IsBorderRequired"),
            )
            .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Capture the requested window, monitor, or virtual-desktop region and return
    /// `(ResponsePayload::Capture, encoded_image_bytes)`.
    pub fn capture(&self, req: &CaptureRequest) -> Result<(ResponsePayload, Vec<u8>), RpcError> {
        #[cfg(windows)]
        {
            use windows::Win32::Graphics::Dwm::DwmFlush;
            let _ = unsafe { DwmFlush() };

            let mut last_err = String::new();

            if let Some(hwnd) = req.hwnd {
                if crate::dpi::is_window_hung(hwnd) {
                    return Err(RpcError::new(
                        ErrorCode::ProviderHung,
                        format!("window 0x{hwnd:x} is hung; skipping capture"),
                    )
                    .retryable(true));
                }

                // 1. Primary window-isolated GPU path: WGC CreateForWindow + CreateFreeThreaded.
                match wgc_capture_window(hwnd, req.hide_border, req.hide_cursor) {
                    Ok(raw) if !is_likely_blank_bgra(&raw.bgra) => {
                        return finish_encode("wgc_window", raw, req, Some(hwnd));
                    }
                    Ok(_) => last_err = "wgc_window returned blank/protected frame".into(),
                    Err(e) => last_err = format!("wgc_window: {e}"),
                }

                // 2. Window-isolated fallback: PrintWindow(PW_RENDERFULLCONTENT) under a watchdog,
                //    because PrintWindow sends WM_PRINT to the target and blocks if it stops pumping.
                match print_window_capture_with_watchdog(hwnd) {
                    Ok(raw) => return finish_encode("print_window", raw, req, Some(hwnd)),
                    Err(e) => last_err = format!("{last_err}; print_window: {e}"),
                }

                // Never silently return unrelated foreground desktop pixels for a window capture!
                if !req.allow_desktop_fallback {
                    return Err(RpcError::new(
                        ErrorCode::CaptureFailed,
                        format!(
                            "window-isolated capture failed ({last_err}); set allow_desktop_fallback=true to allow visible desktop BitBlt"
                        ),
                    ));
                }
            }

            // 3. Explicit monitor/region or opt-in desktop BitBlt fallback.
            let target_rect = resolve_gdi_rect(req)?;
            let raw = gdi_bitblt_capture(target_rect).map_err(|e| {
                RpcError::new(
                    ErrorCode::CaptureFailed,
                    format!("capture failed (prior={last_err}; bitblt={e})"),
                )
            })?;
            finish_encode("gdi_bitblt", raw, req, None)
        }

        #[cfg(not(windows))]
        {
            let _ = (req, encode_bgra, is_likely_blank_bgra);
            Err(RpcError::new(
                ErrorCode::Unsupported,
                "screen capture requires Windows",
            ))
        }
    }
}

/// Validate width and height before allocating pixel buffers.
pub fn validate_capture_dims(width: u32, height: u32) -> Result<usize, String> {
    if width == 0 || height == 0 {
        return Err("capture dimensions must be positive".into());
    }
    if width > MAX_CAPTURE_DIM || height > MAX_CAPTURE_DIM {
        return Err(format!(
            "capture dimensions {width}x{height} exceed safety limit {MAX_CAPTURE_DIM}x{MAX_CAPTURE_DIM}"
        ));
    }
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "capture byte length overflow".into())
}

#[cfg(windows)]
struct RawFrame {
    bgra: Vec<u8>,
    width: u32,
    height: u32,
    origin: Point,
    physical_rect: Rect,
}

#[cfg(windows)]
fn finish_encode(
    backend: &str,
    raw: RawFrame,
    req: &CaptureRequest,
    hwnd: Option<u64>,
) -> Result<(ResponsePayload, Vec<u8>), RpcError> {
    let bytes = encode_bgra(&raw.bgra, raw.width, raw.height, req.format, req.quality)
        .map_err(|e| RpcError::new(ErrorCode::CaptureFailed, e))?;
    let payload = ResponsePayload::Capture {
        backend: backend.to_string(),
        format: req.format,
        width: raw.width,
        height: raw.height,
        capture_origin: raw.origin,
        physical_rect: raw.physical_rect,
        bytes: bytes.len(),
        hwnd,
    };
    Ok((payload, bytes))
}

#[cfg(windows)]
struct WgcCleanup {
    pool: windows::Graphics::Capture::Direct3D11CaptureFramePool,
    session: Option<windows::Graphics::Capture::GraphicsCaptureSession>,
    token: Option<i64>,
}

#[cfg(windows)]
impl Drop for WgcCleanup {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            let _ = self.pool.RemoveFrameArrived(tok);
        }
        if let Some(session) = self.session.take() {
            let _ = session.Close();
        }
        let _ = self.pool.Close();
    }
}

/// Unmaps a mapped staging texture on every return path.
#[cfg(windows)]
struct UnmapGuard<'a> {
    ctx: &'a windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
    resource: &'a windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
}

#[cfg(windows)]
impl Drop for UnmapGuard<'_> {
    fn drop(&mut self) {
        unsafe { self.ctx.Unmap(self.resource, 0) };
    }
}

/// Hiding the yellow capture border needs explicit consent: the property existing on the OS is
/// not enough. Ask once per process with `GraphicsCaptureAccess::RequestAccessAsync(Borderless)`
/// and only disable the border when the answer is `Allowed`.
#[cfg(windows)]
fn borderless_capture_allowed() -> bool {
    use std::sync::OnceLock;
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    *ALLOWED.get_or_init(|| {
        use windows::Foundation::Metadata::ApiInformation;
        use windows::Graphics::Capture::{GraphicsCaptureAccess, GraphicsCaptureAccessKind};
        use windows::Security::Authorization::AppCapabilityAccess::AppCapabilityAccessStatus;
        use windows::core::HSTRING;
        let present = ApiInformation::IsTypePresent(&HSTRING::from(
            "Windows.Graphics.Capture.GraphicsCaptureAccess",
        ))
        .unwrap_or(false);
        present
            && GraphicsCaptureAccess::RequestAccessAsync(GraphicsCaptureAccessKind::Borderless)
                .and_then(|op| op.join())
                .is_ok_and(|status| status == AppCapabilityAccessStatus::Allowed)
    })
}

#[cfg(windows)]
fn wgc_capture_window(hwnd: u64, hide_border: bool, hide_cursor: bool) -> Result<RawFrame, String> {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;
    use windows::Foundation::Metadata::ApiInformation;
    use windows::Foundation::TypedEventHandler;
    use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem};
    use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
    use windows::Graphics::DirectX::DirectXPixelFormat;
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::*;
    use windows::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
    use windows::Win32::Graphics::Dxgi::IDXGIDevice;
    use windows::Win32::System::WinRT::Direct3D11::{
        CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
    };
    use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
    use windows::core::{HSTRING, Interface};

    let win_hwnd = HWND(hwnd as usize as *mut _);
    let mut raw_rc = RECT::default();
    let _ = unsafe { GetWindowRect(win_hwnd, &mut raw_rc) };
    let mut vis_rc = raw_rc;
    let _ = unsafe {
        DwmGetWindowAttribute(
            win_hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&mut vis_rc as *mut RECT).cast(),
            std::mem::size_of::<RECT>() as u32,
        )
    };
    let physical_rect = Rect::from_ltrb(vis_rc.left, vis_rc.top, vis_rc.right, vis_rc.bottom);

    let interop: IGraphicsCaptureItemInterop =
        windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
            .map_err(|e| format!("WGC interop factory: {e}"))?;
    let item: GraphicsCaptureItem = unsafe { interop.CreateForWindow(win_hwnd) }
        .map_err(|e| format!("CreateForWindow: {e}"))?;
    let size = item.Size().map_err(|e| format!("item.Size: {e}"))?;
    if size.Width <= 0 || size.Height <= 0 {
        return Err("WGC capture item has zero dimensions".into());
    }
    let _ = validate_capture_dims(size.Width as u32, size.Height as u32)?;

    let mut d3d_device: Option<ID3D11Device> = None;
    let mut d3d_ctx: Option<ID3D11DeviceContext> = None;
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            windows::Win32::Foundation::HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut d3d_device),
            None,
            Some(&mut d3d_ctx),
        )
    }
    .map_err(|e| format!("D3D11CreateDevice: {e}"))?;
    let d3d_device = d3d_device.ok_or("D3D11 device missing")?;
    let d3d_ctx = d3d_ctx.ok_or("D3D11 context missing")?;
    let dxgi_device: IDXGIDevice = d3d_device
        .cast()
        .map_err(|e| format!("cast IDXGIDevice: {e}"))?;
    let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi_device) }
        .map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice: {e}"))?;
    let winrt_device: IDirect3DDevice = inspectable
        .cast()
        .map_err(|e| format!("cast IDirect3DDevice: {e}"))?;

    let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
        &winrt_device,
        DirectXPixelFormat::B8G8R8A8UIntNormalized,
        1,
        size,
    )
    .map_err(|e| format!("CreateFreeThreaded: {e}"))?;
    // Guard the pool immediately so a failed session creation still closes it.
    let mut cleanup = WgcCleanup {
        pool: pool.clone(),
        session: None,
        token: None,
    };

    let session = pool
        .CreateCaptureSession(&item)
        .map_err(|e| format!("CreateCaptureSession: {e}"))?;
    cleanup.session = Some(session.clone());

    if hide_border
        && ApiInformation::IsPropertyPresent(
            &HSTRING::from("Windows.Graphics.Capture.GraphicsCaptureSession"),
            &HSTRING::from("IsBorderRequired"),
        )
        .unwrap_or(false)
        && borderless_capture_allowed()
    {
        let _ = session.SetIsBorderRequired(false);
    }
    if hide_cursor
        && ApiInformation::IsPropertyPresent(
            &HSTRING::from("Windows.Graphics.Capture.GraphicsCaptureSession"),
            &HSTRING::from("IsCursorCaptureEnabled"),
        )
        .unwrap_or(false)
    {
        let _ = session.SetIsCursorCaptureEnabled(false);
    }

    let arrived = Arc::new((Mutex::new(false), Condvar::new()));
    let arrived_cb = Arc::clone(&arrived);
    let token = pool
        .FrameArrived(&TypedEventHandler::new(move |_, _| {
            let (lock, cvar) = &*arrived_cb;
            if let Ok(mut ready) = lock.lock() {
                *ready = true;
                cvar.notify_one();
            }
            Ok(())
        }))
        .map_err(|e| format!("FrameArrived: {e}"))?;
    cleanup.token = Some(token);

    session
        .StartCapture()
        .map_err(|e| format!("StartCapture: {e}"))?;

    let (lock, cvar) = &*arrived;
    let guard = lock.lock().map_err(|_| "wgc mutex poisoned".to_string())?;
    let (guard, timeout) = cvar
        .wait_timeout_while(guard, Duration::from_millis(1_500), |ready| !*ready)
        .map_err(|_| "wgc condvar wait failed".to_string())?;
    let got_frame = *guard;
    drop(guard);

    if !got_frame || timeout.timed_out() {
        return Err("timed out waiting for WGC FrameArrived".into());
    }

    let frame = pool
        .TryGetNextFrame()
        .map_err(|e| format!("TryGetNextFrame: {e}"))?;
    let content_size = frame
        .ContentSize()
        .map_err(|e| format!("ContentSize: {e}"))?;
    let surface = frame.Surface().map_err(|e| format!("Surface: {e}"))?;
    let access: IDirect3DDxgiInterfaceAccess = surface
        .cast()
        .map_err(|e| format!("cast IDirect3DDxgiInterfaceAccess: {e}"))?;
    let texture: ID3D11Texture2D = unsafe { access.GetInterface() }
        .map_err(|e| format!("GetInterface<ID3D11Texture2D>: {e}"))?;

    let mut desc = D3D11_TEXTURE2D_DESC::default();
    unsafe { texture.GetDesc(&mut desc) };
    desc.Usage = D3D11_USAGE_STAGING;
    desc.BindFlags = 0;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
    desc.MiscFlags = 0;

    let mut staging: Option<ID3D11Texture2D> = None;
    unsafe { d3d_device.CreateTexture2D(&desc, None, Some(&mut staging)) }
        .map_err(|e| format!("CreateTexture2D(staging): {e}"))?;
    let staging = staging.ok_or("staging texture missing")?;
    unsafe { d3d_ctx.CopyResource(&staging, &texture) };

    // Validate before mapping so no early return can leave the texture mapped.
    let w = (content_size.Width.max(0) as u32).min(desc.Width);
    let h = (content_size.Height.max(0) as u32).min(desc.Height);
    let byte_len = validate_capture_dims(w, h)?;

    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
    unsafe { d3d_ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) }
        .map_err(|e| format!("Map(staging): {e}"))?;
    let unmap = UnmapGuard {
        ctx: &d3d_ctx,
        resource: &staging,
    };

    let row_bytes = (w as usize) * 4;
    let pitch = mapped.RowPitch as usize;
    if mapped.pData.is_null() || pitch < row_bytes {
        return Err(format!(
            "mapped staging texture is unusable (pitch {pitch} < row {row_bytes})"
        ));
    }
    let mut bgra = vec![0u8; byte_len];
    for row in 0..(h as usize) {
        let src = unsafe {
            std::slice::from_raw_parts((mapped.pData as *const u8).add(row * pitch), row_bytes)
        };
        bgra[row * row_bytes..(row + 1) * row_bytes].copy_from_slice(src);
    }
    drop(unmap);
    let _ = frame.Close();

    Ok(RawFrame {
        bgra,
        width: w,
        height: h,
        origin: Point::new(physical_rect.x, physical_rect.y),
        physical_rect,
    })
}

/// How long a `PrintWindow` call may block before the capture gives up on it.
#[cfg(windows)]
const PRINT_WINDOW_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2_000);

/// Run `PrintWindow` on a helper thread. If the target stops pumping messages the helper stays
/// blocked and is abandoned; the caller gets an error after [`PRINT_WINDOW_TIMEOUT`]. At most
/// one helper may be outstanding: while an abandoned one is still blocked, later calls fail
/// fast instead of piling up more blocked threads and GDI objects.
#[cfg(windows)]
fn print_window_capture_with_watchdog(hwnd: u64) -> Result<RawFrame, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    static IN_FLIGHT: AtomicBool = AtomicBool::new(false);

    if IN_FLIGHT.swap(true, Ordering::AcqRel) {
        return Err("a previous PrintWindow call is still blocked; skipping PrintWindow".into());
    }
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("cu-print-window".into())
        .spawn(move || {
            let result = print_window_capture(hwnd);
            IN_FLIGHT.store(false, Ordering::Release);
            let _ = tx.send(result);
        });
    if let Err(e) = spawned {
        IN_FLIGHT.store(false, Ordering::Release);
        return Err(format!("spawn PrintWindow thread: {e}"));
    }
    rx.recv_timeout(PRINT_WINDOW_TIMEOUT).map_err(|_| {
        format!(
            "PrintWindow did not return within {}ms (target not pumping messages)",
            PRINT_WINDOW_TIMEOUT.as_millis()
        )
    })?
}

#[cfg(windows)]
fn print_window_capture(hwnd: u64) -> Result<RawFrame, String> {
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::Graphics::Gdi::*;
    use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
    use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;

    let win_hwnd = HWND(hwnd as usize as *mut _);
    let mut rc = RECT::default();
    unsafe { GetWindowRect(win_hwnd, &mut rc) }.map_err(|e| format!("GetWindowRect: {e}"))?;
    let w = (rc.right - rc.left).max(0) as u32;
    let h = (rc.bottom - rc.top).max(0) as u32;
    let _ = validate_capture_dims(w, h)?;

    let screen_dc = unsafe { GetDC(None) };
    let mem_dc = unsafe { CreateCompatibleDC(Some(screen_dc)) };
    let bmp = unsafe { CreateCompatibleBitmap(screen_dc, w as i32, h as i32) };
    let old = unsafe { SelectObject(mem_dc, bmp.into()) };
    let printed = unsafe { PrintWindow(win_hwnd, mem_dc, PRINT_WINDOW_FLAGS(2)).as_bool() };
    // Per MSDN GetDIBits contract: deselect `bmp` from `mem_dc` BEFORE calling GetDIBits.
    unsafe {
        let _ = SelectObject(mem_dc, old);
    }
    let bgra = if printed {
        read_hbitmap_bgra(mem_dc, bmp, w, h)
    } else {
        Err("PrintWindow returned false".into())
    };
    unsafe {
        let _ = DeleteObject(bmp.into());
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(None, screen_dc);
    }

    // PrintWindow renders the whole window rect, invisible resize borders included; crop to
    // the DWM visible frame so the image origin matches WGC captures and point targets.
    let window_rect = Rect::from_ltrb(rc.left, rc.top, rc.right, rc.bottom);
    let visible = crate::dpi::window_visible_rect(hwnd).unwrap_or(window_rect);
    let sub = sub_rect(window_rect, visible);
    if sub.is_empty() {
        return Err("the window's visible frame lies outside its window rect".into());
    }
    let bgra = bgra?;
    let bgra = if sub == Rect::new(0, 0, window_rect.width, window_rect.height) {
        bgra
    } else {
        crop_bgra(&bgra, w, sub)
    };
    let physical_rect = Rect::new(
        window_rect.x + sub.x,
        window_rect.y + sub.y,
        sub.width,
        sub.height,
    );
    Ok(RawFrame {
        bgra,
        width: sub.width as u32,
        height: sub.height as u32,
        origin: Point::new(physical_rect.x, physical_rect.y),
        physical_rect,
    })
}

/// Where `inner` (screen coordinates) sits inside an image of `outer`, clipped to it.
#[cfg_attr(not(windows), allow(dead_code))]
fn sub_rect(outer: Rect, inner: Rect) -> Rect {
    let left = (inner.x - outer.x).clamp(0, outer.width);
    let top = (inner.y - outer.y).clamp(0, outer.height);
    let right = (inner.x + inner.width - outer.x).clamp(left, outer.width);
    let bottom = (inner.y + inner.height - outer.y).clamp(top, outer.height);
    Rect::new(left, top, right - left, bottom - top)
}

/// Copy `sub` (image pixels, inside the image) out of a BGRA image `width` pixels wide.
#[cfg_attr(not(windows), allow(dead_code))]
fn crop_bgra(bgra: &[u8], width: u32, sub: Rect) -> Vec<u8> {
    let stride = width as usize * 4;
    let row = sub.width as usize * 4;
    let mut out = Vec::with_capacity(row * sub.height as usize);
    for y in sub.y..sub.y + sub.height {
        let start = y as usize * stride + sub.x as usize * 4;
        out.extend_from_slice(&bgra[start..start + row]);
    }
    out
}

#[cfg(windows)]
fn resolve_gdi_rect(req: &CaptureRequest) -> Result<Rect, RpcError> {
    if let Some(region) = req.region {
        return Ok(region);
    }
    if let Some(hwnd) = req.hwnd {
        use windows::Win32::Foundation::{HWND, RECT};
        use windows::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
        use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
        let win_hwnd = HWND(hwnd as usize as *mut _);
        let mut rc = RECT::default();
        let _ = unsafe { GetWindowRect(win_hwnd, &mut rc) };
        let _ = unsafe {
            DwmGetWindowAttribute(
                win_hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&mut rc as *mut RECT).cast(),
                std::mem::size_of::<RECT>() as u32,
            )
        };
        return Ok(Rect::from_ltrb(rc.left, rc.top, rc.right, rc.bottom));
    }
    let (vd, displays) =
        crate::dpi::enumerate_displays().map_err(|e| RpcError::new(ErrorCode::CaptureFailed, e))?;
    if let Some(idx) = req.monitor_index {
        let mon = displays
            .into_iter()
            .find(|d| d.index == idx)
            .ok_or_else(|| {
                RpcError::new(
                    ErrorCode::NotFound,
                    format!("monitor index {idx} not found"),
                )
            })?;
        return Ok(mon.bounds);
    }
    Ok(vd.rect())
}

#[cfg(windows)]
fn gdi_bitblt_capture(rect: Rect) -> Result<RawFrame, String> {
    use windows::Win32::Graphics::Gdi::*;
    if rect.is_empty() {
        return Err("capture rect is empty".into());
    }
    let w = rect.width as u32;
    let h = rect.height as u32;
    let _ = validate_capture_dims(w, h)?;

    let screen_dc = unsafe { GetDC(None) };
    let mem_dc = unsafe { CreateCompatibleDC(Some(screen_dc)) };
    let bmp = unsafe { CreateCompatibleBitmap(screen_dc, rect.width, rect.height) };
    let old = unsafe { SelectObject(mem_dc, bmp.into()) };
    let blt = unsafe {
        BitBlt(
            mem_dc,
            0,
            0,
            rect.width,
            rect.height,
            Some(screen_dc),
            rect.x,
            rect.y,
            SRCCOPY | CAPTUREBLT,
        )
    };
    // Per MSDN GetDIBits contract: deselect `bmp` from `mem_dc` BEFORE calling GetDIBits.
    unsafe {
        let _ = SelectObject(mem_dc, old);
    }
    let bgra = match blt {
        Ok(()) => read_hbitmap_bgra(mem_dc, bmp, w, h),
        Err(e) => Err(format!("BitBlt: {e}")),
    };
    unsafe {
        let _ = DeleteObject(bmp.into());
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(None, screen_dc);
    }
    Ok(RawFrame {
        bgra: bgra?,
        width: w,
        height: h,
        origin: Point::new(rect.x, rect.y),
        physical_rect: rect,
    })
}

#[cfg(windows)]
fn read_hbitmap_bgra(
    dc: windows::Win32::Graphics::Gdi::HDC,
    bmp: windows::Win32::Graphics::Gdi::HBITMAP,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, String> {
    use windows::Win32::Graphics::Gdi::*;
    let byte_len = validate_capture_dims(width, height)?;
    let mut bi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32), // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bgra = vec![0u8; byte_len];
    let lines = unsafe {
        GetDIBits(
            dc,
            bmp,
            0,
            height,
            Some(bgra.as_mut_ptr().cast()),
            &mut bi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        return Err("GetDIBits returned 0 lines".into());
    }
    Ok(bgra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_and_zero_capture_dimensions() {
        assert!(validate_capture_dims(0, 100).is_err());
        assert!(validate_capture_dims(MAX_CAPTURE_DIM + 1, 100).is_err());
        assert_eq!(validate_capture_dims(1920, 1080).unwrap(), 1920 * 1080 * 4);
    }

    #[test]
    fn crops_print_window_borders_to_the_visible_frame() {
        // 7 px invisible borders left/right/bottom, none on top (Windows 10/11 style).
        let window = Rect::new(93, 200, 114, 57);
        let visible = Rect::new(100, 200, 100, 50);
        let sub = sub_rect(window, visible);
        assert_eq!(sub, Rect::new(7, 0, 100, 50));
        // A frame reaching past the window is clipped, never read out of bounds.
        assert_eq!(
            sub_rect(window, Rect::new(90, 190, 200, 200)),
            Rect::new(0, 0, 114, 57)
        );

        let (w, h) = (4u32, 3u32);
        let bgra: Vec<u8> = (0..w * h).flat_map(|i| [i as u8; 4]).collect();
        let out = crop_bgra(&bgra, w, Rect::new(1, 1, 2, 2));
        let pixels: Vec<u8> = out.chunks(4).map(|p| p[0]).collect();
        assert_eq!(pixels, [5, 6, 9, 10]);
    }
}
