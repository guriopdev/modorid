//! Desktop-to-Android viewport coordinate, gesture, scroll, and keyboard input mapping.

use modorid_protocol::{
    encode_input_packet, InputEvent, InputEventType, InputModifier, ProtocolError,
};

/// Axis-aligned rectangle in desktop viewport pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Rect {
    /// Returns `true` when `(px, py)` lies strictly inside the half-open pixel bounds
    /// `[x, x + width) x [y, y + height)`.
    pub fn contains(&self, px: f32, py: f32) -> bool {
        if !px.is_finite()
            || !py.is_finite()
            || !self.x.is_finite()
            || !self.y.is_finite()
            || !self.width.is_finite()
            || !self.height.is_finite()
            || self.width <= 0.0
            || self.height <= 0.0
        {
            return false;
        }
        px >= self.x && px < self.x + self.width && py >= self.y && py < self.y + self.height
    }
}

/// Computes the centered, aspect-ratio-preserving video destination rectangle inside a window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewportMapper {
    rect: Rect,
}

impl ViewportMapper {
    pub fn new(rect: Rect) -> Self {
        Self { rect }
    }

    pub fn from_dimensions(window_w: f32, window_h: f32, video_w: f32, video_h: f32) -> Self {
        Self {
            rect: Self::fit(window_w, window_h, video_w, video_h),
        }
    }

    /// Fits `(video_w, video_h)` into `(window_w, window_h)` without cropping or distortion.
    ///
    /// Returns a zero-sized rectangle when any dimension is non-finite or non-positive.
    pub fn fit(window_w: f32, window_h: f32, video_w: f32, video_h: f32) -> Rect {
        if !window_w.is_finite()
            || !window_h.is_finite()
            || !video_w.is_finite()
            || !video_h.is_finite()
            || window_w <= 0.0
            || window_h <= 0.0
            || video_w <= 0.0
            || video_h <= 0.0
        {
            return Rect {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 0.0,
            };
        }
        let scale = (window_w / video_w).min(window_h / video_h);
        let width = video_w * scale;
        let height = video_h * scale;
        let x = (window_w - width) * 0.5;
        let y = (window_h - height) * 0.5;
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    pub fn rect(&self) -> Rect {
        self.rect
    }
}

/// Portable desktop key representation mapped onto Android `KeyEvent` keycodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCode {
    Enter,
    Backspace,
    Escape,
    Tab,
    Home,
    Back,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Delete,
    Space,
    AsciiChar(char),
    Android(u32),
}

impl KeyCode {
    /// Converts a portable key into its Android `KeyEvent` integer keycode, if supported.
    pub fn to_android_keycode(self) -> Option<u32> {
        match self {
            Self::Enter => Some(66),      // KEYCODE_ENTER
            Self::Backspace => Some(67),  // KEYCODE_DEL
            Self::Escape => Some(111),    // KEYCODE_ESCAPE
            Self::Tab => Some(61),        // KEYCODE_TAB
            Self::Home => Some(3),        // KEYCODE_HOME
            Self::Back => Some(4),        // KEYCODE_BACK
            Self::ArrowUp => Some(19),    // KEYCODE_DPAD_UP
            Self::ArrowDown => Some(20),  // KEYCODE_DPAD_DOWN
            Self::ArrowLeft => Some(21),  // KEYCODE_DPAD_LEFT
            Self::ArrowRight => Some(22), // KEYCODE_DPAD_RIGHT
            Self::Delete => Some(112),    // KEYCODE_FORWARD_DEL
            Self::Space => Some(62),      // KEYCODE_SPACE
            Self::AsciiChar(ch) => ascii_to_android_keycode(ch),
            Self::Android(code) => (code > 0).then_some(code),
        }
    }
}

fn ascii_to_android_keycode(ch: char) -> Option<u32> {
    let lower = ch.to_ascii_lowercase();
    match lower {
        'a'..='z' => Some(29 + (lower as u32 - 'a' as u32)), // KEYCODE_A..=KEYCODE_Z
        '0'..='9' => Some(7 + (lower as u32 - '0' as u32)),  // KEYCODE_0..=KEYCODE_9
        ' ' => Some(62),
        '\n' | '\r' => Some(66),
        '\t' => Some(61),
        ',' => Some(55),
        '.' => Some(56),
        '`' => Some(68),
        '-' => Some(69),
        '=' => Some(70),
        '[' => Some(71),
        ']' => Some(72),
        '\\' => Some(73),
        ';' => Some(74),
        '\'' => Some(75),
        '/' => Some(76),
        _ => None,
    }
}

/// Owned, protocol-aligned input event ready to serialize via `modorid_protocol`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InputEventSpec {
    pub event_type: InputEventType,
    pub pointer_id: u8,
    pub modifiers: InputModifier,
    pub x: f32,
    pub y: f32,
    pub keycode: u32,
    pub timestamp_us: u64,
}

impl InputEventSpec {
    pub fn to_protocol_event(&self) -> InputEvent {
        InputEvent::new(
            self.event_type,
            self.pointer_id,
            self.modifiers,
            self.x,
            self.y,
            self.keycode,
            self.timestamp_us,
        )
    }
}

/// Normalizes pixel coordinates, guards letterbox bars, prevents stuck drags, and encodes packets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InputMapper {
    viewport: ViewportMapper,
    active_drag_pointer: Option<u8>,
}

const MAX_SCROLL_DELTA: f32 = 100.0;

fn normalize_axis(pos: f32, origin: f32, extent: f32) -> f32 {
    if !origin.is_finite() || !extent.is_finite() || extent <= 1.0 || pos.is_nan() {
        return 0.0;
    }
    ((pos - origin) / (extent - 1.0)).clamp(0.0, 1.0)
}

impl InputMapper {
    pub fn new(viewport: ViewportMapper) -> Self {
        Self {
            viewport,
            active_drag_pointer: None,
        }
    }

    pub fn update_viewport(&mut self, window_w: f32, window_h: f32, video_w: f32, video_h: f32) {
        self.viewport = ViewportMapper::from_dimensions(window_w, window_h, video_w, video_h);
    }

    pub fn viewport_rect(&self) -> Rect {
        self.viewport.rect()
    }

    pub fn active_drag_pointer(&self) -> Option<u8> {
        self.active_drag_pointer
    }

    /// Maps a pointer-down event inside the active video rect to normalized `[0.0, 1.0]`.
    ///
    /// Returns `None` if the click lands in a letterbox margin or if a different pointer drag is
    /// currently active.
    pub fn map_pointer_down(
        &mut self,
        x: f32,
        y: f32,
        pointer_id: u8,
        mods: InputModifier,
        ts_us: u64,
    ) -> Option<InputEventSpec> {
        let rect = self.viewport.rect();
        if !rect.contains(x, y) {
            return None;
        }
        if let Some(active) = self.active_drag_pointer {
            if active != pointer_id {
                return None;
            }
        }
        self.active_drag_pointer = Some(pointer_id);
        Some(InputEventSpec {
            event_type: InputEventType::TOUCH_DOWN,
            pointer_id,
            modifiers: mods,
            x: normalize_axis(x, rect.x, rect.width),
            y: normalize_axis(y, rect.y, rect.height),
            keycode: 0,
            timestamp_us: ts_us,
        })
    }

    /// Maps a pointer-move event while `pointer_id` owns an active drag, clamped to `[0.0, 1.0]`.
    pub fn map_pointer_move(
        &self,
        x: f32,
        y: f32,
        pointer_id: u8,
        mods: InputModifier,
        ts_us: u64,
    ) -> Option<InputEventSpec> {
        if self.active_drag_pointer != Some(pointer_id) || !x.is_finite() || !y.is_finite() {
            return None;
        }
        let rect = self.viewport.rect();
        Some(InputEventSpec {
            event_type: InputEventType::TOUCH_MOVE,
            pointer_id,
            modifiers: mods,
            x: normalize_axis(x, rect.x, rect.width),
            y: normalize_axis(y, rect.y, rect.height),
            keycode: 0,
            timestamp_us: ts_us,
        })
    }

    /// Releases an active drag even if the cursor exits the window, clamping coordinates to `[0.0, 1.0]`.
    pub fn map_pointer_up(
        &mut self,
        x: f32,
        y: f32,
        pointer_id: u8,
        mods: InputModifier,
        ts_us: u64,
    ) -> Option<InputEventSpec> {
        if self.active_drag_pointer != Some(pointer_id) {
            return None;
        }
        self.active_drag_pointer = None;
        let rect = self.viewport.rect();
        Some(InputEventSpec {
            event_type: InputEventType::TOUCH_UP,
            pointer_id,
            modifiers: mods,
            x: normalize_axis(x, rect.x, rect.width),
            y: normalize_axis(y, rect.y, rect.height),
            keycode: 0,
            timestamp_us: ts_us,
        })
    }

    /// Maps scroll deltas, rejecting non-finite or zero values and clamping extreme spikes.
    pub fn map_scroll(
        &self,
        dx: f32,
        dy: f32,
        mods: InputModifier,
        ts_us: u64,
    ) -> Option<InputEventSpec> {
        if !dx.is_finite() || !dy.is_finite() {
            return None;
        }
        let cx = dx.clamp(-MAX_SCROLL_DELTA, MAX_SCROLL_DELTA);
        let cy = dy.clamp(-MAX_SCROLL_DELTA, MAX_SCROLL_DELTA);
        if cx == 0.0 && cy == 0.0 {
            return None;
        }
        Some(InputEventSpec {
            event_type: InputEventType::SCROLL,
            pointer_id: 0,
            modifiers: mods,
            x: cx,
            y: cy,
            keycode: 0,
            timestamp_us: ts_us,
        })
    }

    /// Maps a portable desktop key and modifiers into an Android `KEY` event.
    pub fn map_key(
        &self,
        key: KeyCode,
        mods: InputModifier,
        ts_us: u64,
    ) -> Option<InputEventSpec> {
        let keycode = key.to_android_keycode()?;
        Some(InputEventSpec {
            event_type: InputEventType::KEY,
            pointer_id: 0,
            modifiers: mods,
            x: 0.0,
            y: 0.0,
            keycode,
            timestamp_us: ts_us,
        })
    }

    /// Encodes `ev` into an unprefixed `InputPacket` FlatBuffers buffer (`48 B < 64 B`).
    pub fn to_flatbuffers_bytes(&self, ev: &InputEventSpec) -> Result<Vec<u8>, ProtocolError> {
        encode_input_packet(&ev.to_protocol_event())
    }
}

#[cfg(test)]
mod tests {
    use modorid_protocol::decode_input_packet;

    use super::*;

    fn portrait_in_landscape_mapper() -> InputMapper {
        // 1080x1920 phone inside 1920x1080 desktop window -> width=607.5, height=1080, x=656.25, y=0.
        InputMapper::new(ViewportMapper::from_dimensions(1920.0, 1080.0, 1080.0, 1920.0))
    }

    #[test]
    fn fits_portrait_in_landscape_and_ignores_letterbox_bars() {
        let mut mapper = portrait_in_landscape_mapper();
        let rect = mapper.viewport_rect();
        assert!((rect.width - 607.5).abs() < 1e-4);
        assert!((rect.height - 1080.0).abs() < 1e-4);
        assert!((rect.x - 656.25).abs() < 1e-4);
        assert_eq!(rect.y, 0.0);

        // Left and right letterbox margins return None.
        assert!(mapper
            .map_pointer_down(100.0, 500.0, 0, InputModifier::empty(), 1)
            .is_none());
        assert!(mapper
            .map_pointer_down(rect.x + rect.width, 500.0, 0, InputModifier::empty(), 2)
            .is_none());
        assert!(mapper
            .map_pointer_down(1850.0, 500.0, 0, InputModifier::empty(), 3)
            .is_none());
        assert_eq!(mapper.active_drag_pointer(), None);
    }

    #[test]
    fn fits_landscape_in_portrait_and_guards_invalid_dimensions() {
        let rect = ViewportMapper::fit(1080.0, 1920.0, 1920.0, 1080.0);
        assert!((rect.width - 1080.0).abs() < 1e-4);
        assert!((rect.height - 607.5).abs() < 1e-4);
        assert_eq!(rect.x, 0.0);
        assert!((rect.y - 656.25).abs() < 1e-4);

        let zero = ViewportMapper::fit(0.0, 1080.0, 1920.0, 1080.0);
        assert_eq!(zero.width, 0.0);
        assert_eq!(zero.height, 0.0);

        let nan = ViewportMapper::fit(f32::NAN, 1080.0, 1920.0, 1080.0);
        assert_eq!(nan.width, 0.0);
        assert_eq!(nan.height, 0.0);
    }

    #[test]
    fn maps_all_four_video_corners_accurately() {
        let mut mapper = portrait_in_landscape_mapper();
        let rect = mapper.viewport_rect();
        let right = rect.x + rect.width - 1.0;
        let bottom = rect.y + rect.height - 1.0;

        for (px, py, ex, ey) in [
            (rect.x, rect.y, 0.0, 0.0),
            (right, rect.y, 1.0, 0.0),
            (rect.x, bottom, 0.0, 1.0),
            (right, bottom, 1.0, 1.0),
        ] {
            let down = mapper
                .map_pointer_down(px, py, 0, InputModifier::empty(), 10)
                .expect("corner down");
            assert!((down.x - ex).abs() < 1e-6);
            assert!((down.y - ey).abs() < 1e-6);

            let up = mapper
                .map_pointer_up(px, py, 0, InputModifier::empty(), 20)
                .expect("corner up");
            assert!((up.x - ex).abs() < 1e-6);
            assert!((up.y - ey).abs() < 1e-6);
        }

        // Tiny 1x1 viewport does not divide by zero.
        let mut tiny = InputMapper::new(ViewportMapper::new(Rect {
            x: 5.0,
            y: 5.0,
            width: 1.0,
            height: 1.0,
        }));
        let down = tiny
            .map_pointer_down(5.0, 5.0, 0, InputModifier::empty(), 1)
            .expect("tiny down");
        assert_eq!(down.x, 0.0);
        assert_eq!(down.y, 0.0);
    }

    #[test]
    fn clamps_active_drag_and_releases_outside_bounds() {
        let mut mapper = portrait_in_landscape_mapper();
        let rect = mapper.viewport_rect();

        // Hover without active drag is ignored.
        assert!(mapper
            .map_pointer_move(rect.x + 10.0, rect.y + 10.0, 0, InputModifier::empty(), 1)
            .is_none());

        let down = mapper
            .map_pointer_down(rect.x + 50.0, rect.y + 50.0, 0, InputModifier::empty(), 10)
            .expect("drag start");
        assert_eq!(down.event_type, InputEventType::TOUCH_DOWN);
        assert_eq!(mapper.active_drag_pointer(), Some(0));

        // Secondary pointer cannot hijack active drag.
        assert!(mapper
            .map_pointer_down(rect.x + 60.0, rect.y + 60.0, 1, InputModifier::empty(), 11)
            .is_none());

        // Move past top-left and bottom-right window edges clamps cleanly.
        let mv_tl = mapper
            .map_pointer_move(-200.0, -50.0, 0, InputModifier::empty(), 20)
            .expect("move clamped tl");
        assert_eq!(mv_tl.x, 0.0);
        assert_eq!(mv_tl.y, 0.0);

        let mv_br = mapper
            .map_pointer_move(5000.0, 3000.0, 0, InputModifier::empty(), 30)
            .expect("move clamped br");
        assert_eq!(mv_br.x, 1.0);
        assert_eq!(mv_br.y, 1.0);

        // Release outside bounds still emits TOUCH_UP clamped to edge and clears active pointer.
        let up = mapper
            .map_pointer_up(5000.0, -25.0, 0, InputModifier::empty(), 40)
            .expect("drag end");
        assert_eq!(up.event_type, InputEventType::TOUCH_UP);
        assert_eq!(up.x, 1.0);
        assert_eq!(up.y, 0.0);
        assert_eq!(mapper.active_drag_pointer(), None);
        assert!(mapper
            .map_pointer_up(rect.x + 10.0, rect.y + 10.0, 0, InputModifier::empty(), 50)
            .is_none());
    }

    #[test]
    fn guards_scroll_nan_zero_and_spike_deltas() {
        let mapper = portrait_in_landscape_mapper();
        assert!(mapper
            .map_scroll(f32::NAN, 1.0, InputModifier::empty(), 1)
            .is_none());
        assert!(mapper
            .map_scroll(0.0, f32::INFINITY, InputModifier::empty(), 2)
            .is_none());
        assert!(mapper
            .map_scroll(0.0, 0.0, InputModifier::empty(), 3)
            .is_none());

        let spike = mapper
            .map_scroll(-500.0, 250.0, InputModifier::CTRL, 4)
            .expect("clamped scroll");
        assert_eq!(spike.event_type, InputEventType::SCROLL);
        assert_eq!(spike.x, -100.0);
        assert_eq!(spike.y, 100.0);
        assert_eq!(spike.modifiers, InputModifier::CTRL);
    }

    #[test]
    fn maps_keyboard_modifiers_and_encodes_48_byte_flatbuffers_packet() {
        let mapper = portrait_in_landscape_mapper();
        let all_mods = InputModifier::SHIFT
            | InputModifier::CTRL
            | InputModifier::ALT
            | InputModifier::META
            | InputModifier::CAPS_LOCK;

        for (key, expected_code) in [
            (KeyCode::Enter, 66),
            (KeyCode::Backspace, 67),
            (KeyCode::Escape, 111),
            (KeyCode::Tab, 61),
            (KeyCode::Home, 3),
            (KeyCode::Back, 4),
            (KeyCode::ArrowUp, 19),
            (KeyCode::ArrowDown, 20),
            (KeyCode::ArrowLeft, 21),
            (KeyCode::ArrowRight, 22),
            (KeyCode::Delete, 112),
            (KeyCode::Space, 62),
            (KeyCode::AsciiChar('a'), 29),
            (KeyCode::AsciiChar('Z'), 54),
            (KeyCode::AsciiChar('0'), 7),
            (KeyCode::AsciiChar('9'), 16),
            (KeyCode::Android(82), 82),
        ] {
            let spec = mapper.map_key(key, all_mods, 999).expect("mapped key");
            assert_eq!(spec.keycode, expected_code);
            let bytes = mapper.to_flatbuffers_bytes(&spec).expect("encode key");
            assert_eq!(bytes.len(), 48);
            assert!(bytes.len() < 64);

            let decoded = decode_input_packet(&bytes).expect("decode key");
            let ev = decoded.event();
            assert_eq!(ev.type_(), InputEventType::KEY);
            assert_eq!(ev.keycode(), expected_code);
            assert_eq!(ev.modifiers(), all_mods);
            assert_eq!(ev.timestamp_us(), 999);
        }

        assert!(mapper
            .map_key(KeyCode::AsciiChar('é'), InputModifier::empty(), 1)
            .is_none());
        assert!(mapper
            .map_key(KeyCode::Android(0), InputModifier::empty(), 1)
            .is_none());
    }
}
