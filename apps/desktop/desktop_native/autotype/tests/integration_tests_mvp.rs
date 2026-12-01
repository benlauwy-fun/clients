#![cfg(target_os = "windows")]

// MVP, delete with PM-41067

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use autotype::{mvp::type_input, AppData, AppMetadata, VerifiableAppData};
use serial_test::serial;
use windows::Win32::{
    Foundation::{COLORREF, HINSTANCE, HMODULE, HWND, LPARAM, LRESULT, WPARAM},
    Graphics::Gdi::{CreateSolidBrush, UpdateWindow, COLOR_WINDOW},
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};
use windows_core::{w, Result, PCWSTR};

struct TestWindow {
    handle: HWND,
    capture: Option<InputCapture>,
}

impl Drop for TestWindow {
    fn drop(&mut self) {
        // Clean up the InputCapture pointer
        unsafe {
            let capture_ptr = GetWindowLongPtrW(self.handle, GWLP_USERDATA) as *mut InputCapture;
            if !capture_ptr.is_null() {
                let _ = Box::from_raw(capture_ptr);
            }
            CloseWindow(self.handle).expect("window handle should be closeable");
            DestroyWindow(self.handle).expect("window handle should be destroyable");
        }
    }
}

// state to capture keyboard input
#[derive(Clone)]
struct InputCapture {
    chars: Arc<Mutex<Vec<char>>>,
}

impl InputCapture {
    fn new() -> Self {
        Self {
            chars: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn get_chars(&self) -> Vec<char> {
        self.chars
            .lock()
            .expect("mutex should not be poisoned")
            .clone()
    }
}

// Custom window procedure that captures input
unsafe extern "system" fn capture_input_proc(
    handle: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            // Store the InputCapture pointer in window data
            let create_struct = lparam.0 as *const CREATESTRUCTW;
            let capture_ptr = (*create_struct).lpCreateParams as *mut InputCapture;
            SetWindowLongPtrW(handle, GWLP_USERDATA, capture_ptr as isize);
            LRESULT(0)
        }
        WM_CHAR => {
            // Get the InputCapture from window data
            let capture_ptr = GetWindowLongPtrW(handle, GWLP_USERDATA) as *mut InputCapture;
            if !capture_ptr.is_null() {
                let capture = &*capture_ptr;
                if let Some(ch) = char::from_u32(wparam.0 as u32) {
                    capture
                        .chars
                        .lock()
                        .expect("mutex should not be poisoned")
                        .push(ch);
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(handle, msg, wparam, lparam),
    }
}

// A pointer to the window procedure
type ProcType = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

impl TestWindow {
    fn set_foreground(&self) -> Result<()> {
        unsafe {
            let _ = ShowWindow(self.handle, SW_SHOW);
            let _ = SetForegroundWindow(self.handle);
            let _ = UpdateWindow(self.handle);
            let _ = SetForegroundWindow(self.handle);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        Ok(())
    }

    fn wait_for_input(&self, timeout_ms: u64) {
        let start = std::time::Instant::now();
        while start.elapsed().as_millis() < timeout_ms as u128 {
            process_messages();
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn process_messages() {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn create_input_window(title: PCWSTR, proc_type: ProcType) -> Result<TestWindow> {
    unsafe {
        let instance = GetModuleHandleW(None).unwrap_or(HMODULE(std::ptr::null_mut()));
        let instance: HINSTANCE = instance.into();
        debug_assert!(!instance.is_invalid());

        let window_class = w!("show_window");

        // Register window class with our custom proc
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc_type),
            hInstance: instance,
            lpszClassName: window_class,
            hbrBackground: CreateSolidBrush(COLORREF(
                (COLOR_WINDOW.0 + 1).try_into().expect("i32 to fit in u32"),
            )),
            ..Default::default()
        };

        let _atom = RegisterClassW(&wc);

        let capture = InputCapture::new();

        // Pass InputCapture as lpParam
        let capture_ptr = Box::into_raw(Box::new(capture.clone()));

        // Create window
        // <https://learn.microsoft.com/en-us/windows/win32/learnwin32/creating-a-window>
        let handle = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            window_class,
            title,
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            400,
            300,
            None,
            None,
            Some(instance),
            Some(capture_ptr as *const _),
        )
        .expect("window should be created");

        // Process pending messages
        process_messages();
        thread::sleep(Duration::from_millis(100));

        Ok(TestWindow {
            handle,
            capture: Some(capture),
        })
    }
}

#[serial]
#[test]
fn test_type_input_refuses_when_active_app_differs() {
    let expected = VerifiableAppData {
        app_data: AppData {
            display_name: "Some Other App".to_owned(),
            path: PathBuf::from("C:\\nowhere\\other.exe"),
        },
        app_metadata: AppMetadata { id: 0, pid: 0 },
    };

    let result;
    let chars;
    {
        let window = create_input_window(w!("foo"), capture_input_proc).unwrap();
        window.set_foreground().unwrap();

        result = type_input(
            &expected,
            &[0x66, 0x6F, 0x6F],
            &["Control".to_owned(), "Alt".to_owned(), "B".to_owned()],
        );

        window.wait_for_input(250);

        let capture = window.capture.as_ref().unwrap();
        chars = capture.get_chars();
    }

    assert!(result.is_err(), "typing should be refused");
    assert!(chars.is_empty(), "no input should be typed");

    thread::sleep(Duration::from_millis(100));
}
