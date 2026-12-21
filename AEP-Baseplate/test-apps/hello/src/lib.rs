//! Test app of NLA Baseplate.
//!
//! The canonical ABI of the world `aep:baseplate/app` is written out by hand here, so the app
//! builds with the plain `wasm32-unknown-unknown` target and no binding generator.
//! `tools/componentize` turns the core module into a component.
//!
//! Paths:
//! - `/hello` answers 200.
//! - `/write` writes `note.txt` into the granted folder `data`.
//! - `/read` reads it back.
//! - `/secret` reads from the folder `secrets`, which is never granted.
//! - `/escape` tries to leave the folder `data`.
//! - `/loop` never returns, so the fuel budget of the host must stop it.

use std::alloc::{alloc, realloc, Layout};

#[link(wasm_import_module = "aep:baseplate/files@0.1.0")]
extern "C" {
    #[link_name = "read"]
    fn files_read(folder: *const u8, folder_len: usize, path: *const u8, path_len: usize, ret: *mut u8);
    #[link_name = "write"]
    fn files_write(
        folder: *const u8,
        folder_len: usize,
        path: *const u8,
        path_len: usize,
        data: *const u8,
        data_len: usize,
        ret: *mut u8,
    );
}

#[link(wasm_import_module = "aep:baseplate/log@0.1.0")]
extern "C" {
    #[link_name = "info"]
    fn log_info(message: *const u8, message_len: usize);
}

/// Allocator that the host uses to pass lists and strings into the app.
#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(old: *mut u8, old_size: usize, align: usize, new_size: usize) -> *mut u8 {
    if new_size == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align(new_size, align).expect("valid layout");
    let ptr = if old.is_null() || old_size == 0 {
        alloc(layout)
    } else {
        realloc(old, Layout::from_size_align(old_size, align).expect("valid layout"), new_size)
    };
    if ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    ptr
}

/// Return area of `handle`: status u16 at 0, headers (ptr, len) at 4, body (ptr, len) at 12.
#[repr(C, align(4))]
struct ResponseArea([u8; 20]);
static mut RESPONSE: ResponseArea = ResponseArea([0; 20]);

/// Return area of a `result<list<u8>, string>` or `result<_, string>` import:
/// discriminant u8 at 0, payload (ptr, len) at 4.
#[repr(C, align(4))]
struct ResultArea([u8; 12]);

fn log(message: &str) {
    unsafe { log_info(message.as_ptr(), message.len()) }
}

unsafe fn take_result(area: &ResultArea) -> Result<Vec<u8>, String> {
    let ptr = u32::from_le_bytes(area.0[4..8].try_into().unwrap()) as *mut u8;
    let len = u32::from_le_bytes(area.0[8..12].try_into().unwrap()) as usize;
    let bytes = if len == 0 { Vec::new() } else { Vec::from_raw_parts(ptr, len, len) };
    if area.0[0] == 0 {
        Ok(bytes)
    } else {
        Err(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn read(folder: &str, path: &str) -> Result<Vec<u8>, String> {
    let mut area = ResultArea([0; 12]);
    unsafe {
        files_read(folder.as_ptr(), folder.len(), path.as_ptr(), path.len(), area.0.as_mut_ptr());
        take_result(&area)
    }
}

fn write(folder: &str, path: &str, data: &[u8]) -> Result<(), String> {
    let mut area = ResultArea([0; 12]);
    unsafe {
        files_write(
            folder.as_ptr(),
            folder.len(),
            path.as_ptr(),
            path.len(),
            data.as_ptr(),
            data.len(),
            area.0.as_mut_ptr(),
        );
        if area.0[0] == 0 {
            Ok(())
        } else {
            take_result(&area).map(|_| ())
        }
    }
}

fn answer(status: u16, body: Vec<u8>) -> *mut u8 {
    let mut body = core::mem::ManuallyDrop::new(body);
    body.shrink_to_fit();
    unsafe {
        let area = &mut *core::ptr::addr_of_mut!(RESPONSE);
        area.0[0..2].copy_from_slice(&status.to_le_bytes());
        area.0[2..4].copy_from_slice(&[0, 0]);
        area.0[4..8].copy_from_slice(&4u32.to_le_bytes());
        area.0[8..12].copy_from_slice(&0u32.to_le_bytes());
        area.0[12..16].copy_from_slice(&(body.as_mut_ptr() as u32).to_le_bytes());
        area.0[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        area.0.as_mut_ptr()
    }
}

/// `aep:baseplate/http-handler.handle(req: request) -> response`, flattened:
/// method (ptr, len), path (ptr, len), headers (ptr, len), body (ptr, len).
#[export_name = "aep:baseplate/http-handler@0.1.0#handle"]
pub unsafe extern "C" fn handle(
    _method: *const u8,
    _method_len: usize,
    path: *const u8,
    path_len: usize,
    _headers: *const u8,
    _headers_len: usize,
    _body: *const u8,
    _body_len: usize,
) -> *mut u8 {
    let path = core::str::from_utf8(core::slice::from_raw_parts(path, path_len)).unwrap_or("");
    log(path);
    match path {
        "/hello" => answer(200, b"hello from baseplate".to_vec()),
        "/write" => match write("data", "note.txt", b"written by hello") {
            Ok(()) => answer(200, b"written".to_vec()),
            Err(e) => answer(403, e.into_bytes()),
        },
        "/read" => match read("data", "note.txt") {
            Ok(bytes) => answer(200, bytes),
            Err(e) => answer(403, e.into_bytes()),
        },
        "/secret" => match read("secrets", "key") {
            Ok(bytes) => answer(200, bytes),
            Err(e) => answer(403, e.into_bytes()),
        },
        "/escape" => match read("data", "../../grants.toml") {
            Ok(bytes) => answer(200, bytes),
            Err(e) => answer(403, e.into_bytes()),
        },
        "/loop" => {
            let mut n: u64 = 0;
            loop {
                n = core::hint::black_box(n.wrapping_add(1));
            }
        }
        _ => answer(404, b"not found".to_vec()),
    }
}
