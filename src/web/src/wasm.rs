//! Synchronous calls from one page. The caller copies bytes before the next
//! call. Rust owns the only exchange buffer and never dereferences a JS pointer.
use std::cell::RefCell;

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn prepare(length: usize) -> *mut u8 {
    BUFFER.with_borrow_mut(|bytes| {
        bytes.resize(length, 0);
        bytes.as_mut_ptr()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn invoke(prefix: usize) -> usize {
    BUFFER.with_borrow_mut(|bytes| {
        let Some((name, data)) = bytes.split_at_checked(prefix) else {
            return 0;
        };
        let Ok(name) = std::str::from_utf8(name) else {
            return 0;
        };
        let Ok(result) = super::compute(name, data) else {
            bytes.clear();
            return 0;
        };
        *bytes = result;
        bytes.len()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn output() -> *const u8 {
    BUFFER.with_borrow(|bytes| bytes.as_ptr())
}
