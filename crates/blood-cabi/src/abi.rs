//! The exported symbols: pointer checks, then a call into [`crate::host`].
//!
//! Every pointer is valid only for the duration of its call. A null pointer
//! or a length above `isize::MAX` is refused; anything else about the
//! pointer is the caller's promise.
#![expect(
    unsafe_code,
    reason = "a C ABI exports unmangled symbols and reads caller-supplied buffers"
)]

use core::mem::MaybeUninit;

use crate::host::{self, Status};

/// Whether `ptr` and `len` can describe a buffer at all.
fn plausible<T>(ptr: *const T, len: usize) -> bool {
    !ptr.is_null() && isize::try_from(len).is_ok()
}

/// As [`plausible`], for a buffer that may be null when it is empty.
fn optional<T>(ptr: *const T, len: usize) -> bool {
    len == 0 || plausible(ptr, len)
}

/// Opens an endpoint with the caller's identity, listen address and protocol,
/// and returns its handle or a negative status.
///
/// # Safety
///
/// Each pointer must be null or readable for its length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_open_with(
    seed: *const u8,
    seed_len: usize,
    listen: *const u8,
    listen_len: usize,
    protocol: *const u8,
    protocol_len: usize,
) -> i64 {
    if !plausible(seed, seed_len)
        || !plausible(listen, listen_len)
        || !plausible(protocol, protocol_len)
    {
        return Status::InvalidArgument.code().into();
    }
    // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
    // caller promises `seed_len` initialized bytes that do not change meanwhile.
    let seed = unsafe { core::slice::from_raw_parts(seed, seed_len) };
    // SAFETY: as for `seed`, with `listen_len` bytes.
    let listen = unsafe { core::slice::from_raw_parts(listen, listen_len) };
    // SAFETY: as for `seed`, with `protocol_len` bytes.
    let protocol = unsafe { core::slice::from_raw_parts(protocol, protocol_len) };
    host::open_with(seed, listen, protocol)
}

/// Opens an endpoint from encoded settings and returns its handle, or a
/// negative status and why in `error`: a `u32` length and UTF-8 text.
///
/// # Safety
///
/// `config` must be null or readable for `config_len` bytes, and `error` null
/// or writable for `error_cap` bytes. They must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_open_config(
    config: *const u8,
    config_len: usize,
    error: *mut u8,
    error_cap: usize,
) -> i64 {
    if !optional(config, config_len) || !optional(error, error_cap) {
        return Status::InvalidArgument.code().into();
    }
    let config = if config_len == 0 {
        &[]
    } else {
        // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
        // caller promises `config_len` initialized bytes that do not change meanwhile.
        unsafe { core::slice::from_raw_parts(config, config_len) }
    };
    let error = if error_cap == 0 {
        &mut []
    } else {
        // SAFETY: as for `config`; the caller promises `error_cap` writable bytes
        // nothing else touches meanwhile, `config` included.
        unsafe { core::slice::from_raw_parts_mut(error.cast::<MaybeUninit<u8>>(), error_cap) }
    };
    host::open_config(config, error)
}

/// Runs operation `op` on its encoded input and returns the length of its
/// encoded result, or a negative status.
///
/// # Safety
///
/// `input` must be null or readable for `input_len` bytes, and `out` null or
/// writable for `cap` bytes. They must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_call(
    handle: u64,
    op: u32,
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    cap: usize,
) -> i64 {
    if !optional(input, input_len) || !optional(out, cap) {
        return Status::InvalidArgument.code().into();
    }
    let input = if input_len == 0 {
        &[]
    } else {
        // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
        // caller promises `input_len` initialized bytes that do not change meanwhile.
        unsafe { core::slice::from_raw_parts(input, input_len) }
    };
    let out = if cap == 0 {
        &mut []
    } else {
        // SAFETY: as for `input`; the caller promises `cap` writable bytes nothing
        // else touches meanwhile, `input` included.
        unsafe { core::slice::from_raw_parts_mut(out.cast::<MaybeUninit<u8>>(), cap) }
    };
    host::call(handle, op, input, out)
}

/// Opens an endpoint and returns its handle, or 0.
#[unsafe(no_mangle)]
pub extern "C" fn mp_open() -> u64 {
    host::open()
}

/// The epoll or kqueue descriptor to wait on; the handle keeps owning it.
#[unsafe(no_mangle)]
pub extern "C" fn mp_fd(handle: u64) -> i32 {
    host::fd(handle)
}

/// Milliseconds until the next drive is due; -1 for never, -2 for an error.
#[unsafe(no_mangle)]
pub extern "C" fn mp_deadline_ms(handle: u64) -> i32 {
    host::deadline_ms(handle)
}

/// Writes the dialable address and returns its length.
///
/// # Safety
///
/// `out` must be null or writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_addr(handle: u64, out: *mut u8, cap: usize) -> i32 {
    if !plausible(out, cap) {
        return Status::InvalidArgument.code();
    }
    // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
    // caller promises `cap` writable bytes nothing else touches meanwhile.
    let out = unsafe { core::slice::from_raw_parts_mut(out.cast::<MaybeUninit<u8>>(), cap) };
    host::address(handle, out)
}

/// Writes the verified peer id of a connection and returns its length.
///
/// # Safety
///
/// `out` must be null or writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_peer_id(handle: u64, conn: u64, out: *mut u8, cap: usize) -> i32 {
    if !plausible(out, cap) {
        return Status::InvalidArgument.code();
    }
    // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
    // caller promises `cap` writable bytes nothing else touches meanwhile.
    let out = unsafe { core::slice::from_raw_parts_mut(out.cast::<MaybeUninit<u8>>(), cap) };
    host::peer_id(handle, conn, out)
}

/// Starts dialing a complete peer address and returns the attempt's id.
///
/// # Safety
///
/// `address` must be null or readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_connect(handle: u64, address: *const u8, len: usize) -> i64 {
    if !plausible(address, len) {
        return Status::InvalidArgument.code().into();
    }
    // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
    // caller promises `len` initialized bytes that do not change meanwhile.
    let address = unsafe { core::slice::from_raw_parts(address, len) };
    host::connect(handle, address)
}

/// Starts opening a stream on a connection and returns its id.
#[unsafe(no_mangle)]
pub extern "C" fn mp_open_stream(handle: u64, conn: u64) -> i64 {
    host::open_stream(handle, conn)
}

/// Sends a prefix of the payload and returns its length; 0 is backpressure.
///
/// # Safety
///
/// `data` must be null or readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_send(
    handle: u64,
    conn: u64,
    stream: u64,
    data: *const u8,
    len: usize,
) -> i32 {
    if len == 0 {
        return host::send(handle, conn, stream, &[]);
    }
    if !plausible(data, len) {
        return Status::InvalidArgument.code();
    }
    // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
    // caller promises `len` initialized bytes that do not change meanwhile.
    let data = unsafe { core::slice::from_raw_parts(data, len) };
    host::send(handle, conn, stream, data)
}

/// Returns receive credit for `bytes` delivered bytes.
#[unsafe(no_mangle)]
pub extern "C" fn mp_consumed(handle: u64, conn: u64, stream: u64, bytes: usize) -> i32 {
    host::consumed(handle, conn, stream, bytes)
}

/// Ends the write side of a stream, behind every byte it accepted.
#[unsafe(no_mangle)]
pub extern "C" fn mp_finish(handle: u64, conn: u64, stream: u64) -> i32 {
    host::finish(handle, conn, stream)
}

/// Gives up a stream at once, both ways, and everything queued for it.
#[unsafe(no_mangle)]
pub extern "C" fn mp_reset(handle: u64, conn: u64, stream: u64) -> i32 {
    host::reset(handle, conn, stream)
}

/// Closes one connection at once, and drops everything queued for it.
#[unsafe(no_mangle)]
pub extern "C" fn mp_disconnect(handle: u64, conn: u64) -> i32 {
    host::disconnect(handle, conn)
}

/// Whether accepted bytes or finishes are still on their way: 1 or 0.
#[unsafe(no_mangle)]
pub extern "C" fn mp_pending(handle: u64) -> i32 {
    host::pending(handle)
}

/// Drives the endpoint once if nothing is queued and writes event records.
///
/// # Safety
///
/// `out` must be null or writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_poll_batch(handle: u64, out: *mut u8, cap: usize) -> i32 {
    if !plausible(out, cap) {
        return Status::InvalidArgument.code();
    }
    // SAFETY: non-null and at most `isize::MAX` bytes, checked above; the
    // caller promises `cap` writable bytes nothing else touches meanwhile.
    let out = unsafe { core::slice::from_raw_parts_mut(out.cast::<MaybeUninit<u8>>(), cap) };
    host::poll_batch(handle, out)
}

/// Closes the endpoint; the handle is dead afterwards, and so is its
/// descriptor once any call still running on another thread returns.
#[unsafe(no_mangle)]
pub extern "C" fn mp_close(handle: u64) -> i32 {
    host::close(handle)
}
