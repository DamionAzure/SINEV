//! Minimal safe wrapper over the parts of ads.h that SINEV uses.
use std::{ffi::{CString, c_char, c_void}, mem::MaybeUninit};

#[repr(C)]
struct Message {
    to: u8, from: u8, dbid: u8, drid: u8,
    verb: [u8; 20], func: [u8; 40], kind: [u8; 12], key: [u8; 36],
    value: *mut c_void,
    value_len: u32,
}

extern "C" {
    fn ADS_Create(id: i64, mode: i32, size: u64) -> i32;
    fn ADS_Attach(id: i64) -> i32;
    fn ADS_Destroy(id: i64) -> i32;
    fn ADS_Send(id: i64, to: u8, from: u8, dbid: u8, drid: u8, verb: *const c_char,
        func: *const c_char, kind: *const c_char, key: *const c_char,
        value: *const c_void, len: u32) -> i32;
    fn ADS_ReceiveByTo(id: i64, to: i16, out: *mut Message) -> i32;
    fn ADS_ReceiveByKeyFiltered(id: i64, key: *const c_char, verb: *const c_char,
        func_prefix: *const c_char, out: *mut Message) -> i32;
    fn ADS_FreeMessage(msg: *mut Message);
    fn ADS_MessageSize() -> u32;
    fn ADS_SweepDeadAttachments(id: i64, timeout_ns: u64) -> i32;
    fn ADS_GetAttachmentCount(id: i64, count: *mut i32) -> i32;
}

pub const SERVER: u8 = 0;
pub const CLIENT: u8 = 1;

pub struct Region(i64);

pub struct Received { pub key: String, pub value: Vec<u8> }

impl Region {
    pub fn create(id: i64) -> Result<Self, i32> {
        check_abi()?;
        // Dynamic arena, for replies over 398 bytes.
        match unsafe { ADS_Create(id, 1, 0) } { 0 => Ok(Region(id)), e => Err(e) }
    }

    /// Creates the region, first removing one left by a process that was killed.
    pub fn create_or_recover(id: i64) -> Result<Self, i32> {
        match Self::create(id) {
            Err(-8) => {}
            other => return other,
        }
        {
            let old = Self::attach(id)?;
            // A live SINEV renews its lease every few milliseconds.
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let mut holders = 0;
            unsafe {
                ADS_SweepDeadAttachments(old.0, 1_000_000_000);
                ADS_GetAttachmentCount(old.0, &mut holders);
            }
            if holders != 1 {
                return Err(-8); // someone else is still using it
            }
        } // dropping the last attachment removes the region
        Self::create(id)
    }

    pub fn attach(id: i64) -> Result<Self, i32> {
        check_abi()?;
        match unsafe { ADS_Attach(id) } { 0 => Ok(Region(id)), e => Err(e) }
    }

    pub fn send(&self, to: u8, from: u8, verb: &str, key: &str, value: &[u8]) -> Result<(), i32> {
        let verb = CString::new(verb).map_err(|_| -7)?;
        let key = CString::new(key).map_err(|_| -7)?;
        let len = u32::try_from(value.len()).map_err(|_| -7)?;
        let r = unsafe {
            ADS_Send(self.0, to, from, 0, 0, verb.as_ptr(), b"sinev\0".as_ptr().cast(),
                b"json\0".as_ptr().cast(), key.as_ptr(), value.as_ptr().cast(), len)
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }

    /// Takes the next message addressed to `to`, if any.
    pub fn receive_for(&self, to: u8) -> Option<Received> {
        take(|out| unsafe { ADS_ReceiveByTo(self.0, to.into(), out) })
    }

    /// Takes the message with this key and verb, if any.
    pub fn receive_key(&self, key: &str, verb: &str) -> Option<Received> {
        let (key, verb) = (CString::new(key).ok()?, CString::new(verb).ok()?);
        take(|out| unsafe {
            ADS_ReceiveByKeyFiltered(self.0, key.as_ptr(), verb.as_ptr(), std::ptr::null(), out)
        })
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        unsafe { ADS_Destroy(self.0) };
    }
}

fn check_abi() -> Result<(), i32> {
    // A stale struct mirror would overflow, so refuse to run.
    if unsafe { ADS_MessageSize() } as usize == std::mem::size_of::<Message>() { Ok(()) } else { Err(-10) }
}

fn take(receive: impl FnOnce(*mut Message) -> i32) -> Option<Received> {
    let mut msg = MaybeUninit::<Message>::zeroed();
    if receive(msg.as_mut_ptr()) != 0 {
        return None;
    }
    // SAFETY: ADS filled the struct on success; value is valid until freed.
    unsafe {
        let m = msg.assume_init_mut();
        let end = m.key.iter().position(|&b| b == 0).unwrap_or(m.key.len());
        let value = if m.value.is_null() { Vec::new() } else {
            std::slice::from_raw_parts(m.value.cast::<u8>(), m.value_len as usize).to_vec()
        };
        let got = Received { key: String::from_utf8_lossy(&m.key[..end]).into_owned(), value };
        ADS_FreeMessage(m);
        Some(got)
    }
}
