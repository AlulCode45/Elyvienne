use std::mem::ManuallyDrop;
use std::ptr;
use zeroize::Zeroize;

#[repr(C)]
pub struct ElyvienneBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl ElyvienneBuffer {
    pub fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub fn from_vec(mut vec: Vec<u8>) -> Self {
        let len = vec.len();
        let cap = vec.capacity();
        let data = vec.as_mut_ptr();
        let _ = ManuallyDrop::new(vec);
        Self { data, len, cap }
    }

    /// # Safety
    /// `buf` must have been produced by `ElyvienneBuffer::from_vec` and not freed before.
    pub unsafe fn zeroize_and_free(buf: Self) {
        if !buf.data.is_null() && buf.cap > 0 {
            let mut vec = unsafe { Vec::from_raw_parts(buf.data, buf.len, buf.cap) };
            vec.zeroize();
        }
    }
}
