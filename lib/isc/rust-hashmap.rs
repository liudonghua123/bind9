// Copyright (C) Internet Systems Consortium, Inc. ("ISC")
// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::ffi::{c_char, c_uint, c_void, CStr};

use std::hash::{BuildHasherDefault, Hash, Hasher};

#[path = "rust-fxhash.rs"]
mod fxhash;

// Keys borrow C storage. The FFI contract requires stored strings to remain
// valid and unchanged until removal. A key never frees or owns that storage.
struct Key {
    bytes: *const u8,
    len: usize,
    kind: c_uint,
    case_sensitive: bool,
    hash: usize,
}

impl Key {
    unsafe fn new(key: *const c_char, kind: c_uint, case_sensitive: bool) -> Self {
        let bytes = unsafe { CStr::from_ptr(key) }.to_bytes();
        Self {
            bytes: bytes.as_ptr(),
            len: bytes.len(),
            kind,
            case_sensitive,
            hash: fxhash::add(fxhash::hash_bytes(0, bytes, case_sensitive), kind as usize),
        }
    }

    fn bytes(&self) -> &[u8] {
        // Key is private; construction and the FFI lifetime contract ensure
        // this storage remains valid whenever hashing/comparison can occur.
        unsafe { std::slice::from_raw_parts(self.bytes, self.len) }
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.case_sensitive == other.case_sensitive
            && self.len == other.len
            && if self.case_sensitive {
                self.bytes() == other.bytes()
            } else {
                self.bytes().eq_ignore_ascii_case(other.bytes())
            }
    }
}

impl Eq for Key {}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_usize(self.hash);
    }
}

pub struct IscRustHashmap {
    inner: HashMap<Key, *mut c_void, BuildHasherDefault<fxhash::FxHasher>>,
    case_sensitive: bool,
}

#[unsafe(no_mangle)]
pub extern "C" fn isc_rust_hashmap_new(case_sensitive: bool) -> *mut IscRustHashmap {
    Box::into_raw(Box::new(IscRustHashmap {
        inner: HashMap::with_capacity_and_hasher(16, BuildHasherDefault::default()),
        case_sensitive,
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_free(map: *mut IscRustHashmap) {
    unsafe { drop(Box::from_raw(map)) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_get(
    map: *const IscRustHashmap,
    key: *const c_char,
    kind: c_uint,
) -> *mut c_void {
    let map = unsafe { &*map };
    map.inner
        .get(&unsafe { Key::new(key, kind, map.case_sensitive) })
        .copied()
        .unwrap_or(std::ptr::null_mut())
}

// Insert only if absent; return the existing value, or NULL on insertion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_insert(
    map: *mut IscRustHashmap,
    key: *const c_char,
    kind: c_uint,
    value: *mut c_void,
) -> *mut c_void {
    let map = unsafe { &mut *map };
    let key = unsafe { Key::new(key, kind, map.case_sensitive) };
    match map.inner.entry(key) {
        std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(value);
            std::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_remove(
    map: *mut IscRustHashmap,
    key: *const c_char,
    kind: c_uint,
) -> *mut c_void {
    let map = unsafe { &mut *map };
    let key = unsafe { Key::new(key, kind, map.case_sensitive) };
    map.inner.remove(&key).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_len(map: *const IscRustHashmap) -> usize {
    unsafe { &*map }.inner.len()
}

// The callback returns true to remove an entry and may free its value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_foreach(
    map: *mut IscRustHashmap,
    action: unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool,
    arg: *mut c_void,
) {
    unsafe { &mut *map }
        .inner
        .retain(|_, value| !unsafe { action(*value, arg) });
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    struct CountingAllocator;
    thread_local! {
        static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
    }

    #[global_allocator]
    static ALLOCATOR: CountingAllocator = CountingAllocator;

    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCATIONS.with(|count| {
                if let Some(n) = count.get() {
                    count.set(Some(n + 1));
                }
            });
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[test]
    fn queries_do_not_allocate() {
        unsafe {
            for sensitive in [false, true] {
                let map = isc_rust_hashmap_new(sensitive);
                let mut value = 1u8;
                let value = (&mut value as *mut u8).cast();
                isc_rust_hashmap_insert(map, c"Key".as_ptr(), 1, value);
                ALLOCATIONS.with(|count| count.set(Some(0)));
                let found = isc_rust_hashmap_get(map, c"Key".as_ptr(), 1);
                let folded = isc_rust_hashmap_get(map, c"key".as_ptr(), 1);
                let missing = isc_rust_hashmap_get(map, c"missing".as_ptr(), 1);
                let rejected = isc_rust_hashmap_insert(map, c"Key".as_ptr(), 1, value);
                let removed = isc_rust_hashmap_remove(map, c"Key".as_ptr(), 1);
                let count = ALLOCATIONS.with(|count| count.replace(None).unwrap());
                assert_eq!(count, 0);
                assert_eq!(found, value);
                assert_eq!(folded.is_null(), sensitive);
                assert!(missing.is_null());
                assert_eq!(rejected, value);
                assert_eq!(removed, value);
                isc_rust_hashmap_free(map);
            }
        }
    }

    #[test]
    fn approximate_hash_does_not_change_equality() {
        // FxHash clears bit 5 even on nonletters. These pairs collide, but
        // must remain distinct under exact ASCII case-insensitive equality.
        for (a, b) in [(c"[", c"{"), (c"@", c"`"), (c"\xC0", c"\xE0")] {
            unsafe {
                let ka = Key::new(a.as_ptr(), 1, false);
                let kb = Key::new(b.as_ptr(), 1, false);
                assert_eq!(ka.hash, kb.hash);
                assert!(ka != kb);
                let map = isc_rust_hashmap_new(false);
                let mut values = [1u8, 2u8];
                let va = values.as_mut_ptr().cast();
                let vb = values.as_mut_ptr().add(1).cast();
                assert!(isc_rust_hashmap_insert(map, a.as_ptr(), 1, va).is_null());
                assert!(isc_rust_hashmap_insert(map, b.as_ptr(), 1, vb).is_null());
                assert_eq!(isc_rust_hashmap_get(map, a.as_ptr(), 1), va);
                assert_eq!(isc_rust_hashmap_get(map, b.as_ptr(), 1), vb);
                isc_rust_hashmap_free(map);
            }
        }
    }

    unsafe extern "C" fn remove(value: *mut c_void, arg: *mut c_void) -> bool {
        value == arg
    }

    #[test]
    fn map_contract() {
        unsafe {
            for sensitive in [false, true] {
                let map = isc_rust_hashmap_new(sensitive);
                let mut a = 1u8;
                let mut b = 2u8;
                let a = (&mut a as *mut u8).cast();
                let b = (&mut b as *mut u8).cast();
                let upper = c"Key".as_ptr();
                let lower = c"key".as_ptr();
                assert!(isc_rust_hashmap_insert(map, upper, 1, a).is_null());
                assert_eq!(isc_rust_hashmap_insert(map, upper, 1, b), a);
                assert_eq!(isc_rust_hashmap_get(map, upper, 1), a);
                assert_eq!(isc_rust_hashmap_get(map, lower, 1).is_null(), sensitive);
                assert!(isc_rust_hashmap_insert(map, upper, 2, b).is_null());
                assert_eq!(isc_rust_hashmap_len(map), 2);
                isc_rust_hashmap_foreach(map, remove, a);
                assert_eq!(isc_rust_hashmap_len(map), 1);
                assert_eq!(isc_rust_hashmap_remove(map, upper, 2), b);
                assert!(isc_rust_hashmap_remove(map, upper, 2).is_null());
                isc_rust_hashmap_free(map);
            }
        }
    }
}
