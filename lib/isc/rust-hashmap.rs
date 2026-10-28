// Copyright (C) Internet Systems Consortium, Inc. ("ISC")
// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::ffi::c_void;
use std::hash::BuildHasherDefault;

#[path = "rust-fxhash.rs"]
mod fxhash;

pub struct IscRustHashmap {
    inner: HashMap<u16, *mut c_void, BuildHasherDefault<fxhash::FxHasher>>,
}

#[unsafe(no_mangle)]
pub extern "C" fn isc_rust_hashmap_new() -> *mut IscRustHashmap {
    Box::into_raw(Box::new(IscRustHashmap {
        inner: HashMap::with_capacity_and_hasher(16, BuildHasherDefault::default()),
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_free(map: *mut IscRustHashmap) {
    unsafe { drop(Box::from_raw(map)) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_get(
    map: *const IscRustHashmap,
    key: u16,
) -> *mut c_void {
    unsafe { &*map }
        .inner
        .get(&key)
        .copied()
        .unwrap_or(std::ptr::null_mut())
}

// Insert only if absent; return the existing value, or NULL on insertion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_insert(
    map: *mut IscRustHashmap,
    key: u16,
    value: *mut c_void,
) -> *mut c_void {
    match unsafe { &mut *map }.inner.entry(key) {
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
    key: u16,
) -> *mut c_void {
    unsafe { &mut *map }
        .inner
        .remove(&key)
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_len(map: *const IscRustHashmap) -> usize {
    unsafe { &*map }.inner.len()
}

// The callback returns true to remove an entry and may free its value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn isc_rust_hashmap_foreach(
    map: *mut IscRustHashmap,
    action: unsafe extern "C" fn(u16, *mut c_void, *mut c_void) -> bool,
    arg: *mut c_void,
) {
    unsafe { &mut *map }
        .inner
        .retain(|key, value| !unsafe { action(*key, *value, arg) });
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
            let map = isc_rust_hashmap_new();
            let mut value = 1u8;
            let value = (&mut value as *mut u8).cast();
            isc_rust_hashmap_insert(map, 42, value);
            ALLOCATIONS.with(|count| count.set(Some(0)));
            let found = isc_rust_hashmap_get(map, 42);
            let missing = isc_rust_hashmap_get(map, 43);
            let mut other = 2u8;
            let other = (&mut other as *mut u8).cast();
            let rejected = isc_rust_hashmap_insert(map, 42, other);
            let removed = isc_rust_hashmap_remove(map, 42);
            let count = ALLOCATIONS.with(|count| count.replace(None).unwrap());
            assert_eq!(count, 0);
            assert_eq!(found, value);
            assert!(missing.is_null());
            assert_eq!(rejected, value);
            assert_eq!(removed, value);
            isc_rust_hashmap_free(map);
        }
    }

    unsafe extern "C" fn remove_odd(key: u16, value: *mut c_void, arg: *mut c_void) -> bool {
        assert_eq!(value, arg);
        key % 2 != 0
    }

    #[test]
    fn full_key_range_and_iteration() {
        unsafe {
            let map = isc_rust_hashmap_new();
            let mut value = 1u8;
            let value = (&mut value as *mut u8).cast();
            for key in 0..=u16::MAX {
                assert!(isc_rust_hashmap_insert(map, key, value).is_null());
            }
            assert_eq!(isc_rust_hashmap_len(map), 65536);
            for key in 0..=u16::MAX {
                assert_eq!(isc_rust_hashmap_get(map, key), value);
            }
            isc_rust_hashmap_foreach(map, remove_odd, value);
            assert_eq!(isc_rust_hashmap_len(map), 32768);
            for key in 0..=u16::MAX {
                assert_eq!(isc_rust_hashmap_get(map, key).is_null(), key % 2 != 0);
                if key % 2 == 0 {
                    assert_eq!(isc_rust_hashmap_remove(map, key), value);
                }
                assert!(isc_rust_hashmap_remove(map, key).is_null());
            }
            assert_eq!(isc_rust_hashmap_len(map), 0);
            isc_rust_hashmap_free(map);
        }
    }
}
