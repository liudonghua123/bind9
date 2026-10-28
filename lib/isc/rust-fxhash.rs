/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * SPDX-License-Identifier: MIT
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the “Software”), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */


// Translation of isc/fxhash.h. Native-endian and pointer-width dependent,
// just like the C implementation. Only intended for configuration parsing.
use std::hash::Hasher;

#[cfg(target_pointer_width = "64")]
const K: usize = 0x517cc1b727220a95;
#[cfg(target_pointer_width = "32")]
const K: usize = 0x9e3779b9;

pub fn add(hash: usize, value: usize) -> usize {
    (hash.rotate_left(5) ^ value).wrapping_mul(K)
}

pub fn hash_bytes(mut hash: usize, mut bytes: &[u8], case_sensitive: bool) -> usize {
    let mask = if case_sensitive { usize::MAX } else { usize::MAX / 255 * 0xdf };
    while bytes.len() >= size_of::<usize>() {
        let (word, rest) = bytes.split_at(size_of::<usize>());
        hash = add(hash, usize::from_ne_bytes(word.try_into().unwrap()) & mask);
        bytes = rest;
    }
    if bytes.len() >= 4 {
        let (word, rest) = bytes.split_at(4);
        hash = add(hash, u32::from_ne_bytes(word.try_into().unwrap()) as usize & mask);
        bytes = rest;
    }
    if bytes.len() >= 2 {
        let (word, rest) = bytes.split_at(2);
        hash = add(hash, u16::from_ne_bytes(word.try_into().unwrap()) as usize & mask);
        bytes = rest;
    }
    if let Some(&byte) = bytes.first() {
        hash = add(hash, byte as usize & mask);
    }
    hash
}

#[derive(Default)]
pub struct FxHasher(usize);

impl Hasher for FxHasher {
    fn finish(&self) -> u64 {
        self.0 as u64
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0 = hash_bytes(self.0, bytes, true);
    }

    fn write_u16(&mut self, value: u16) {
        self.0 = add(self.0, value as usize);
    }

    fn write_usize(&mut self, value: usize) {
        self.0 = add(self.0, value);
    }
}
