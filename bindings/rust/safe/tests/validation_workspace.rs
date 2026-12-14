// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "validation-workspace")]

use std::mem::{align_of, size_of};
use tiny_crypto_rust::{
    validation::{Capacity, Profile, Storage, Workspace},
    Error,
};

#[test]
fn presets_keep_the_descriptor_and_its_arrays_in_caller_storage() {
    let mut previous = 0;
    assert_eq!(Storage::alignment(), align_of::<Storage>());
    for profile in [Profile::Micro, Profile::Mini, Profile::Desktop] {
        let mut capacity = Capacity::preset(profile).unwrap();
        let bytes = capacity.arena_bytes().unwrap();
        assert!(bytes > previous);
        previous = bytes;
        capacity.certificates += 1;
        capacity.crls += 1;
        let count = capacity.storage_len().unwrap();
        let mut storage: Vec<_> = std::iter::repeat_with(Storage::new).take(count).collect();
        let base = storage.as_ptr() as usize;
        let end = base + storage.len() * size_of::<Storage>();
        assert!(matches!(
            Workspace::new(&capacity, &mut storage[..count - 1]),
            Err(Error::Limit)
        ));
        let workspace = Workspace::new(&capacity, &mut storage).unwrap();
        let mut moved = workspace;
        let credential = moved.credential();
        let path = credential.path;
        assert_eq!(path as usize, base);
        assert_eq!(credential.crl_capacity, capacity.crls);
        assert_eq!(credential.path_capacity, capacity.path);
        // The native self-reference points at the first descriptor member.
        let path = unsafe { &*path };
        assert_eq!(path.certificate_capacity, capacity.certificates);
        assert_eq!(path.signature_capacity, capacity.signature_bytes);
        let payload = path.validation.frames.data as usize;
        assert!(payload > base && payload + capacity.arena_bytes().unwrap() <= end);
        assert!(end - payload - capacity.arena_bytes().unwrap() < size_of::<Storage>());
        let mut reused = Workspace::new(&capacity, &mut storage).unwrap();
        assert_eq!(reused.credential().path as usize, base);
    }
}

#[test]
fn invalid_counts_overflow_and_missing_storage_are_distinct() {
    let capacity = Capacity::preset(Profile::Micro).unwrap();
    assert!(matches!(
        Workspace::new(&capacity, &mut []),
        Err(Error::Limit)
    ));
    let mut storage: Vec<_> = std::iter::repeat_with(Storage::new)
        .take(capacity.storage_len().unwrap())
        .collect();
    let invalid = Capacity {
        frames: 0,
        ..capacity
    };
    assert_eq!(invalid.arena_bytes(), Err(Error::Argument));
    assert_eq!(invalid.storage_len(), Err(Error::Argument));
    assert!(matches!(
        Workspace::new(&invalid, &mut storage),
        Err(Error::Argument)
    ));
    let overflowing = Capacity {
        certificates: usize::MAX,
        ..capacity
    };
    assert_eq!(overflowing.storage_len(), Err(Error::Limit));
    assert!(matches!(
        Workspace::new(&overflowing, &mut storage),
        Err(Error::Limit)
    ));
}
