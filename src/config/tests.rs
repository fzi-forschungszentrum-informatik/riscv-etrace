// Copyright (C) 2026 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn version_numbers() {
    (0..=u8::MAX)
        .flat_map(|m| (0..=u8::MAX).map(move |n| (m, n)))
        .filter_map(|(m, n)| Version::new(m, n).map(move |v| (v, m, n)))
        .for_each(|(v, m, n)| {
            assert_eq!(v.major().get(), m, "Major number missmatch for {v}");
            assert_eq!(v.minor(), n, "Minor number missmatch for {v}");
        });
}
