// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Display helpers shared across swadm subcommands.

use std::fmt;

/// Items displayed in order with a separator between them, each with the
/// caller's format options.
pub(crate) struct Joined<I>(pub(crate) I, pub(crate) &'static str);

impl<I> fmt::Display for Joined<I>
where
    I: IntoIterator + Clone,
    I::Item: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Joined(items, sep) = self;
        items.clone().into_iter().enumerate().try_for_each(|(i, item)| {
            if i > 0 {
                f.write_str(sep)?;
            }
            fmt::Display::fmt(&item, f)
        })
    }
}
