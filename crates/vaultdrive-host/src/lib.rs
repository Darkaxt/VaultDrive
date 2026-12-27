//! The process that holds an unlocked vault and shows it as a drive.
//!
//! [`names`] decides what an entry is called on Windows, [`view`] finds and reads entries,
//! [`session`] is the unlocked state and takes it away again, [`watch`] notices that the storage is
//! gone, [`changes`] keeps up with what other devices change, [`announcer`] tells them what changes here, and [`mount`] connects all of it to
//! WinFsp. Everything but `mount` works without a drive.
#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod announcer;
pub mod changes;
#[cfg(windows)]
pub mod dir_watch;
#[cfg(windows)]
pub mod mount;
pub mod names;
pub mod session;
#[cfg(windows)]
pub mod sys;
pub mod view;
pub mod watch;
pub mod write_list;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Locks without propagating poisoning: what the mutexes protect are caches and tables that stay
/// usable after a panic elsewhere.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
