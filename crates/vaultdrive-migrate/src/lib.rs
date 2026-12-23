//! Copies a folder into a mounted vault drive and proves that everything arrived. The source is only
//! ever read. The steps are separate on purpose:
//!
//! 1. [`plan::scan`] lists the source and decides what happens to each entry; the owner reads the
//!    report and settles the open questions.
//! 2. [`copy::copy`] carries out exactly the plan that was approved. It can be stopped at any moment
//!    and run again.
//! 3. [`verify::verify`] reads everything back, after the vault was locked and unlocked, through
//!    whatever program has it mounted.
//!
//! All state is in one folder on a local disk (see [`state::State`]): it holds file names and hashes
//! in clear, but never file contents.
#![cfg(windows)]

pub mod copy;
pub mod decisions;
pub mod error;
pub mod git;
pub mod hash;
pub mod journal;
pub mod pace;
pub mod plan;
pub mod projects;
pub mod report;
pub mod state;
pub mod totals;
pub mod tree;
pub mod verify;
pub mod walk;
pub mod win;
pub mod zipping;
