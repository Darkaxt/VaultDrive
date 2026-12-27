//! The Windows calls that have no safe wrapper. All `unsafe` of this crate is in this file
//! and in [`dir_watch`](crate::dir_watch).
#![allow(unsafe_code)]
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use windows::core::{w, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    EqualSid, GetSecurityDescriptorOwner, GetTokenInformation, TokenUser,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH};
use windows::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, REG_ROUTINE_FLAGS, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY,
    RRF_SUBKEY_WOW6464KEY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[link(name = "ntdll")]
extern "system" {
    fn RtlUpcaseUnicodeChar(unit: u16) -> u16;
}

/// Upper case as the kernel sees it.
pub fn upcase(unit: u16) -> u16 {
    // SAFETY: takes and returns a number.
    unsafe { RtlUpcaseUnicodeChar(unit) }
}

/// Loads the installed WinFsp. The functions of the `winfsp` crate must not be called before.
///
/// Only the folder its installer registered is looked at, never the search path, where any program
/// could leave a library of the same name.
pub fn load_winfsp() -> io::Result<()> {
    let dll = winfsp_folder()
        .map(|folder| folder.join("bin").join("winfsp-x64.dll"))
        .filter(|dll| dll.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "WinFsp is not installed"))?;
    // SAFETY: the path is a valid string for the duration of the call; the library stays loaded.
    unsafe {
        LoadLibraryExW(
            &HSTRING::from(dll.as_path()),
            None,
            LOAD_WITH_ALTERED_SEARCH_PATH,
        )
    }?;
    Ok(())
}

fn winfsp_folder() -> Option<PathBuf> {
    [RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY]
        .into_iter()
        .find_map(|view| read_install_dir(RRF_RT_REG_SZ | view))
}

fn read_install_dir(flags: REG_ROUTINE_FLAGS) -> Option<PathBuf> {
    let mut path = [0u16; 1024];
    let mut size = std::mem::size_of_val(&path) as u32;
    // SAFETY: `size` is the size of `path` in bytes; the call writes at most that much.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\WinFsp"),
            w!("InstallDir"),
            flags,
            None,
            Some(path.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    status.ok().ok()?;
    let len = path.iter().position(|unit| *unit == 0)?;
    Some(PathBuf::from(String::from_utf16(&path[..len]).ok()?))
}

/// Size and free space of the drive a folder is on, in bytes.
pub fn disk_space(folder: &Path) -> io::Result<(u64, u64)> {
    let (mut total, mut free) = (0, 0);
    // SAFETY: both pointers are valid for the duration of the call.
    unsafe {
        GetDiskFreeSpaceExW(
            &HSTRING::from(folder),
            Some(&mut free),
            Some(&mut total),
            None,
        )
    }?;
    Ok((total, free))
}

/// Copies `bytes` to the start of a buffer of the system.
///
/// # Panics
/// If the buffer is shorter than `bytes`.
pub fn fill(buffer: &mut [c_void], bytes: &[u8]) {
    assert!(buffer.len() >= bytes.len());
    // SAFETY: a slice of `c_void` is as long as its length in bytes; the length was checked, and an
    // exclusive borrow cannot overlap with `bytes`.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.as_mut_ptr().cast(), bytes.len());
    }
}

/// Memory Windows allocated for us.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only made from pointers the system wants to have freed with `LocalFree`.
        unsafe { LocalFree(Some(HLOCAL(self.0))) };
    }
}

/// The access rights of everything on the drive: the user who unlocked the vault, administrators and
/// the system may read (and write when the drive is writable). Self-relative, as WinFsp wants it.
pub fn security_descriptor(read_only: bool) -> io::Result<Vec<u8>> {
    let user = current_user_sid()?;
    let rights = if read_only { "FRFX" } else { "FA" };
    let text = HSTRING::from(format!(
        "O:{user}G:{user}D:P(A;;{rights};;;{user})(A;;{rights};;;SY)(A;;{rights};;;BA)"
    ));
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut size = 0u32;
    // SAFETY: the pointers are valid; on success `descriptor` points to `size` bytes that are ours.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &text,
            SDDL_REVISION_1,
            &mut descriptor,
            Some(&mut size),
        )?;
        let owned = Local(descriptor.0);
        Ok(std::slice::from_raw_parts(owned.0.cast::<u8>(), size as usize).to_vec())
    }
}

/// Whether a `set_security` request leaves the owner as the current user (D11).
pub fn is_same_owner(security_information: u32, descriptor: *mut c_void) -> bool {
    if security_information & OWNER_SECURITY_INFORMATION.0 == 0 {
        return true;
    }
    if descriptor.is_null() {
        return false;
    }
    let mut owner_sid = PSID::default();
    let mut defaulted = windows::core::BOOL::default();
    // SAFETY: `descriptor` is a WinFsp-provided security descriptor pointer for this call.
    if unsafe {
        GetSecurityDescriptorOwner(
            PSECURITY_DESCRIPTOR(descriptor),
            &mut owner_sid,
            &mut defaulted,
        )
    }
    .is_err()
        || owner_sid.is_invalid()
    {
        return false;
    }
    current_user_sid_equal(owner_sid)
}

fn current_user_sid_equal(other: PSID) -> bool {
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle was opened below and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
    let mut buf = [0u64; 32];
    // SAFETY: `buf` is larger than `TOKEN_USER` with the longest SID and aligned for it.
    unsafe {
        let mut handle = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle).is_err() {
            return false;
        }
        let token = Token(handle);
        let mut size = 0;
        if GetTokenInformation(
            token.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            std::mem::size_of_val(&buf) as u32,
            &mut size,
        )
        .is_err()
        {
            return false;
        }
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        EqualSid(user.User.Sid, other).is_ok()
    }
}

fn current_user_sid() -> io::Result<String> {
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle was opened below and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
    // u64 for the alignment of `TOKEN_USER`
    let mut buf = [0u64; 32];
    // SAFETY: `buf` is larger than `TOKEN_USER` with the longest SID (16 + 68 bytes) and aligned for
    // it, and it outlives the pointer in the structure, which leads into it.
    unsafe {
        let mut handle = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle)?;
        let token = Token(handle);
        let mut size = 0;
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            std::mem::size_of_val(&buf) as u32,
            &mut size,
        )?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let owned = Local(text.0.cast());
        PCWSTR(owned.0.cast()).to_string().map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_answers() {
        assert_eq!(upcase(0x61), 0x41);
        assert_eq!(upcase(0xe9), 0xc9);
        assert_eq!(upcase(0xdf), 0xdf);
        let descriptor = security_descriptor(true).unwrap();
        assert_eq!(descriptor[0], 1, "revision");
        assert!(descriptor.len() > 60);
        let rw = security_descriptor(false).unwrap();
        assert_eq!(rw[0], 1, "revision");
        assert!(rw.len() > 60);
        let (total, free) = disk_space(&std::env::temp_dir()).unwrap();
        assert!(total > 0 && free <= total);
        assert!(disk_space(Path::new(r"C:\no such folder")).is_err());
    }
}
