fn main() {
    // The WinFsp library is loaded when the program starts, from where WinFsp was installed.
    #[cfg(windows)]
    winfsp::build::winfsp_link_delayload();
}
