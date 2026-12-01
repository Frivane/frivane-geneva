#![cfg(all(feature = "live-linux", unix))]

mod tests {
    use frivane_geneva::live::input::load;
    #[test]
    fn regular_oversize_symlink_and_fifo_are_bounded_without_packet_sockets() {
        use std::{
            ffi::CString,
            os::unix::{ffi::OsStrExt, fs::symlink},
            sync::atomic::{AtomicU64, Ordering},
        };
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "frivane-geneva-input-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let regular = root.join("regular");
        std::fs::write(&regular, b"[IP:ttl:64]--|").unwrap();
        assert_eq!(load(&regular).unwrap(), "[IP:ttl:64]--|");
        let large = root.join("large");
        std::fs::write(&large, vec![b'A'; 65537]).unwrap();
        assert!(load(&large).is_err());
        let alias = root.join("alias");
        symlink(&regular, &alias).unwrap();
        assert!(load(&alias).is_err());
        let fifo = root.join("fifo");
        let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a NUL-terminated path inside this test-owned directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(load(&fifo).is_err());
        for path in [regular, large, alias, fifo] {
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(root).unwrap();
    }
}
