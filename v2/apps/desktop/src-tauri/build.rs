fn main() {
    // The release script passes the commit; the installation check compares it with the background service's.
    println!("cargo:rerun-if-env-changed=CREDMGR_BUILD_COMMIT");
    tauri_build::build()
}
