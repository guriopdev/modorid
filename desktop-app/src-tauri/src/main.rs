#[cfg(feature = "tauri-app")]
fn main() {
    modorid_tauri::run();
}

#[cfg(not(feature = "tauri-app"))]
fn main() {
    println!(
        "modorid-tauri built without the optional 'tauri-app' WebView2 feature.\n\
         For Level 1 verification, run `modorid-desktop --smoke-loopback` (or USB adb forward mode).\n\
         Enable `--features tauri-app` in Phase 3/4 once tauri-build and WebView2 are provisioned."
    );
}
