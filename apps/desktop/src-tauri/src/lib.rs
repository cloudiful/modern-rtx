//! Thin Tauri 2 shell that renders the shared React build.

/// Start the desktop shell.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running the modern-rtx demo shell");
}
